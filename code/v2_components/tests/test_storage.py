"""Tests for code/extensions/data_layer/storage.py (off-chain ciphertext storage + ledger receipts).
Local backend: always. S3 backend: against moto's fake S3 (skipped when boto3/moto are not installed, e.g. in CI). No AWS account."""
import sys, re, json, pathlib
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "extensions" / "data_layer"))
import storage as S
import encryption

CT = b"\x00\x01ciphertext bytes\xff" * 10

# ---------------- receipts and keys ----------------
def test_key_is_content_addressed_and_identity_free():
    k = S.key_for(CT, "Kyber-768")
    assert k == f"records/Kyber-768/{S.digest(CT)}" and S.key_for(CT, "Kyber-768") == k and S.key_for(CT + b"x", "Kyber-768") != k
    for bad in ("", "a/b", "..", ".x"):
        with pytest.raises(ValueError): S.key_for(CT, bad)

def test_scheme_labels_are_short_and_key_safe():
    assert S.key_for(CT, encryption.KY_N).startswith("records/kyber-mock-768/")
    for name in (encryption.RSA_N, encryption.KY_N, encryption.K1024_N, encryption.RAW_N, "Some scheme (v2)"):
        assert re.fullmatch(r"[A-Za-z0-9._-]+", S.scheme_label(name))
    assert len({S.scheme_label(n) for n in (encryption.RSA_N, encryption.KY_N, encryption.K1024_N, encryption.RAW_N)}) == 4

def test_receipt_round_trips_through_json():
    r = S.Receipt("records/x/abc", "abc", 3, "v1", "s3")
    assert S.Receipt.from_dict(json.loads(json.dumps(r.to_dict()))) == r

# ---------------- local backend ----------------
def test_local_put_get_and_write_once(tmp_path):
    st = S.LocalStore(tmp_path)
    r = st.put(CT, "RSA-2048")
    assert st.get(r) == CT and r.backend == "local" and r.size == len(CT)
    p = tmp_path / r.key; mtime = p.stat().st_mtime_ns
    assert st.put(CT, "RSA-2048") == r and p.stat().st_mtime_ns == mtime      # same bytes: nothing rewritten
    assert not list(tmp_path.rglob("*.part"))

def test_local_detects_tampering_and_missing_objects(tmp_path):
    st = S.LocalStore(tmp_path); r = st.put(CT, "s")
    (tmp_path / r.key).write_bytes(CT[:-1] + b"!")
    with pytest.raises(S.IntegrityError): st.get(r)
    with pytest.raises(KeyError): st.get(S.Receipt("records/s/" + "0" * 64, "0" * 64, 1))
    with pytest.raises(ValueError, match="escapes"): st.get(S.Receipt("../../etc/passwd", "x", 1))

# ---------------- with the real (unchanged) encryption layer ----------------
def _encrypted_csv(tmp_path):
    recs = {pid: [dict(pid=pid, step=t, t_s=t * 8.0, hr=70.0 + t, raw=[70.0 + t, 71.0 + t]) for t in range(5)] for pid in (0, 1)}
    scheme = encryption.MockKyber(level=768, model_sizes=True)
    csv = tmp_path / "ciphertext_store.csv"; encryption.encrypt_and_store([scheme], recs, csv)
    return recs, scheme, csv

def test_upload_csv_from_encryption_layer_then_fetch_and_decrypt(tmp_path):
    recs, scheme, csv = _encrypted_csv(tmp_path)
    st = S.LocalStore(tmp_path / "store"); entries = S.upload_csv(st, csv)
    assert len(entries) == 10 and {e["scheme"] for e in entries} == {scheme.name}
    for e in entries:
        rec, _ = encryption.decrypt_record(scheme, st.get(S.Receipt.from_dict(e["receipt"])))
        assert rec == recs[e["pid"]][e["step"]]
    keys = [p.relative_to(tmp_path / "store").as_posix() for p in (tmp_path / "store").rglob("*") if p.is_file()]
    assert len(keys) == 10 and not any('"pid"' in k or "hr" in k for k in keys)     # keys reveal no record content
    assert S.verify_all(st, entries) == (10, [])

def test_upload_csv_rejects_bad_input(tmp_path):
    p = tmp_path / "x.csv"; p.write_text("scheme,pid,step\nA,0,0\n")
    with pytest.raises(ValueError, match="missing columns"): S.upload_csv(S.LocalStore(tmp_path), p)
    p.write_text("scheme,pid,step,ciphertext\nA,0,0,not*base64\n")
    with pytest.raises(ValueError, match="not base64"): S.upload_csv(S.LocalStore(tmp_path), p)

def test_cli_local_upload_and_verify(tmp_path, capsys):
    _, _, csv = _encrypted_csv(tmp_path); out = tmp_path / "receipts.json"; store = tmp_path / "st"
    assert S.main(["upload-csv", "--csv", str(csv), "--out", str(out), "--local", str(store)]) == 0
    assert S.main(["verify", "--receipts", str(out), "--local", str(store)]) == 0
    victim = next(p for p in store.rglob("*") if p.is_file()); victim.write_bytes(b"tampered")
    assert S.main(["verify", "--receipts", str(out), "--local", str(store)]) == 1
    assert "9/10 objects match" in capsys.readouterr().out

# ---------------- S3 backend (moto) ----------------
@pytest.fixture
def s3():
    moto = pytest.importorskip("moto"); boto3 = pytest.importorskip("boto3")
    import os
    os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION=S.DEFAULT_REGION)
    with moto.mock_aws():
        yield boto3.client("s3", region_name=S.DEFAULT_REGION)

def test_create_bucket_is_private_versioned_encrypted_locked(s3):
    S.create_bucket(s3, "fyp-ct", lock_days=30)
    pab = s3.get_public_access_block(Bucket="fyp-ct")["PublicAccessBlockConfiguration"]
    assert all(pab.values())
    assert s3.get_bucket_versioning(Bucket="fyp-ct")["Status"] == "Enabled"
    rule = s3.get_bucket_encryption(Bucket="fyp-ct")["ServerSideEncryptionConfiguration"]["Rules"][0]
    assert rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256"
    lock = s3.get_object_lock_configuration(Bucket="fyp-ct")["ObjectLockConfiguration"]
    ret = lock["Rule"]["DefaultRetention"]                                       # moto also echoes Years: 0
    assert lock["ObjectLockEnabled"] == "Enabled" and ret["Mode"] == "GOVERNANCE" and ret["Days"] == 30
    assert s3.get_bucket_location(Bucket="fyp-ct")["LocationConstraint"] == S.DEFAULT_REGION

def test_s3_put_get_dedup_and_tamper_detection(s3):
    S.create_bucket(s3, "fyp-ct")
    st = S.S3Store("fyp-ct", client=s3, lock_days=1)
    r = st.put(CT, "Kyber-768")
    assert r.backend == "s3" and r.version_id and st.get(r) == CT
    head = s3.head_object(Bucket="fyp-ct", Key=r.key)
    assert head["ServerSideEncryption"] == "AES256" and head.get("ObjectLockMode") == "GOVERNANCE"
    assert st.put(CT, "Kyber-768").version_id == r.version_id                    # same bytes: no second version
    # an attacker with write access uploads different bytes under the same key: the pinned version is still served,
    # and a receipt without a version id detects the swap
    s3.put_object(Bucket="fyp-ct", Key=r.key, Body=b"swapped")
    assert st.get(r) == CT
    with pytest.raises(S.IntegrityError): st.get(S.Receipt(r.key, r.sha256, r.size, "", "s3"))
    with pytest.raises(KeyError): st.get(S.Receipt("records/x/" + "0" * 64, "0" * 64, 1))

def test_s3_round_trip_with_encryption_layer(s3, tmp_path):
    recs, scheme, csv = _encrypted_csv(tmp_path)
    S.create_bucket(s3, "fyp-ct"); st = S.S3Store("fyp-ct", client=s3)
    entries = S.upload_csv(st, csv)
    assert S.verify_all(st, entries) == (10, [])
    e = entries[3]; rec, _ = encryption.decrypt_record(scheme, st.get(S.Receipt.from_dict(e["receipt"])))
    assert rec == recs[e["pid"]][e["step"]]
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket="fyp-ct")["Contents"]]
    assert len(keys) == 10 and all(k.startswith(f"records/{S.scheme_label(scheme.name)}/") for k in keys)
