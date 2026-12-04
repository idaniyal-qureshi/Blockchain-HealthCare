"""Where encrypted records live: off-chain object storage, with only a small receipt (key + SHA-256 + version) for the ledger.

Why off-chain: the base keeps ciphertext inside the ledger blocks (Eq 12), so every node stores every record forever and nothing can
be deleted; the base's own storage estimate is far above the paper's ~15 MB/day. Here the ciphertext goes to object storage and the
ledger only needs the receipt (~100 bytes). On read, the object is fetched and its SHA-256 is checked against the receipt, so any
change to the stored copy is detected.

Two backends, same interface:
* LocalStore: a folder (default; no cloud needed).
* S3Store: an Amazon S3 bucket (boto3). Private, versioned, server-side encrypted, optionally with Object Lock (write-once for a
  retention period). Credentials come from the standard AWS chain (environment, ~/.aws/credentials, SSO) and are never written here.

Keys are content-addressed: <prefix><scheme label>/<sha256 of the ciphertext>, e.g. records/kyber-mock-768/3a53... They carry no patient id, pseudonym or time, so a listing of
the bucket reveals nothing but how many records exist; finding a patient's records goes through the ledger receipts. The same
ciphertext always gets the same key (a re-upload is a no-op), and a key never points at different bytes.

This module stores whatever bytes it is given. It does not encrypt (encryption.py does) and does not write to the ledger
(blockchain.py would hold the receipts); neither is changed.

CLI (cloud actions run only when you call them):
    python storage.py create-bucket --bucket NAME [--region ap-south-1] [--lock-days 30]
    python storage.py upload-csv --csv ciphertext_store.csv --out receipts.json [--bucket NAME | --local DIR]
    python storage.py verify --receipts receipts.json [--bucket NAME | --local DIR]
"""
import argparse, base64, binascii, hashlib, json, pathlib, re, sys
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_LOCAL = HERE / "data" / "ciphertext_store"           # gitignored (data/)
DEFAULT_REGION = "ap-south-1"                                 # Mumbai: nearest region to Pakistan enabled by default (me-central-1 is opt-in)
DEFAULT_PREFIX = "records/"

class IntegrityError(Exception):
    """The stored object does not match its receipt (changed, truncated or swapped)."""

@dataclass(frozen=True)
class Receipt:
    """What the ledger keeps for one stored record."""
    key: str
    sha256: str
    size: int
    version_id: str = ""                                      # S3 object version (empty for the local backend)
    backend: str = ""
    def to_dict(self): return asdict(self)
    @classmethod
    def from_dict(cls, d): return cls(**{k: d[k] for k in ("key", "sha256", "size", "version_id", "backend") if k in d})

def digest(data):
    return hashlib.sha256(data).hexdigest()

# encryption.py's display names contain spaces and brackets; object keys use these short labels instead
SCHEME_LABELS = {"RSA-2048": "rsa-2048", "Kyber-inspired mock (768 sizes)": "kyber-mock-768",
                 "Kyber-inspired mock (1024 sizes)": "kyber-mock-1024", "Kyber-inspired mock (raw)": "kyber-mock-raw"}

def scheme_label(scheme):
    """Short key-safe label for a scheme name: a known label, else the name with anything outside [A-Za-z0-9._-] turned into '-'."""
    if not scheme or "/" in scheme or scheme.startswith("."): raise ValueError(f"bad scheme name {scheme!r}")
    label = SCHEME_LABELS.get(scheme) or re.sub(r"[^A-Za-z0-9._-]+", "-", scheme).strip("-")
    if not label or label.startswith("."): raise ValueError(f"bad scheme name {scheme!r}")
    return label

def key_for(data, scheme, prefix=DEFAULT_PREFIX):
    return f"{prefix}{scheme_label(scheme)}/{digest(data)}"

def _check(receipt, data):
    if len(data) != receipt.size or digest(data) != receipt.sha256:
        raise IntegrityError(f"{receipt.key}: stored object does not match its receipt")
    return data

class LocalStore:
    """Folder backend. Write-once: an existing key is never overwritten."""
    def __init__(self, root=DEFAULT_LOCAL, prefix=DEFAULT_PREFIX):
        self.root, self.prefix = pathlib.Path(root), prefix
    def _path(self, key):
        p = (self.root / key).resolve()
        if self.root.resolve() not in p.parents: raise ValueError(f"key escapes the store: {key!r}")
        return p
    def put(self, data, scheme):
        data = bytes(data); key = key_for(data, scheme, self.prefix); p = self._path(key)
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".part"); tmp.write_bytes(data); tmp.replace(p)
        return Receipt(key, digest(data), len(data), "", "local")
    def get(self, receipt):
        p = self._path(receipt.key)
        if not p.exists(): raise KeyError(receipt.key)
        return _check(receipt, p.read_bytes())

class S3Store:
    """Amazon S3 backend. Uploads carry a SHA-256 checksum that S3 verifies on arrival; server-side encryption (SSE-S3) is requested
    on every object; if lock_days is set, each object gets an Object Lock retention (the bucket must have Object Lock enabled)."""
    def __init__(self, bucket, region=DEFAULT_REGION, prefix=DEFAULT_PREFIX, lock_days=None, lock_mode="GOVERNANCE", client=None):
        if client is None:
            import boto3
            client = boto3.client("s3", region_name=region)
        self.s3, self.bucket, self.prefix, self.lock_days, self.lock_mode = client, bucket, prefix, lock_days, lock_mode
    def _exists(self, key):
        from botocore.exceptions import ClientError
        try:
            return self.s3.head_object(Bucket=self.bucket, Key=key)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"): return None
            raise
    def put(self, data, scheme):
        data = bytes(data); key = key_for(data, scheme, self.prefix)
        head = self._exists(key)                              # content-addressed: same key = same bytes, nothing to upload
        if head is not None:
            return Receipt(key, digest(data), len(data), head.get("VersionId") or "", "s3")
        args = dict(Bucket=self.bucket, Key=key, Body=data, ServerSideEncryption="AES256", ChecksumAlgorithm="SHA256",
                    ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode())
        if self.lock_days:
            args.update(ObjectLockMode=self.lock_mode,
                        ObjectLockRetainUntilDate=datetime.now(timezone.utc) + timedelta(days=self.lock_days))
        resp = self.s3.put_object(**args)
        return Receipt(key, digest(data), len(data), resp.get("VersionId") or "", "s3")
    def get(self, receipt):
        from botocore.exceptions import ClientError
        args = dict(Bucket=self.bucket, Key=receipt.key)
        if receipt.version_id: args["VersionId"] = receipt.version_id
        try:
            data = self.s3.get_object(**args)["Body"].read()
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "NoSuchVersion", "404"): raise KeyError(receipt.key) from e
            raise
        return _check(receipt, data)

def create_bucket(client, bucket, region=DEFAULT_REGION, object_lock=True, lock_days=None, lock_mode="GOVERNANCE"):
    """Private, versioned, encrypted bucket. Object Lock can only be switched on at creation. lock_days sets a default retention
    (GOVERNANCE mode can be lifted by an admin with special permission; COMPLIANCE cannot be lifted by anyone, root included,
    until it expires: use it only when you mean it)."""
    args = dict(Bucket=bucket, ObjectLockEnabledForBucket=bool(object_lock))
    if region != "us-east-1": args["CreateBucketConfiguration"] = {"LocationConstraint": region}
    client.create_bucket(**args)
    client.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(
        BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True))
    client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    client.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": True}]})
    if object_lock and lock_days:
        client.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": lock_mode, "Days": int(lock_days)}}})

def upload_csv(store, csv_path):
    """Upload every ciphertext of encryption.py's store file (columns scheme, pid, step, ciphertext as base64). Returns a list of
    {pid, step, scheme, receipt}: the pid/step mapping is what the ledger would hold next to each receipt; it never goes to S3."""
    import pandas as pd
    df = pd.read_csv(csv_path); missing = {"scheme", "pid", "step", "ciphertext"} - set(df.columns)
    if missing: raise ValueError(f"{csv_path}: missing columns {sorted(missing)}")
    out = []
    for r in df.itertuples(index=False):
        try: ct = base64.b64decode(str(r.ciphertext), validate=True)
        except binascii.Error as e: raise ValueError(f"row pid={r.pid} step={r.step}: ciphertext is not base64") from e
        out.append(dict(pid=r.pid, step=int(r.step), scheme=str(r.scheme), receipt=store.put(ct, str(r.scheme)).to_dict()))
    return out

def verify_all(store, entries):
    """Fetch every receipt's object and check it. Returns (ok count, [problem strings])."""
    ok, problems = 0, []
    for e in entries:
        rc = Receipt.from_dict(e["receipt"])
        try: store.get(rc); ok += 1
        except (IntegrityError, KeyError) as err: problems.append(f"{rc.key}: {type(err).__name__} {err}")
    return ok, problems

def _store_from_args(a):
    if a.bucket: return S3Store(a.bucket, a.region, lock_days=getattr(a, "lock_days", None))
    return LocalStore(a.local or DEFAULT_LOCAL)

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0]); sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-bucket", help="create a private, versioned, encrypted bucket (Object Lock on)")
    c.add_argument("--bucket", required=True); c.add_argument("--region", default=DEFAULT_REGION)
    c.add_argument("--lock-days", type=int, help="default retention in days (GOVERNANCE mode); omit for none")
    c.add_argument("--no-object-lock", action="store_true")
    for name, hlp in (("upload-csv", "upload encryption.py's ciphertext CSV"), ("verify", "re-check every stored object")):
        p = sub.add_parser(name, help=hlp)
        g = p.add_mutually_exclusive_group(); g.add_argument("--bucket"); g.add_argument("--local", help=f"folder (default {DEFAULT_LOCAL})")
        p.add_argument("--region", default=DEFAULT_REGION)
        if name == "upload-csv":
            p.add_argument("--csv", required=True); p.add_argument("--out", default="receipts.json")
            p.add_argument("--lock-days", type=int, help="per-object retention (bucket must have Object Lock)")
        else:
            p.add_argument("--receipts", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "create-bucket":
        import boto3
        create_bucket(boto3.client("s3", region_name=a.region), a.bucket, a.region, not a.no_object_lock, a.lock_days)
        print(f"created s3://{a.bucket} in {a.region}: private, versioned, SSE-S3"
              + ("" if a.no_object_lock else ", Object Lock on") + (f", default retention {a.lock_days} d" if a.lock_days else ""))
        return 0
    store = _store_from_args(a)
    if a.cmd == "upload-csv":
        entries = upload_csv(store, a.csv)
        pathlib.Path(a.out).write_text(json.dumps(entries, indent=1), encoding="utf-8")
        print(f"stored {len(entries)} ciphertexts ({len({e['receipt']['key'] for e in entries})} distinct objects); receipts -> {a.out}")
        return 0
    entries = json.loads(pathlib.Path(a.receipts).read_text(encoding="utf-8"))
    ok, problems = verify_all(store, entries)
    print(f"{ok}/{len(entries)} objects match their receipts"); [print("  " + p) for p in problems]
    return 1 if problems else 0

if __name__ == "__main__":
    sys.exit(main())
