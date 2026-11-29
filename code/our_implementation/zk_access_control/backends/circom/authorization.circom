pragma circom 2.1.6;

// ZK authorisation proof for the access-control layer (see ../../DESIGN_NOTES.md, "Prototype specification").
// Proves, without revealing s, k_e, the policy or its salt:
//   1. SHA256(s) = p                                   consent commitment (paper Eq 6 / 7 / 17), s never sent
//   2. SHA256(s || nonce) = nullifier                  proof bound to one verifier-issued challenge
//   3. SHA256(SHA256(k_e) || role || R || a || t_e || salt) is one of the patient's on-chain commitments
//   4. R = R_req, a = a_req, t_e > now                 policy covers this request and has not expired
//   5. the policy's entity is SHA256(k_e)              only the holder of k_e can use the policy
// 256-bit values travel as two 128-bit field elements (hi = first 16 bytes, lo = last 16 bytes).
// Bit arrays are MSB-first per byte, as circomlib's Sha256 expects.

include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";

// 256 MSB-first bits -> (hi, lo) 128-bit limbs.
template BitsToLimbs() {
    signal input bits[256];
    signal output hi;
    signal output lo;
    component h = Bits2Num(128);
    component l = Bits2Num(128);
    for (var i = 0; i < 128; i++) {
        h.in[i] <== bits[127 - i];   // Bits2Num is LSB-first
        l.in[i] <== bits[255 - i];
    }
    hi <== h.out;
    lo <== l.out;
}

// (hi, lo) 128-bit limbs -> 256 MSB-first bits (also range-checks both limbs).
template LimbsToBits() {
    signal input hi;
    signal input lo;
    signal output bits[256];
    component h = Num2Bits(128);
    component l = Num2Bits(128);
    h.in <== hi;
    l.in <== lo;
    for (var i = 0; i < 128; i++) {
        bits[127 - i] <== h.out[i];
        bits[255 - i] <== l.out[i];
    }
}

// n-bit unsigned integer -> n MSB-first bits (range-checks the value).
template NumToBitsBE(n) {
    signal input in;
    signal output bits[n];
    component b = Num2Bits(n);
    b.in <== in;
    for (var i = 0; i < n; i++) {
        bits[n - 1 - i] <== b.out[i];
    }
}

template AssertBits(n) {
    signal input in[n];
    for (var i = 0; i < n; i++) {
        in[i] * (in[i] - 1) === 0;
    }
}

template Authorization(N) {
    // ---------- private witness ----------
    signal input s[256];         // consent secret (paper Eq 5)
    signal input k_e[256];       // requester key; entity id e = SHA256(k_e)
    signal input salt[256];      // policy-commitment salt
    signal input role;           // u32
    signal input resource;       // u32
    signal input access;         // u32
    signal input expiry;         // u64
    signal input sel[N];         // one-hot: which on-chain commitment is ours

    // ---------- public inputs ----------
    signal input p_hi;
    signal input p_lo;
    signal input nonce_hi;
    signal input nonce_lo;
    signal input now;
    signal input resource_req;
    signal input access_req;
    signal input nul_hi;
    signal input nul_lo;
    signal input c_hi[N];
    signal input c_lo[N];

    component bs = AssertBits(256);  bs.in <== s;
    component bk = AssertBits(256);  bk.in <== k_e;
    component bt = AssertBits(256);  bt.in <== salt;

    // 1. SHA256(s) = p
    component hp = Sha256(256);
    hp.in <== s;
    component pl = BitsToLimbs();
    pl.bits <== hp.out;
    pl.hi === p_hi;
    pl.lo === p_lo;

    // 2. SHA256(s || nonce) = nullifier
    component nb = LimbsToBits();
    nb.hi <== nonce_hi;
    nb.lo <== nonce_lo;
    component hn = Sha256(512);
    for (var i = 0; i < 256; i++) {
        hn.in[i] <== s[i];
        hn.in[256 + i] <== nb.bits[i];
    }
    component nl = BitsToLimbs();
    nl.bits <== hn.out;
    nl.hi === nul_hi;
    nl.lo === nul_lo;

    // 5. entity id e = SHA256(k_e), used inside the policy below
    component he = Sha256(256);
    he.in <== k_e;

    // 3. c = SHA256(e || role || R || a || t_e || salt)   (256 + 32 + 32 + 32 + 64 + 256 = 672 bits)
    component rb = NumToBitsBE(32);  rb.in <== role;
    component Rb = NumToBitsBE(32);  Rb.in <== resource;
    component ab = NumToBitsBE(32);  ab.in <== access;
    component tb = NumToBitsBE(64);  tb.in <== expiry;
    component hc = Sha256(672);
    for (var i = 0; i < 256; i++) { hc.in[i] <== he.out[i]; }
    for (var i = 0; i < 32; i++)  { hc.in[256 + i] <== rb.bits[i]; }
    for (var i = 0; i < 32; i++)  { hc.in[288 + i] <== Rb.bits[i]; }
    for (var i = 0; i < 32; i++)  { hc.in[320 + i] <== ab.bits[i]; }
    for (var i = 0; i < 64; i++)  { hc.in[352 + i] <== tb.bits[i]; }
    for (var i = 0; i < 256; i++) { hc.in[416 + i] <== salt[i]; }
    component cl = BitsToLimbs();
    cl.bits <== hc.out;

    // commitment is one of the N on-chain commitments (one-hot selector hides which)
    signal acc_hi[N + 1];
    signal acc_lo[N + 1];
    signal sum[N + 1];
    acc_hi[0] <== 0;
    acc_lo[0] <== 0;
    sum[0] <== 0;
    for (var i = 0; i < N; i++) {
        sel[i] * (sel[i] - 1) === 0;
        acc_hi[i + 1] <== acc_hi[i] + sel[i] * c_hi[i];
        acc_lo[i + 1] <== acc_lo[i] + sel[i] * c_lo[i];
        sum[i + 1] <== sum[i] + sel[i];
    }
    sum[N] === 1;
    acc_hi[N] === cl.hi;
    acc_lo[N] === cl.lo;

    // 4. policy covers the request and has not expired
    resource === resource_req;
    access === access_req;
    component nowBits = Num2Bits(64);   // range-check `now` for LessThan
    nowBits.in <== now;
    component fresh = LessThan(64);
    fresh.in[0] <== now;
    fresh.in[1] <== expiry;
    fresh.out === 1;
}

component main {public [p_hi, p_lo, nonce_hi, nonce_lo, now, resource_req, access_req, nul_hi, nul_lo, c_hi, c_lo]} = Authorization(8);
