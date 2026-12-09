# Michael Lam and Dillon Li
# Cryptography and Network Security
# Fall 2026
# Hand-written SHA-256, HMAC, S-DES, ECC, ECDSA, ECIES, RSA, and Paillier.

import math
import os

# our rng. os.urandom only seeds it, then it's a sha256 counter.

class RNG:
    def __init__(self, seed=None):
        if seed is None:
            seed = os.urandom(32)
        if len(seed) != 32:
            seed = sha256(seed)
        self.key = seed
        self.counter = 0

    def _block(self):
        block = sha256(self.key + self.counter.to_bytes(8, "big"))
        self.counter += 1
        return block

    def bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out += self._block()
        self.key = sha256(self.key + bytes(out))
        return bytes(out[:n])

    def randbits(self, bits):
        if bits <= 0:
            raise ValueError("bits")
        raw = self.bytes((bits + 7) // 8)
        value = int.from_bytes(raw, "big")
        extra = len(raw) * 8 - bits
        if extra:
            value >>= extra
        return value

    def randbelow(self, n):
        if n <= 1:
            raise ValueError("n")
        width = n.bit_length()
        while True:
            value = self.randbits(width)
            if value < n:
                return value

    def scalar(self, order):
        # an ecc private key has to land in 1 .. order-1.
        return self.randbelow(order - 1) + 1


# sha256 and hmac, written out. no hashlib.

_SHA_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

# pad to 512-bit blocks, then the usual 64 rounds.
def sha256(data):
    h0 = 0x6a09e667
    h1 = 0xbb67ae85
    h2 = 0x3c6ef372
    h3 = 0xa54ff53a
    h4 = 0x510e527f
    h5 = 0x9b05688c
    h6 = 0x1f83d9ab
    h7 = 0x5be0cd19
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) * 8) % 512 != 448:
        msg.append(0)
    msg += bit_len.to_bytes(8, "big")
    for off in range(0, len(msg), 64):
        w = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], "big") for i in range(16)]
        for i in range(16, 64):
            s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for i in range(64):
            s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
            t1 = (h + s1 + ch + _SHA_K[i] + w[i]) & 0xFFFFFFFF
            s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & 0xFFFFFFFF
            h = g
            g = f
            f = e
            e = (d + t1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (t1 + t2) & 0xFFFFFFFF
        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF
        h5 = (h5 + f) & 0xFFFFFFFF
        h6 = (h6 + g) & 0xFFFFFFFF
        h7 = (h7 + h) & 0xFFFFFFFF
    return b"".join(x.to_bytes(4, "big") for x in (h0, h1, h2, h3, h4, h5, h6, h7))

# inner pad 0x36, outer pad 0x5c.
def hmac_sha256(key, message):
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    inner = bytes(b ^ 0x36 for b in key)
    outer = bytes(b ^ 0x5c for b in key)
    return sha256(outer + sha256(inner + message))

# compare every byte. don't bail out on the first mismatch.
def ct_equal(a, b):
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

def xor_bytes(a, b):
    if len(a) != len(b):
        raise ValueError("length")
    return bytes(x ^ y for x, y in zip(a, b))

# the keystream we xor the premaster with.
def sha256_ctr(key, nonce, n):
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += sha256(key + nonce + counter.to_bytes(4, "big"))
        counter += 1
    return bytes(out[:n])


rng = RNG()

# S-DES. 8-bit blocks, 10-bit key.

_S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]
_S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]

def _permute(bits, table):
    result = ""
    for num in table:
        result += bits[num - 1]
    return result

def _left_shift(bits, n):
    return bits[n:] + bits[:n]

def _sdes_xor(bits1, bits2):
    result = ""
    for i in range(len(bits1)):
        result += "0" if bits1[i] == bits2[i] else "1"
    return result

def _sbox(slice_bits, table):
    row = int(slice_bits[0] + slice_bits[3], 2)
    col = int(slice_bits[1] + slice_bits[2], 2)
    return ["00", "01", "10", "11"][table[row][col]]

def _ffunction(bits, key):
    bits = _permute(bits, [4, 1, 2, 3, 2, 3, 4, 1])
    bits = _sdes_xor(bits, key)
    combined = _sbox(bits[:4], _S0) + _sbox(bits[4:], _S1)
    return _permute(combined, [2, 4, 3, 1])

def sdes_round_keys(key):
    temp = _permute(key, [3, 5, 2, 7, 4, 10, 1, 9, 8, 6])
    left = _left_shift(temp[:5], 1)
    right = _left_shift(temp[5:], 1)
    k1 = _permute(left + right, [6, 3, 7, 4, 8, 5, 10, 9])
    left = _left_shift(left, 2)
    right = _left_shift(right, 2)
    k2 = _permute(left + right, [6, 3, 7, 4, 8, 5, 10, 9])
    return k1, k2

def sdes_encrypt_block(plaintext, key):
    k1, k2 = sdes_round_keys(key)
    block = _permute(plaintext, [2, 6, 3, 1, 4, 8, 5, 7])
    left, right = block[:4], block[4:]
    left, right = right, _sdes_xor(left, _ffunction(right, k1))
    left = _sdes_xor(left, _ffunction(right, k2))
    return _permute(left + right, [4, 1, 3, 5, 7, 2, 8, 6])

def sdes_decrypt_block(ciphertext, key):
    k1, k2 = sdes_round_keys(key)
    block = _permute(ciphertext, [2, 6, 3, 1, 4, 8, 5, 7])
    left, right = block[:4], block[4:]
    left, right = right, _sdes_xor(left, _ffunction(right, k2))
    left = _sdes_xor(left, _ffunction(right, k1))
    return _permute(left + right, [4, 1, 3, 5, 7, 2, 8, 6])

# one byte is one block. xor with the last ciphertext, then encrypt.
def sdes_cbc_encrypt(data, key, iv):
    prev = iv
    out = bytearray()
    for byte in data:
        block = format(byte, "08b")
        prev = sdes_encrypt_block(_sdes_xor(block, prev), key)
        out.append(int(prev, 2))
    return bytes(out)

# undo cbc. the previous ciphertext byte is the next iv.
def sdes_cbc_decrypt(data, key, iv):
    prev = iv
    out = bytearray()
    for byte in data:
        block = format(byte, "08b")
        plain = _sdes_xor(sdes_decrypt_block(block, key), prev)
        out.append(int(plain, 2))
        prev = block
    return bytes(out)

# elliptic curve point addition on secp256k1.

class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y

    def __eq__(self, other):
        return isinstance(other, Point) and self.x == other.x and self.y == other.y

    def __repr__(self):
        return "Point(%d, %d)" % (self.x, self.y)

class Curve:
    def __init__(self, p, a, b, n, gx, gy, name):
        self.p = p
        self.a = a % p
        self.b = b % p
        self.n = n
        self.G = Point(gx, gy)
        self.name = name
        if not self.on_curve(self.G):
            raise ValueError(name + " generator is not on the curve")

    def on_curve(self, P):
        if P is None:
            return False
        if not (0 <= P.x < self.p and 0 <= P.y < self.p):
            return False
        left = (P.y * P.y) % self.p
        right = (P.x * P.x * P.x + self.a * P.x + self.b) % self.p
        return left == right

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        if P.x == Q.x and (P.y + Q.y) % self.p == 0:
            return None
        if P.x == Q.x and P.y == Q.y:
            if P.y == 0:
                return None
            lam = (3 * P.x * P.x + self.a) * pow(2 * P.y, -1, self.p) % self.p
        else:
            lam = (Q.y - P.y) * pow((Q.x - P.x) % self.p, -1, self.p) % self.p
        x3 = (lam * lam - P.x - Q.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        return Point(x3, y3)

    def mul(self, k, P):
        if k < 0:
            raise ValueError("scalar")
        result = None
        addend = P
        while k:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result


# cofactor is 1, so "on the curve" means the order is n.
SECP = Curve(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    name="secp256k1",
)

def encode_point(P):
    return P.x.to_bytes(32, "big") + P.y.to_bytes(32, "big")

# hash the message, pick a fresh k, normal ecdsa from there.
def ecdsa_sign(sk, message, random_source=None):
    source = rng if random_source is None else random_source
    z = int.from_bytes(sha256(message), "big") % SECP.n
    while True:
        k = source.scalar(SECP.n)
        R = SECP.mul(k, SECP.G)
        r = R.x % SECP.n
        if r == 0:
            continue
        s = pow(k, -1, SECP.n) * (z + r * sk) % SECP.n
        if s == 0:
            continue
        return r, s

# check that signature against the pinned public point.
def ecdsa_verify(pub, message, r, s):
    if pub is None or not SECP.on_curve(pub):
        return False
    if not (1 <= r < SECP.n and 1 <= s < SECP.n):
        return False
    z = int.from_bytes(sha256(message), "big") % SECP.n
    w = pow(s, -1, SECP.n)
    u1 = z * w % SECP.n
    u2 = r * w % SECP.n
    X = SECP.add(SECP.mul(u1, SECP.G), SECP.mul(u2, pub))
    if X is None:
        return False
    return X.x % SECP.n == r

# fresh scalar makes this IND-CPA. checking the mac before decrypt makes it IND-CCA.

def _shared_keys(shared, c1):
    material = b"dh" + shared.x.to_bytes(32, "big") + encode_point(c1)
    enc_key = sha256(b"enc" + material)
    mac_key = sha256(b"mac" + material)
    return enc_key, mac_key

def ecies_encrypt(pub, plaintext, random_source=None):
    source = rng if random_source is None else random_source
    if not SECP.on_curve(pub):
        raise ValueError("public key")
    k = source.scalar(SECP.n)
    c1 = SECP.mul(k, SECP.G)
    shared = SECP.mul(k, pub)
    enc_key, mac_key = _shared_keys(shared, c1)
    stream = sha256_ctr(enc_key, encode_point(c1), len(plaintext))
    ct = xor_bytes(plaintext, stream)
    tag = hmac_sha256(mac_key, encode_point(c1) + ct)
    return c1, ct, tag

# wrong tag and we return nothing. no plaintext leaks out.
def ecies_decrypt(sk, c1, ct, tag):
    if not SECP.on_curve(c1):
        return None
    shared = SECP.mul(sk, c1)
    if shared is None:
        return None
    enc_key, mac_key = _shared_keys(shared, c1)
    expect = hmac_sha256(mac_key, encode_point(c1) + ct)
    if not ct_equal(expect, tag):
        return None
    stream = sha256_ctr(enc_key, encode_point(c1), len(ct))
    return xor_bytes(ct, stream)

# textbook rsa. same message always encrypts the same, so the nonce has to be random.

_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]


# miller-rabin, 16 rounds, after throwing out multiples of the primes up to 31.
def is_prime(n, random_source=None, rounds=16):
    source = rng if random_source is None else random_source
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = source.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        witness_ok = False
        for _r in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                witness_ok = True
                break
        if not witness_ok:
            return False
    return True

def random_prime(bits, random_source=None):
    source = rng if random_source is None else random_source
    while True:
        cand = source.randbits(bits)
        cand |= (1 << (bits - 1)) | 1
        if is_prime(cand, source):
            return cand

def rsa_keygen(bits, random_source=None, e=65537):
    source = rng if random_source is None else random_source
    while True:
        p = random_prime(bits, source)
        q = random_prime(bits, source)
        if p == q:
            continue
        if math.gcd(e, p - 1) != 1 or math.gcd(e, q - 1) != 1:
            continue
        n = p * q
        d = pow(e, -1, (p - 1) * (q - 1))
        return {"p": p, "q": q, "n": n, "e": e, "d": d}

def rsa_from_primes(p, q, e=65537):
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    return {"p": p, "q": q, "n": n, "e": e, "d": d}

# c = m^e mod n.
def rsa_encrypt(m, e, n):
    if not (0 <= m < n):
        raise ValueError("rsa plaintext range")
    return pow(m, e, n)

def rsa_decrypt(c, d, n):
    return pow(c, d, n)

# multiply two ciphertexts and you added the plaintexts.

def paillier_from_primes(p, q):
    if p == q or not is_prime(p) or not is_prime(q):
        raise ValueError("paillier primes")
    n = p * q
    if math.gcd(n, (p - 1) * (q - 1)) != 1:
        raise ValueError("gcd(n, phi(n))")
    g = n + 1
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    n2 = n * n
    l_value = (pow(g, lam, n2) - 1) // n
    mu = pow(l_value, -1, n)
    return {"p": p, "q": q, "n": n, "g": g, "lam": lam, "mu": mu}

def paillier_keygen(bits, random_source=None):
    source = rng if random_source is None else random_source
    while True:
        p = random_prime(bits, source)
        q = random_prime(bits, source)
        if p == q or math.gcd(p * q, (p - 1) * (q - 1)) != 1:
            continue
        return paillier_from_primes(p, q)

# g^m * r^n mod n^2, with r coprime to n.
def paillier_encrypt(m, key, random_source=None):
    source = rng if random_source is None else random_source
    n = key["n"]
    if not (0 <= m < n):
        raise ValueError("paillier plaintext range")
    n2 = n * n
    while True:
        r = source.randbelow(n - 1) + 1
        if math.gcd(r, n) == 1:
            break
    return (pow(key["g"], m, n2) * pow(r, n, n2)) % n2

# L(c^lambda mod n^2) * mu mod n.
def paillier_decrypt(c, key):
    n = key["n"]
    n2 = n * n
    l_value = (pow(c, key["lam"], n2) - 1) // n
    return l_value * key["mu"] % n

# this is how a deposit updates the encrypted balance.
def paillier_add(c1, c2, key):
    n2 = key["n"] * key["n"]
    return (c1 * c2) % n2

# a withdraw is the same idea, times the inverse ciphertext.
def paillier_sub(c_balance, c_amount, key):
    n2 = key["n"] * key["n"]
    return c_balance * pow(c_amount, -1, n2) % n2

# rebuild the public keys and check the saved balance still decrypts.
def public_from_secrets(secrets):
    sign_pub = SECP.mul(secrets["sign_sk"], SECP.G)
    enc_pub = SECP.mul(secrets["enc_sk"], SECP.G)
    rsa = rsa_from_primes(secrets["rsa_p"], secrets["rsa_q"])
    pail = paillier_from_primes(secrets["paillier_p"], secrets["paillier_q"])
    opened = paillier_decrypt(secrets["enc_balance"], pail)
    if opened != secrets["balance"]:
        raise ValueError("stored balance does not match the Paillier ciphertext")
    return {
        "sign_pub": sign_pub,
        "enc_pub": enc_pub,
        "rsa": rsa,
        "pail": pail,
    }


# known vectors, then a couple of round trips.
def self_test():
    print("SHA-256 empty:", sha256(b"").hex())
    print("SHA-256 abc  :", sha256(b"abc").hex())
    empty_ok = sha256(b"") == bytes.fromhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    abc_ok = sha256(b"abc") == bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    print("SHA-256 test vectors:", "pass" if empty_ok and abc_ok else "FAIL")

    mac = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")
    mac_ok = mac == bytes.fromhex("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")
    print("HMAC-SHA256 test vector:", "pass" if mac_ok else "FAIL")

    block = sdes_encrypt_block("00101000", "1100011110")
    back = sdes_decrypt_block(block, "1100011110")
    sdes_ok = block == "10001010" and back == "00101000"
    print("S-DES vector (00101000 -> 10001010):", "pass" if sdes_ok else "FAIL")
    sample = sdes_cbc_encrypt(b"deposit", "1100011110", "00000000")
    cbc_ok = sdes_cbc_decrypt(sample, "1100011110", "00000000") == b"deposit"
    print("S-DES CBC round trip:", "pass" if cbc_ok else "FAIL")

    print("checking secp256k1 order (n*G should be the point at infinity)...")
    order_ok = SECP.mul(SECP.n, SECP.G) is None
    print("secp256k1 order check:", "pass" if order_ok else "FAIL")

    sk = rng.scalar(SECP.n)
    pub = SECP.mul(sk, SECP.G)
    r, s = ecdsa_sign(sk, b"bank hello")
    good_sig = ecdsa_verify(pub, b"bank hello", r, s)
    bad_sig = ecdsa_verify(pub, b"bank hellp", r, s)
    print("ECDSA sign and verify:", "pass" if good_sig and not bad_sig else "FAIL")

    message = b"premaster-message"
    c1e, cte, tag = ecies_encrypt(pub, message)
    c1b, ctb, tagb = ecies_encrypt(pub, message)
    opened_e = ecies_decrypt(sk, c1e, cte, tag)
    flipped = bytes([cte[0] ^ 0x01]) + cte[1:]
    rejected = ecies_decrypt(sk, c1e, flipped, tag) is None
    differ = encode_point(c1e) + cte + tag != encode_point(c1b) + ctb + tagb
    print("GRADUATE ECIES fresh ciphertext and reject modified ciphertext:", "pass" if opened_e == message and rejected and differ else "FAIL")

    small_rsa = rsa_from_primes(3, 11, e=7)
    small_c = rsa_encrypt(5, small_rsa["e"], small_rsa["n"])
    small_m = rsa_decrypt(small_c, small_rsa["d"], small_rsa["n"])
    print("textbook RSA (p=3, q=11, e=7, M=5, C=%d):" % small_c, "pass" if small_c == 14 and small_m == 5 else "FAIL")
    c_a = rsa_encrypt(2, small_rsa["e"], small_rsa["n"])
    c_b = rsa_encrypt(3, small_rsa["e"], small_rsa["n"])
    c_ab = (c_a * c_b) % small_rsa["n"]
    homo = rsa_decrypt(c_ab, small_rsa["d"], small_rsa["n"])
    print("RSA homomorphism Enc(2)*Enc(3)=Enc(6):", "pass" if homo == 6 else "FAIL")

    tiny = paillier_from_primes(5, 7)
    enc4 = paillier_encrypt(4, tiny)
    enc6 = paillier_encrypt(6, tiny)
    enc_sum = paillier_add(enc4, enc6, tiny)
    paillier_ok = paillier_decrypt(enc4, tiny) == 4 and paillier_decrypt(enc_sum, tiny) == 10
    print("Paillier homomorphism Enc(4)+Enc(6)=Enc(10):", "pass" if paillier_ok else "FAIL")

    checks = [empty_ok, abc_ok, mac_ok, sdes_ok, cbc_ok, order_ok, good_sig and not bad_sig,
              opened_e == message and rejected and differ, small_c == 14 and small_m == 5,
              homo == 6, paillier_ok]
    print("all cipher checks passed" if all(checks) else "A CHECK FAILED")
    return all(checks)


if __name__ == "__main__":
    raise SystemExit(0 if self_test() else 1)
