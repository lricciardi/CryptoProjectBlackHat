# Michael Lam and Dillon Li
# Cryptography and Network Security
# Fall 2026
#
# Handshake, then sealed records.
#
# Deposit, withdraw, and balance use those records after that.

import json
import socket

from ciphers import (
    Point,
    SECP,
    ct_equal,
    ecdsa_sign,
    ecdsa_verify,
    ecies_decrypt,
    ecies_encrypt,
    hmac_sha256,
    rng,
    rsa_decrypt,
    rsa_encrypt,
    sdes_cbc_decrypt,
    sdes_cbc_encrypt,
    sha256,
)

HOST = "127.0.0.1"
PORT = 5055


class AuthError(Exception):
    pass


# 4-byte length first, so the other side knows when to stop reading.
def send_msg(sock, payload):
    if len(payload) > 1_000_000:
        raise AuthError("message too large")
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


# a recv can come back short, so keep going until we have n bytes.
def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


# one framed message: length, then the payload.
def recv_msg(sock):
    n = int.from_bytes(_recv_exact(sock, 4), "big")
    if n > 1_000_000:
        raise ConnectionError("message too large")
    return _recv_exact(sock, n)


# these are the exact bytes the bank signs.
def _hello_message(client_random, server_random):
    return b"v1" + client_random + server_random


# S-DES only has a 10-bit key, so we take the top 10 bits.
def _sdes_key(digest):
    value = int.from_bytes(digest, "big") >> (256 - 10)
    return format(value, "010b")


# keys for this session, plus a counter for each direction.
class Session:

    def __init__(self, mac_key, sdes_key):
        self.mac_key = mac_key
        self.sdes_key = sdes_key
        self.send_seq = 0
        self.recv_seq = 0

    def fingerprint(self):
        # short id both sides print. not the key itself.
        return sha256(b"fp" + self.mac_key)[:4].hex()

    # encrypt, then MAC the sequence, the iv, and the ciphertext.
    def seal(self, plaintext):
        if len(plaintext) > 8192:
            raise AuthError("plaintext too large")
        iv_byte = rng.bytes(1)
        body = sdes_cbc_encrypt(plaintext, self.sdes_key, format(iv_byte[0], "08b"))
        seqb = self.send_seq.to_bytes(8, "big")
        tag = hmac_sha256(self.mac_key, seqb + iv_byte + body)
        self.send_seq += 1
        return seqb + iv_byte + body + tag

    # mac and sequence have to match before we decrypt.
    def open(self, record):
        # 8 byte sequence, 1 byte iv, ciphertext, 32 byte tag.
        if len(record) < 41:
            raise AuthError("short record")
        seqb = record[:8]
        iv_byte = record[8:9]
        tag = record[-32:]
        body = record[9:-32]
        expect = hmac_sha256(self.mac_key, seqb + iv_byte + body)
        # check the tag first. junk never gets decrypted.
        if not ct_equal(tag, expect):
            raise AuthError("record mac failed")
        seq = int.from_bytes(seqb, "big")
        if seq != self.recv_seq:
            raise AuthError("bad sequence number")
        self.recv_seq += 1
        return sdes_cbc_decrypt(body, self.sdes_key, format(iv_byte[0], "08b"))


# both sides hash the same secrets into the same two keys.
def derive_session(rsa_nonce, premaster, client_random, server_random):
    master = sha256(b"master" + premaster + rsa_nonce + client_random + server_random)
    mac_key = sha256(b"mac" + master)
    sdes_key = _sdes_key(sha256(b"sdes" + master))
    return Session(mac_key, sdes_key)


# toss the point if it isn't actually on the curve.
def _point_from_hex(x_hex, y_hex):
    P = Point(int(x_hex, 16), int(y_hex, 16))
    if not SECP.on_curve(P):
        raise AuthError("point is not on secp256k1")
    return P


# bank's half of the handshake.
def handshake_server(conn, sign_sk, enc_sk, rsa):
    transcript = []
    raw = recv_msg(conn)
    transcript.append(raw)
    hello = json.loads(raw.decode())
    if hello.get("type") != "client_hello":
        raise AuthError("expected client hello")
    client_random = bytes.fromhex(hello["client_random"])
    if len(client_random) != 32:
        raise AuthError("client random")
    print("client hello accepted", flush=True)

    server_random = rng.bytes(32)
    signed = _hello_message(client_random, server_random)
    r, s = ecdsa_sign(sign_sk, signed)
    reply = {
        "type": "server_hello",
        "server_random": server_random.hex(),
        "sig_r": format(r, "x"),
        "sig_s": format(s, "x"),
    }
    raw_reply = json.dumps(reply).encode()
    send_msg(conn, raw_reply)
    transcript.append(raw_reply)
    print("server hello signed and sent", flush=True)

    raw_kx = recv_msg(conn)
    transcript.append(raw_kx)
    kx = json.loads(raw_kx.decode())
    if kx.get("type") != "client_key_exchange":
        raise AuthError("expected key exchange")
    # bad ECIES tag, no session. that's the IND-CCA part.
    c1 = _point_from_hex(kx["ecies_x"], kx["ecies_y"])
    ct = bytes.fromhex(kx["ecies_ct"])
    tag = bytes.fromhex(kx["ecies_tag"])
    premaster = ecies_decrypt(enc_sk, c1, ct, tag)
    if premaster is None or len(premaster) != 32:
        raise AuthError("ECIES premaster rejected")
    print("GRADUATE ECIES premaster accepted (IND-CCA)", flush=True)

    rsa_int = rsa_decrypt(int(kx["rsa"], 16), rsa["d"], rsa["n"])
    if rsa_int >= 2 ** 256:
        raise AuthError("rsa nonce")
    rsa_nonce = rsa_int.to_bytes(32, "big")
    print("textbook RSA nonce decrypted", flush=True)

    session = derive_session(rsa_nonce, premaster, client_random, server_random)
    transcript_bytes = b"".join(transcript)
    expect = hmac_sha256(session.mac_key, b"client" + sha256(transcript_bytes))
    body = session.open(recv_msg(conn))
    if len(body) != 35 or body[:3] != b"FIN" or not ct_equal(body[3:], expect):
        raise AuthError("client finished")
    server_token = hmac_sha256(session.mac_key, b"server" + sha256(transcript_bytes + body))
    send_msg(conn, session.seal(b"FIN" + server_token))
    print("finished messages checked", flush=True)
    print("fingerprint", session.fingerprint(), flush=True)
    return session


# ATM's half. a bad signature stops us here.
def handshake_client(sock, sign_pub, enc_pub, rsa_n, rsa_e):
    transcript = []
    client_random = rng.bytes(32)
    hello = {"type": "client_hello", "client_random": client_random.hex()}
    raw = json.dumps(hello).encode()
    send_msg(sock, raw)
    transcript.append(raw)
    print("sent client hello", flush=True)

    raw_reply = recv_msg(sock)
    transcript.append(raw_reply)
    reply = json.loads(raw_reply.decode())
    if reply.get("type") != "server_hello":
        raise AuthError("expected server hello")
    server_random = bytes.fromhex(reply["server_random"])
    if len(server_random) != 32:
        raise AuthError("server random")
    signed = _hello_message(client_random, server_random)
    r = int(reply["sig_r"], 16)
    s = int(reply["sig_s"], 16)
    if not ecdsa_verify(sign_pub, signed, r, s):
        raise AuthError("server signature failed")
    print("verified bank ECDSA signature", flush=True)

    premaster = rng.bytes(32)
    rsa_nonce = rng.bytes(32)
    # premaster goes out under ECIES, nonce under textbook RSA.
    c1, ct, tag = ecies_encrypt(enc_pub, premaster)
    rsa_c = rsa_encrypt(int.from_bytes(rsa_nonce, "big"), rsa_e, rsa_n)
    kx = {
        "type": "client_key_exchange",
        "ecies_x": format(c1.x, "x"),
        "ecies_y": format(c1.y, "x"),
        "ecies_ct": ct.hex(),
        "ecies_tag": tag.hex(),
        "rsa": format(rsa_c, "x"),
    }
    raw_kx = json.dumps(kx).encode()
    send_msg(sock, raw_kx)
    transcript.append(raw_kx)
    print("sent ECIES premaster and RSA nonce", flush=True)

    session = derive_session(rsa_nonce, premaster, client_random, server_random)
    transcript_bytes = b"".join(transcript)
    finished = b"FIN" + hmac_sha256(session.mac_key, b"client" + sha256(transcript_bytes))
    send_msg(sock, session.seal(finished))
    body = session.open(recv_msg(sock))
    expect = hmac_sha256(session.mac_key, b"server" + sha256(transcript_bytes + finished))
    if len(body) != 35 or body[:3] != b"FIN" or not ct_equal(body[3:], expect):
        raise AuthError("server finished")
    print("fingerprint", session.fingerprint(), flush=True)
    print("secure channel is up", flush=True)
    return session


# a banking command is just json inside a sealed record.
def send_app(sock, session, obj):
    send_msg(sock, session.seal(json.dumps(obj).encode()))


# open the record, then read the json.
def recv_app(sock, session):
    payload = session.open(recv_msg(sock))
    if len(payload) > 8192:
        raise AuthError("application message too large")
    return json.loads(payload.decode())


# ATM connects.
def connect(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    return sock


# bank waits. one ATM at a time.
def listen(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(1)
    return sock
