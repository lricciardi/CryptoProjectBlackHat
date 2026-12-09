# Michael Lam and Dillon Li
# Cryptography and Network Security
# Fall 2026
# Bank server. One checking account. Start this before the ATM.

import argparse
import json
import os
import socket

from ciphers import (
    SECP,
    paillier_add,
    paillier_decrypt,
    paillier_encrypt,
    paillier_keygen,
    paillier_sub,
    public_from_secrets,
    rng,
    rsa_keygen,
)
from handshake import (
    HOST,
    PORT,
    AuthError,
    handshake_server,
    listen,
    recv_app,
    send_app,
)

# 512-bit primes on purpose: real-looking keys that still generate before the demo.
PRIME_BITS = 512
OPENING_BALANCE = 1000
MAX_AMOUNT = 1_000_000


def _hex_int(value):
    return format(value, "x")


def _load_int(value):
    return int(value, 16)


# private keys get stored as hex.
def secrets_to_json(secrets):
    return {
        "sign_sk": _hex_int(secrets["sign_sk"]),
        "enc_sk": _hex_int(secrets["enc_sk"]),
        "rsa_p": _hex_int(secrets["rsa_p"]),
        "rsa_q": _hex_int(secrets["rsa_q"]),
        "paillier_p": _hex_int(secrets["paillier_p"]),
        "paillier_q": _hex_int(secrets["paillier_q"]),
        "balance": secrets["balance"],
        "enc_balance": _hex_int(secrets["enc_balance"]),
    }


# read that file back into ints.
def secrets_from_json(data):
    return {
        "sign_sk": _load_int(data["sign_sk"]),
        "enc_sk": _load_int(data["enc_sk"]),
        "rsa_p": _load_int(data["rsa_p"]),
        "rsa_q": _load_int(data["rsa_q"]),
        "paillier_p": _load_int(data["paillier_p"]),
        "paillier_q": _load_int(data["paillier_q"]),
        "balance": data["balance"],
        "enc_balance": _load_int(data["enc_balance"]),
    }


# only what the ATM is allowed to see. no private keys, no balance.
def public_to_json(material):
    return {
        "sign_x": _hex_int(material["sign_pub"].x),
        "sign_y": _hex_int(material["sign_pub"].y),
        "enc_x": _hex_int(material["enc_pub"].x),
        "enc_y": _hex_int(material["enc_pub"].y),
        "rsa_n": _hex_int(material["rsa"]["n"]),
        "rsa_e": material["rsa"]["e"],
        "paillier_n": _hex_int(material["pail"]["n"]),
        "paillier_g": _hex_int(material["pail"]["g"]),
    }


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, indent=2)
        handle.write("\n")


# new keys, and a starting balance of 1000 already encrypted.
def create_secrets():
    print("generating ECC signing key...", flush=True)
    sign_sk = rng.scalar(SECP.n)
    print("generating ECC encryption key...", flush=True)
    enc_sk = rng.scalar(SECP.n)
    print("generating RSA primes...", flush=True)
    rsa = rsa_keygen(PRIME_BITS, rng)
    print("generating Paillier primes...", flush=True)
    pail = paillier_keygen(PRIME_BITS, rng)
    secrets = {
        "sign_sk": sign_sk,
        "enc_sk": enc_sk,
        "rsa_p": rsa["p"],
        "rsa_q": rsa["q"],
        "paillier_p": pail["p"],
        "paillier_q": pail["q"],
        "balance": OPENING_BALANCE,
        "enc_balance": paillier_encrypt(OPENING_BALANCE, pail, rng),
    }
    return secrets


# use the saved bank if we have one, otherwise make a new one.
def load_or_create(state_dir):
    private_path = os.path.join(state_dir, "bank_private.json")
    public_path = os.path.join(state_dir, "bank_public.json")
    if os.path.exists(private_path):
        with open(private_path, encoding="utf-8") as handle:
            secrets = secrets_from_json(json.load(handle))
        print("loaded bank keys, balance is %d" % secrets["balance"], flush=True)
    else:
        secrets = create_secrets()
        write_json(private_path, secrets_to_json(secrets))
        print("created new bank, opening balance %d" % secrets["balance"], flush=True)
    material = public_from_secrets(secrets)
    secrets["pail"] = material["pail"]
    secrets["rsa"] = material["rsa"]
    write_json(public_path, public_to_json(material))
    print("wrote ATM public key file", flush=True)
    return secrets, material


# keep the new balance after a deposit or withdraw.
def save_secrets(state_dir, secrets):
    path = os.path.join(state_dir, "bank_private.json")
    write_json(path, secrets_to_json(secrets))


# balance is just the number. deposit and withdraw arrive as Paillier ciphertexts.
def apply_command(state, msg):
    op = msg.get("op")
    if op == "balance":
        return {"status": "ok", "op": "balance", "balance": state["balance"]}
    if op not in ("deposit", "withdraw"):
        return {"status": "err", "reason": "unknown command"}

    try:
        ciphertext = int(msg["paillier"], 16)
    except (KeyError, TypeError, ValueError):
        return {"status": "err", "reason": "bad ciphertext"}

    key = state["pail"]
    n2 = key["n"] * key["n"]
    if not (0 < ciphertext < n2):
        return {"status": "err", "reason": "bad ciphertext"}
    amount = paillier_decrypt(ciphertext, key)
    if amount <= 0 or amount > MAX_AMOUNT:
        return {"status": "err", "reason": "bad amount"}
    if op == "withdraw" and amount > state["balance"]:
        return {"status": "err", "reason": "insufficient funds"}

    if op == "deposit":
        new_enc = paillier_add(state["enc_balance"], ciphertext, key)
    else:
        new_enc = paillier_sub(state["enc_balance"], ciphertext, key)
    new_balance = paillier_decrypt(new_enc, key)

    state["balance"] = new_balance
    state["enc_balance"] = new_enc
    return {"status": "ok", "op": op, "balance": new_balance}


# handshake, then keep taking commands until the ATM hangs up.
def serve_client(conn, secrets, state_dir):
    try:
        session = handshake_server(conn, secrets["sign_sk"], secrets["enc_sk"], secrets["rsa"])
    except (AuthError, ConnectionError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("handshake failed:", exc, flush=True)
        return False

    while True:
        try:
            msg = recv_app(conn, session)
        except ConnectionError:
            print("ATM disconnected", flush=True)
            return True
        except AuthError as exc:
            print("rejected a record:", exc, flush=True)
            return False
        response = apply_command(secrets, msg)
        if response["status"] == "ok" and response.get("op") in ("deposit", "withdraw"):
            save_secrets(state_dir, secrets)
        print("command", msg.get("op"), "->", response["status"], response.get("balance", response.get("reason")), flush=True)
        try:
            send_app(conn, session, response)
        except ConnectionError:
            print("ATM disconnected", flush=True)
            return True


# listen until ctrl-c.
def main():
    parser = argparse.ArgumentParser(description="Bank server for the white-hat ATM project")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--state-dir", default=os.path.dirname(os.path.abspath(__file__)))
    parser.add_argument("--once", action="store_true", help="exit after one ATM session")
    args = parser.parse_args()

    os.makedirs(args.state_dir, exist_ok=True)
    secrets, _material = load_or_create(args.state_dir)
    server = listen(args.host, args.port)
    bound = server.getsockname()
    print("listening on %s:%d" % (bound[0], bound[1]), flush=True)

    try:
        while True:
            try:
                conn, addr = server.accept()
            except KeyboardInterrupt:
                print("stopped", flush=True)
                return 0
            print("ATM connected from", addr, flush=True)
            with conn:
                ok = serve_client(conn, secrets, args.state_dir)
            if args.once:
                return 0 if ok else 1
    finally:
        server.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except socket.error as exc:
        print("socket error:", exc, flush=True)
        raise SystemExit(1)
