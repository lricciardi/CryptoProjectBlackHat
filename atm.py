# Michael Lam and Dillon Li
# Cryptography and Network Security
# Fall 2026
# ATM client. Start the bank first so bank_public.json exists.

import argparse
import json
import os

from ciphers import (
    Point,
    SECP,
    paillier_encrypt,
)
from handshake import (
    HOST,
    PORT,
    AuthError,
    connect,
    handshake_client,
    recv_app,
    send_app,
)

DEMO = [
    ("balance", None),
    ("deposit", 250),
    ("withdraw", 50),
    ("withdraw", 5000),
    ("balance", None),
]


# the file the bank wrote. this is the key we pin.
def load_public(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    sign_pub = Point(int(data["sign_x"], 16), int(data["sign_y"], 16))
    enc_pub = Point(int(data["enc_x"], 16), int(data["enc_y"], 16))
    if not SECP.on_curve(sign_pub) or not SECP.on_curve(enc_pub):
        raise ValueError("bank public key is not on secp256k1")
    return {
        "sign_pub": sign_pub,
        "enc_pub": enc_pub,
        "rsa_n": int(data["rsa_n"], 16),
        "rsa_e": data["rsa_e"],
        "paillier_n": int(data["paillier_n"], 16),
        "paillier_g": int(data["paillier_g"], 16),
    }


# the dollar amount never goes out in the clear.
def money_message(op, amount, public):
    key = {"n": public["paillier_n"], "g": public["paillier_g"]}
    ciphertext = paillier_encrypt(amount, key)
    return {"op": op, "paillier": format(ciphertext, "x")}


# one short line the demo can look for.
def token_for(response):
    if response["status"] == "err":
        return "ERR " + response["reason"]
    if response.get("op") == "balance":
        return "BAL " + str(response["balance"])
    return "OK " + str(response["balance"])


# talk to a person, or print RESULT for the script.
def show(response, scripted):
    token = token_for(response)
    if scripted:
        print("RESULT", token, flush=True)
        return token
    if response["status"] == "err":
        print("error:", response["reason"], flush=True)
    elif response.get("op") == "balance":
        print("balance is", response["balance"], flush=True)
    elif response.get("op") == "deposit":
        print("deposited, balance is", response["balance"], flush=True)
    else:
        print("withdrew, balance is", response["balance"], flush=True)
    return token


# send one command and wait for the bank.
def transact(sock, session, message):
    send_app(sock, session, message)
    return recv_app(sock, session)


# fixed run: balance, deposit 250, withdraw 50, then an overdraft.
def run_demo(sock, session, public):
    for op, amount in DEMO:
        if op == "balance":
            response = transact(sock, session, {"op": "balance"})
        else:
            response = transact(sock, session, money_message(op, amount, public))
        show(response, scripted=True)


# whatever amount you type.
def run_menu(sock, session, public):
    print("commands: deposit [amount]    withdraw [amount]    balance    quit", flush=True)
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            print(flush=True)
            return
        if line == "":
            continue
        parts = line.split()
        cmd = parts[0].lower()
        if cmd == "quit":
            return
        if cmd == "balance" and len(parts) == 1:
            show(transact(sock, session, {"op": "balance"}), scripted=False)
            continue
        if cmd in ("deposit", "withdraw") and len(parts) == 2:
            try:
                amount = int(parts[1])
            except ValueError:
                print("amount has to be a whole number of dollars", flush=True)
                continue
            try:
                message = money_message(cmd, amount, public)
            except ValueError as exc:
                print("could not build the Paillier ciphertext:", exc, flush=True)
                continue
            show(transact(sock, session, message), scripted=False)
            continue
        print("use: deposit [amount]    withdraw [amount]    balance    quit", flush=True)


# pin the key, finish the handshake, then the commands or the demo.
def main():
    parser = argparse.ArgumentParser(description="ATM client for the white-hat bank project")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--state-dir", default=os.path.dirname(os.path.abspath(__file__)))
    parser.add_argument("--demo", action="store_true", help="run deposit, withdraw, and balance, then exit")
    args = parser.parse_args()

    public_path = os.path.join(args.state_dir, "bank_public.json")
    if not os.path.exists(public_path):
        print("missing", public_path, flush=True)
        print("start bank.py first. It writes the public key the ATM pins.", flush=True)
        return 1
    public = load_public(public_path)

    try:
        sock = connect(args.host, args.port)
    except OSError as exc:
        print("could not reach the bank:", exc, flush=True)
        return 1

    with sock:
        try:
            session = handshake_client(
                sock,
                public["sign_pub"],
                public["enc_pub"],
                public["rsa_n"],
                public["rsa_e"],
            )
        except (AuthError, ConnectionError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print("handshake failed:", exc, flush=True)
            return 1
        try:
            if args.demo:
                run_demo(sock, session, public)
            else:
                run_menu(sock, session, public)
        except (AuthError, ConnectionError, json.JSONDecodeError) as exc:
            print("session ended:", exc, flush=True)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
