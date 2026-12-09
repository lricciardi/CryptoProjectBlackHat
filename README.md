# White-hat ATM / bank

Michael Lam and Dillon Li
Cryptography and Network Security I, Fall 2026

In our implementation, we have several files. Our bank is represented through `bank.py`, and the ATM is `atm.py`. They share a singular checking account to be able to deposit, withdraw, and for your balance. `ciphers.py` holds all the ciphers.

The sessions are short: the ATM reads the bank's public key and then connects to `127.0.0.1` on port 5055. They exchange three handshake messages, check a Finished message, and then every banking command is a JSON object inside an S-DES record with an HMAC.

The writeup is in `WhiteHatReport.pdf`.

## How to run

Open two terminals, in the first terminal, start the bank
`python bank.py`

In the second terminal, start the ATM
`python atm.py`

In the second terminal, enter one command at a time
```
   balance
   deposit 20
   withdraw 5
   quit
```

To run the cipher self-tests, open a new terminal
`python ciphers.py` 
This runs the cipher checks only (an S-DES vector, a small RSA example, SHA-256, HMAC, ECDSA, and the graduate ECIES check).

If the files are not running, try cleaning/flushing your ports. Then try again.

## Files

- `ciphers.py` — RNG, SHA-256, HMAC, S-DES, ECC, ECDSA, ECIES, textbook RSA, Paillier
- `handshake.py` — handshake and the sealed records
- `bank.py` — server
- `atm.py` — client
- `WhiteHatReport.pdf` — the implementation writeup
