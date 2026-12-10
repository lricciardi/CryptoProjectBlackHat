# Black-Hat

This repository contains the target files as well as our attack demos. 

For the SDES brute-force attack to decrypt session, run the following on WSL/Linux (won't work elsewhere):
```
This code will run on a linux machine or WSL
1. make sure you have scapy installed (sudo apt install python3-scapy)

2. run the bank, eavesdropper, and atm in this order:
$ python bank.py
$ sudo python sdes_key_attack.py
$ python atm.py
```

Fake ATM attack (no client authentication)

The bank authenticates itself to the ATM but never checks who the client is,
so anyone with bank_public.json can complete the handshake and transact.
fake_atm.py fakess a legitimate ATM: it fabricates a large deposit the
bank credits against nothing, then withdraws it.
Run in two terminals:
```
1. start the bank
$ python bank.py

2. run the fake ATM
$ python fake_atm.py
```

The fake ATM prints the attack (balance 1000 -> 1001000 -> 1000), and the
bank's terminal logs the commands it accepted from a client
