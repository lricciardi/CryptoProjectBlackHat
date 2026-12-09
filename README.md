# Black-Hat

This repository contains the target files as well as our attack demos. For the SDES brute-force attack to decrypt session, run the following on WSL/Linux (won't work elsewhere):
```
This code will run on a linux machine or WSL
1. make sure you have scapy installed (sudo apt install python3-scapy)

2. run the bank, eavesdropper, and atm in this order:
$ python bank.py
$ sudo python sdes_key_attack.py
$ python atm.py
```
