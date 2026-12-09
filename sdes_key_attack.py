# target team uses 10-bit SDES key
# with such a small key, we can brute-force the 1024 possibilities
# this program brute-forces the key and then decrypts 
# captured traffic
#
# to run:
# this code will run on a linux machine or WSL
# make sure you have scapy installed (sudo apt install python3-scapy)
# run the bank, eavesdropper, and atm in this order:
# python bank.py
# sudo python sdes_key_attack.py
# python atm.py

from Capturer import Capturer
# we reuse the cbc decrypt code provided, a hacker 
# could make their own if needed
from ciphers import sdes_cbc_decrypt
import json

def get_sdes_key(ciphertext, iv, keys_to_check=range(1024)):
	# Brute force all 1024 keys, return possible SDES keys
	# Our plaintext is in json format, so if key decrypts ciphertext
	# to a valid json response, it is a possible key. Alternatively,
	# could be a handshake message such as FIN, so check for those as well
	#
	# Most likely this function will find exactly one key for a
	# single ciphertext, but if we return more than one possible
	# key, can pass in valid keys from the previous ciphertext when
	# we call this function again
	candidate_keys = []
	for k in keys_to_check:
		key = f"{k:010b}"
		plaintext = sdes_cbc_decrypt(ciphertext, key, iv)
		
		# check if decrypts to handshake message
		if plaintext[:3] == b"FIN":
			candidate_keys.append(k)
			continue

		valid_plaintext = False
		try:
			plaintext_json = json.loads(plaintext)
			valid_plaintext = isinstance(plaintext_json, dict)
			if valid_plaintext:
				# all messages have either "op" or "status" key, use this to check
				# for valid json formatting
				valid_plaintext = "op" in plaintext_json or "status" in plaintext_json
			
		except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
			valid_plaintext = False

		if valid_plaintext:
			candidate_keys.append(k)

	return candidate_keys

def decrypt_messages(messages):
	# Runs get_sdes_key on ciphertexts until we find one
	# valid key (or run out of ciphertexts)
	# If we find a valid key, decrypt messages with it
	records = []
	for direction, payload in messages:
		if len(payload) < 41:
			# encrypted = seq + iv + ciphertext + hmac = min 41 bytes
			continue

		# skip the plaintext handshake messages
		try:
			json.loads(payload.decode("utf-8"))
			continue
		except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
			pass

		ciphertext = payload[9:-32]
		iv = f"{payload[8]:08b}"
		if not ciphertext:
			continue
		records.append((direction, ciphertext, iv))

	if not records:
		return [], []

	keys = range(1024)
	for direction, ciphertext, iv in records:
		keys = get_sdes_key(ciphertext, iv, keys)
		if (len(keys) == 1):
			# key found, break loop and decrypt messages
			break

	if len(keys) != 1:
		return keys, []

	key = f"{keys[0]:010b}"

	decrypted_messages = []
	for direction, ciphertext, iv in records:
		plaintext = sdes_cbc_decrypt(ciphertext, key, iv)
		if plaintext[:3] == b'FIN':
			# skip FIN messages in output
			continue
		decrypted_messages.append((direction, plaintext))
	return keys, decrypted_messages


def main():
	bank_host = "127.0.0.1"
	bank_port = 5055

	capturer = Capturer(bank_host, bank_port)

	captured_messages = capturer.capture()

	print("Find key via brute force...")
	keys, messages = decrypt_messages(captured_messages)

	if len(keys) != 1:
		print(f"Failed to get unique key. Possible keys are {keys}.")
		return

	key = keys[0]
	print(f"Key is {key:010b}")

	print("\nDecrypted atm-bank messages:")
	for direction, message in messages:
		print(f"{direction}: {message}")

if __name__ == "__main__":
	"""
	# small test of key brute forcer
	from ciphers import sdes_cbc_encrypt
	key = "1010101010"
	iv = "10100101"
	message = b'{"op": "deposit", "paillier": 10}'
	ciphertext = sdes_cbc_encrypt(message, key, iv)
	keys = get_sdes_key(ciphertext, iv)
	print(keys[0])
	"""
	main()