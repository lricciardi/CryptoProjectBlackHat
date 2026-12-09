# packet capturer (passive eavesdropper)
# Capture class will capture tcp interaction between bank and
# atm. We pass in the bank host and TCP port during initialization.

from scapy.all import sniff, IP, TCP

class Capturer:
	def __init__(self, bank_host="127.0.0.1", bank_port=5055):
		# Connection keeps track of active connection we
		# are eavesdropping on. We capture interation in
		# captured_chunks
		self.connection = None
		self.bank_host = bank_host
		self.bank_port = bank_port

		self.captured_chunks = {
			"atm": [],
			"bank": []
		}

		# capturer keep reading until connection ends
		# keeps track of rst/fin flags sent
		self.closed = set()
		self.reset = False

	def capture_packet(self, pkt):
		# captures and stores packet contents, returns True when
		# connection has closed
		if IP not in pkt or TCP not in pkt:
			return False

		ip = pkt[IP]
		tcp = pkt[TCP]
		src = (ip.src, tcp.sport)
		dst = (ip.dst, tcp.dport)

		# tcp flags
		syn = bool("S" in tcp.flags)
		ack = bool("A" in tcp.flags)
		fin = bool("F" in tcp.flags)
		rst = bool("R" in tcp.flags)

		# if we didn't have active connection, get ATM host+port
		if self.connection == None:
			# syn message sent to bank, coming from ATM
			if dst == (self.bank_host, self.bank_port) and syn and not ack:
				self.connection = src
			else:
				return False

		# message from bank --> atm or atm --> bank
		direction = None
		atm = self.connection
		bank = (self.bank_host, self.bank_port)
		if src == atm and dst == bank:
			direction = "atm"
		elif src ==  bank and dst == atm:
			direction = "bank"
		else:
			return False

		payload = bytes(tcp.payload)
		if payload:
			self.captured_chunks[direction].append((tcp.seq, payload))

		if fin:
			self.closed.add(direction)
		if rst:
			self.reset = True

		return self.reset or len(self.closed) == 2

	def reassemble_tcp(self, direction):
		chunks = self.captured_chunks[direction]

		# assembles captured chunks
		if not chunks:
			return b""

		start = chunks[0][0]
		chunks = sorted(chunks,
			key = lambda c: (c[0] - start) & 0xFFFFFFFF)

		stream = bytearray()
		for seq, payload in chunks:
			offset = (seq - start) & 0xFFFFFFFF

			# skip TCP retransmissions and only add new bytes
			overlap = len(stream) - offset
			if overlap < len(payload):
				stream.extend(payload[overlap:])

		return bytes(stream)

	def extract_messages(self, stream, direction):
		# extract messages from tcp byte stream
		messages = []
		offset = 0

		while offset < len(stream):
			length = int.from_bytes(stream[offset: offset+4], "big")
			offset += 4

			payload = stream[offset: offset+length]
			offset += length
			messages.append((direction, payload))

		return messages

	def capture(self):
		# captures messages for one ATM-bank interaction
		sniff(iface="lo", filter=f"tcp and host {self.bank_host} and port {self.bank_port}",
			  stop_filter=self.capture_packet, store=False)
		if self.connection is None:
			print("No ATM connection captured")
			return []

		# reassemble and extract messages
		messages = dict()
		for direction in ("atm", "bank"):
			stream = self.reassemble_tcp(direction)
			direction_messages = self.extract_messages(stream, direction)
			messages[direction] = direction_messages

		# get messages in alternating order
		# we are a bit sneaky and exclude first 3 ATM+bank messages here which are
		# handshake messages so that we get desired message ordering
		ordered_messages = []
		for i in range(1, max(len(messages["atm"])-1, len(messages["bank"]))):
			if i+1 < len(messages["atm"]):
				ordered_messages.append(messages["atm"][i+1])
			if i < len(messages["bank"]):
				ordered_messages.append(messages["bank"][i])
		print([m[0] for m in ordered_messages])
		return ordered_messages