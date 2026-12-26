"""Just enough of a TURN client (RFC 8656, UDP over IPv4) to probe a relay."""

import hashlib
import hmac
import os
import socket
import struct

MAGIC = 0x2112A442

ALLOCATE, CREATE_PERMISSION, SEND = 0x003, 0x008, 0x016
USERNAME, MESSAGE_INTEGRITY, ERROR_CODE, LIFETIME = 0x006, 0x008, 0x009, 0x00D
PEER_ADDRESS, DATA, REALM, NONCE = 0x012, 0x013, 0x014, 0x015
RELAYED_ADDRESS, REQUESTED_TRANSPORT = 0x016, 0x019


def _attr(kind, value):
    return struct.pack(">HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def _encode_address(ip, port):
    (number,) = struct.unpack(">I", socket.inet_aton(ip))
    return struct.pack(">BBHI", 0, 1, port ^ (MAGIC >> 16), number ^ MAGIC)


def _decode_address(value):
    _, _, port, number = struct.unpack(">BBHI", value)
    return socket.inet_ntoa(struct.pack(">I", number ^ MAGIC)), port ^ (MAGIC >> 16)


def _parse(packet):
    attrs, at = {}, 20
    while at < len(packet):
        kind, length = struct.unpack(">HH", packet[at : at + 4])
        attrs[kind] = packet[at + 4 : at + 4 + length]
        at += 4 + (length + 3 & ~3)
    return attrs


class TurnClient:
    """One client socket. Requests return the STUN error code, 0 for success."""

    def __init__(self, host, port, username, credential):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(3)
        self.sock.connect((host, port))
        self.username, self.credential = username.encode(), credential.encode()
        self.realm = self.nonce = None

    def allocate(self):
        code, attrs = self._request(
            ALLOCATE,
            _attr(REQUESTED_TRANSPORT, b"\x11\0\0\0") + _attr(LIFETIME, struct.pack(">I", 60)),
        )
        return code, None if code else _decode_address(attrs[RELAYED_ADDRESS])

    def permit(self, ip, port=9):
        return self._request(CREATE_PERMISSION, _attr(PEER_ADDRESS, _encode_address(ip, port)))[0]

    def send(self, peer, data):
        body = _attr(PEER_ADDRESS, _encode_address(*peer)) + _attr(DATA, data)
        self.sock.send(struct.pack(">HHI", SEND, len(body), MAGIC) + os.urandom(12) + body)

    def receive(self):
        """Payload of the next Data indication, or None on timeout."""
        try:
            return _parse(self.sock.recv(2048)).get(DATA)
        except socket.timeout:
            return None

    def _request(self, kind, body):
        code, attrs = self._exchange(kind, body)
        if code == 401 and self.nonce is None:
            # The first request only fetches the realm and nonce to sign with.
            self.realm, self.nonce = attrs[REALM], attrs[NONCE]
            code, attrs = self._exchange(kind, body)
        return code, attrs

    def _exchange(self, kind, body):
        transaction = os.urandom(12)
        if self.nonce is not None:
            body += _attr(USERNAME, self.username)
            body += _attr(REALM, self.realm) + _attr(NONCE, self.nonce)
            key = hashlib.md5(b":".join([self.username, self.realm, self.credential])).digest()
            # The signed header already counts the 24-byte integrity attribute.
            header = struct.pack(">HHI", kind, len(body) + 24, MAGIC) + transaction
            body += _attr(MESSAGE_INTEGRITY, hmac.new(key, header + body, hashlib.sha1).digest())
        packet = struct.pack(">HHI", kind, len(body), MAGIC) + transaction + body
        for _ in range(3):  # UDP: retransmit when nothing comes back
            self.sock.send(packet)
            try:
                reply = self.sock.recv(2048)
                while reply[8:20] != transaction:
                    reply = self.sock.recv(2048)
            except socket.timeout:
                continue
            attrs = _parse(reply)
            error = attrs.get(ERROR_CODE)
            return (error[2] * 100 + error[3] if error else 0), attrs
        raise TimeoutError("no answer from the TURN server")
