"""Bounded IPv4 TURN echo checks for the RelayLab Compose network."""
import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import time

SERVER = ("172.30.77.2", 3478)
COOKIE = 0x2112A442
HEADER = struct.Struct("!HHI12s")
TLV = struct.Struct("!HH")
U32 = struct.Struct("!I")
KNOWN = {1, 6, 8, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 32}


class ProtocolError(ValueError):
    pass


class TurnError(ProtocolError):
    def __init__(self, code, attributes):
        super().__init__(f"TURN error {code}")
        self.code = code
        self.attributes = attributes


class Stopped(Exception):
    pass


def attribute(kind, value):
    return TLV.pack(kind, len(value)) + value + bytes(-len(value) % 4)


def message(kind, transaction, attributes=(), key=None):
    body = b"".join(attribute(*entry) for entry in attributes)
    if key is not None:
        signed = HEADER.pack(kind, len(body) + 24, COOKIE, transaction) + body
        body += attribute(8, hmac.digest(key, signed, "sha1"))
    return HEADER.pack(kind, len(body), COOKIE, transaction) + body


def parse(packet):
    if len(packet) < HEADER.size:
        raise ProtocolError("short STUN header")
    kind, length, cookie, transaction = HEADER.unpack_from(packet)
    if kind & 0xC000 or cookie != COOKIE or length % 4 or len(packet) != 20 + length:
        raise ProtocolError("invalid STUN header")
    attributes = {}
    integrity_offset = None
    offset = 20
    while offset < len(packet):
        code, size = TLV.unpack_from(packet, offset)
        end = offset + 4 + size
        if end > len(packet):
            raise ProtocolError("truncated attribute")
        if integrity_offset is None:
            if code < 0x8000 and code not in KNOWN:
                raise ProtocolError(f"unknown required attribute {code:#x}")
            attributes.setdefault(code, packet[offset + 4:end])
            if code == 8:
                integrity_offset = offset
        offset = end + (-size % 4)
    return kind, transaction, attributes, integrity_offset


def verified(packet, offset, key, digest):
    if offset is None or len(digest) != 20:
        return False
    adjusted = packet[:2] + struct.pack("!H", offset + 24 - 20) + packet[4:offset]
    return hmac.compare_digest(hmac.digest(key, adjusted, "sha1"), digest)


def xor_address(address):
    ip, port = address
    return struct.pack("!BBHI", 0, 1, port ^ (COOKIE >> 16),
                       U32.unpack(socket.inet_aton(ip))[0] ^ COOKIE)


def decode_address(data):
    if len(data) != 8 or data[:2] != b"\0\1":
        raise ProtocolError("expected IPv4 XOR address")
    _, _, port, ip = struct.unpack("!BBHI", data)
    return socket.inet_ntoa(U32.pack(ip ^ COOKIE)), port ^ (COOKIE >> 16)


class Run:
    def __init__(self, rate):
        self.started = time.monotonic()
        self.deadline = self.started + 60
        self.cleanup_deadline = None
        self.stopped = False
        self.interval = 1 / rate
        self.first_send = None
        self.last_send = None
        self.datagrams = 0
        self.invalid = 0

    def stop(self, *_):
        self.stopped = True

    def limit(self):
        if self.cleanup_deadline is not None:
            return self.cleanup_deadline
        if self.stopped:
            raise Stopped("stop requested")
        return self.deadline

    def send(self, sock, packet):
        if len(packet) > 1200:
            raise ProtocolError("UDP datagram exceeds 1200 bytes")
        budget = 1000 if self.cleanup_deadline is not None else 900
        if self.datagrams >= budget:
            raise Stopped("datagram budget exhausted")
        while True:
            now = time.monotonic()
            remaining = self.limit() - now
            delay = 0 if self.last_send is None else self.last_send + self.interval - now
            if remaining <= 0 or delay >= remaining:
                raise Stopped("deadline reached")
            if delay <= 0:
                break
            time.sleep(min(delay, 0.05))
        sock.send(packet)
        self.datagrams += 1
        self.last_send = time.monotonic()
        if self.first_send is None:
            self.first_send = self.last_send
        return self.last_send

    def receive(self, sock, deadline):
        while True:
            remaining = min(deadline, self.limit()) - time.monotonic()
            if remaining <= 0:
                if time.monotonic() >= self.limit():
                    raise Stopped("deadline reached")
                raise TimeoutError("response timeout")
            sock.settimeout(min(0.05, remaining))
            try:
                packet = sock.recv(65535)
            except TimeoutError:
                continue
            try:
                return packet, parse(packet)
            except ProtocolError:
                self.invalid += 1


class Client:
    def __init__(self, run, password):
        self.run = run
        self.password = password
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("", 0))
        self.sock.connect(SERVER)
        self.realm = self.nonce = self.key = None
        self.relay = self.peer = self.lifetime = None
        self.possible = False

    def transaction(self, kind, attributes=(), authenticated=False):
        transaction = os.urandom(12)
        key = self.key if authenticated else None
        auth = ((6, b"relaylab"), (20, self.realm), (21, self.nonce)) if authenticated else ()
        packet = message(kind, transaction, (*attributes, *auth), key)
        for wait in (0.5, 1, 2):
            sent = self.run.send(self.sock, packet)
            if kind == 3 and authenticated:
                self.possible = True
            try:
                while True:
                    raw, (response, response_id, attrs, offset) = self.run.receive(self.sock, sent + wait)
                    if response_id != transaction or response not in (kind | 0x100, kind | 0x110):
                        continue
                    error = response == (kind | 0x110)
                    error_value = attrs.get(9, b"")
                    if error and len(error_value) < 4:
                        raise ProtocolError("invalid ERROR-CODE")
                    code = (error_value[2] & 7) * 100 + error_value[3] if error else 0
                    challenge = error and code in (401, 438) and offset is None
                    if authenticated and not challenge and not verified(raw, offset, key, attrs.get(8, b"")):
                        self.run.invalid += 1
                        continue
                    if error:
                        raise TurnError(code, attrs)
                    return attrs
            except TimeoutError:
                continue
        raise TimeoutError(f"transaction {kind:#x} timed out")

    def challenge(self, error):
        self.realm = error.attributes.get(20)
        self.nonce = error.attributes.get(21)
        if self.realm != b"relaylab" or not self.nonce:
            raise ProtocolError("invalid realm or nonce")
        self.key = hashlib.md5(b"relaylab:" + self.realm + b":" + self.password).digest()

    def authenticated(self, kind, attributes):
        try:
            return self.transaction(kind, attributes, authenticated=True)
        except TurnError as error:
            if error.code != 438:
                raise
            self.challenge(error)
            return self.transaction(kind, attributes, authenticated=True)

    def allocate(self):
        attrs = self.transaction(1)
        decode_address(attrs.get(32, b""))
        options = ((25, b"\x11\0\0\0"),)
        try:
            self.transaction(3, options)
        except TurnError as error:
            if error.code != 401:
                raise
            self.challenge(error)
        else:
            raise ProtocolError("server allowed unauthenticated Allocate")
        attrs = self.authenticated(3, options)
        self.relay = decode_address(attrs.get(22, b""))
        self.lifetime = read_lifetime(attrs)
        decode_address(attrs.get(32, b""))
        if self.relay[0] != SERVER[0] or not 49160 <= self.relay[1] <= 49179:
            raise ProtocolError("relay outside the isolated stand")

    def permission(self, peer):
        self.authenticated(8, ((18, xor_address(peer)),))
        self.peer = peer

    def send(self, data):
        return self.run.send(self.sock, message(0x16, os.urandom(12),
                                              ((18, xor_address(self.peer)), (19, data))))

    def receive(self, deadline):
        while True:
            _, (kind, _, attrs, _) = self.run.receive(self.sock, deadline)
            if kind != 0x17:
                continue
            if 19 in attrs and decode_address(attrs.get(18, b"")) == self.peer:
                return attrs[19]
            self.run.invalid += 1

    def refresh(self, lifetime):
        attrs = self.authenticated(4, ((13, U32.pack(lifetime)),))
        self.lifetime = read_lifetime(attrs)
        return self.lifetime

    def delete(self):
        try:
            return self.refresh(0) == 0
        except TurnError as error:
            if error.code == 437:
                return True
            raise


def read_lifetime(attrs):
    value = attrs.get(13, b"")
    if len(value) != 4:
        raise ProtocolError("invalid LIFETIME")
    return U32.unpack(value)[0]


def main():
    parser = argparse.ArgumentParser(description="RelayLab v0.1: Binding and Allocate")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.dry_run:
        print(json.dumps({"server": SERVER, "datagrams_per_s": 5, "clients": 2}))
        return 0
    password = os.environ.get("RELAYLAB_PASSWORD")
    if not password:
        parser.error("RELAYLAB_PASSWORD is required")
    run = Run(5)
    clients = []
    try:
        for _ in range(2):
            client = Client(run, password.encode())
            clients.append(client)
            client.allocate()
        if clients[0].relay == clients[1].relay:
            raise ProtocolError("allocations returned identical relay addresses")
        print(json.dumps([{"udp_port": c.sock.getsockname()[1], "relay": c.relay}
                          for c in clients]))
    finally:
        run.cleanup_deadline = time.monotonic() + 10
        for client in clients:
            try:
                if client.possible and not client.delete():
                    print("cleanup_unconfirmed")
            except (OSError, ProtocolError, Stopped):
                print("cleanup_unconfirmed")
            finally:
                client.sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
