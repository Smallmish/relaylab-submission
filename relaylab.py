"""Bounded IPv4 TURN echo checks for the RelayLab Compose network."""
import argparse
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import signal
import socket
import struct
import time

SERVER = ("172.30.77.2", 3478)
COOKIE = 0x2112A442
HEADER = struct.Struct("!HHI12s")
TLV = struct.Struct("!HH")
U32 = struct.Struct("!I")
KNOWN = {1, 6, 8, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 32}
PROFILES = {"smoke": (2, 3), "stable": (1, 50), "churn": (10, 5), "stop": (10, 5)}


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


def echo(a, b, payload, seen, report):
    sent = a.send(payload)
    report["echo_sent"] += 1
    deadline = sent + 1.5
    status = "timeout"
    try:
        forward = b.receive(deadline)
        while forward[:20] in seen:
            report["echo_duplicate"] += 1
            forward = b.receive(deadline)
        if forward[:20] != payload[:20]:
            status = "mismatch"
        else:
            b.send(forward)
            reply = a.receive(deadline)
            while reply[:20] in seen:
                report["echo_duplicate"] += 1
                reply = a.receive(deadline)
            status = "verified" if hmac.compare_digest(payload, reply) else "mismatch"
            if status == "verified":
                report["latency_ms"].append((time.monotonic() - sent) * 1000)
    except TimeoutError:
        pass
    except Stopped:
        report["echo_cancelled"] += 1
        raise
    finally:
        seen.add(payload[:20])
    report[f"echo_{status}"] += 1


def execute(args, password):
    run = Run(args.rate)
    previous = signal.signal(signal.SIGINT, run.stop)
    report = dict.fromkeys(("echo_sent", "echo_verified", "echo_timeout", "echo_mismatch",
                            "echo_duplicate", "echo_cancelled"), 0)
    report.update(profile=args.profile, cycles=[], latency_ms=[], payload_bytes=args.size)
    used_ports = set()
    run_id = os.urandom(12)
    try:
        cycles, packets = PROFILES[args.profile]
        for number in range(1, cycles + 1):
            cycle = {"cycle": number, "clients": [], "status": "failed"}
            report["cycles"].append(cycle)
            clients = []
            initial_verified = report["echo_verified"]
            try:
                for _ in range(2):
                    while True:
                        client = Client(run, password)
                        port = client.sock.getsockname()[1]
                        if port not in used_ports:
                            break
                        client.sock.close()
                    used_ports.add(port)
                    clients.append(client)
                    client.allocate()
                a, b = clients
                if a.relay == b.relay:
                    raise ProtocolError("allocations returned identical relay addresses")
                a.permission(b.relay)
                b.permission(a.relay)
                seen = set()
                for sequence in range(1, packets + 1):
                    payload = run_id + struct.pack("!II", number, sequence) + os.urandom(args.size - 20)
                    echo(a, b, payload, seen, report)
                    if sequence == max(1, packets // 2):
                        for client in clients:
                            if client.refresh(120) <= 0:
                                raise ProtocolError("Refresh returned zero lifetime")
                            client.refreshed = client.lifetime
                    if args.profile == "stop" and sequence == 1:
                        run.stop()
                        raise Stopped("controlled stop")
                if report["echo_verified"] - initial_verified == packets:
                    cycle["status"] = "success"
            except Stopped as error:
                cycle.update(status="cancelled", error=str(error))
            except (OSError, ProtocolError) as error:
                cycle["error"] = str(error)
            finally:
                run.cleanup_deadline = min(run.started + 110, time.monotonic() + 10)
                for client in clients:
                    entry = dict(port=client.sock.getsockname()[1], relay=client.relay,
                                 last_lifetime=client.lifetime,
                                 refreshed_lifetime=getattr(client, "refreshed", None),
                                 cleanup="unconfirmed" if client.possible else "not_allocated")
                    try:
                        if client.possible and client.delete():
                            entry["cleanup"] = "confirmed"
                    except (OSError, ProtocolError, Stopped) as error:
                        entry["cleanup_error"] = str(error)
                    finally:
                        client.sock.close()
                    cycle["clients"].append(entry)
                run.cleanup_deadline = None
                if any(c["cleanup"] == "unconfirmed" for c in cycle["clients"]):
                    cycle["status"] = "failed"
            if cycle["status"] != "success":
                break
            if number < cycles:
                # coturn briefly retains quota after acknowledging Refresh(0).
                ready = time.monotonic() + 1.3
                while time.monotonic() < ready and not run.stopped:
                    time.sleep(0.05)
    finally:
        signal.signal(signal.SIGINT, previous)
    duration = time.monotonic() - run.started
    window = run.last_send - run.first_send + run.interval if run.datagrams else 0
    latency = sorted(report["latency_ms"])
    entries = [client for cycle in report["cycles"] for client in cycle["clients"]]
    report.update(
        client_sent_datagrams=run.datagrams, send_window_s=window, observation_s=duration,
        datagrams_per_s=run.datagrams / window if window else 0, invalid_stun=run.invalid,
        allocated_total=sum(client["relay"] is not None for client in entries),
        deleted_confirmed=sum(client["cleanup"] == "confirmed" for client in entries),
        cleanup_unconfirmed=sum(client["cleanup"] == "unconfirmed" for client in entries),
        active_peak=max((sum(c["relay"] is not None for c in cycle["clients"])
                         for cycle in report["cycles"]), default=0),
        bytes_sent=report["echo_sent"] * args.size,
        bytes_verified=report["echo_verified"] * args.size,
        goodput_bytes_per_s=report["echo_verified"] * args.size / duration,
        latency_n=len(latency),
        latency_p50_ms=latency[math.ceil(0.50 * len(latency)) - 1] if latency else None,
        latency_p95_ms=latency[math.ceil(0.95 * len(latency)) - 1] if latency else None,
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="RelayLab 1.0.0")
    parser.add_argument("--profile", choices=PROFILES, default="churn")
    parser.add_argument("--rate", type=int, choices=range(5, 21), default=5, metavar="5..20")
    parser.add_argument("--size", type=int, default=256, metavar="64..512")
    parser.add_argument("--report", type=Path, default=Path("relaylab.json"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not 64 <= args.size <= 512:
        parser.error("--size must be in 64..512")
    if args.dry_run:
        print(json.dumps(dict(server=SERVER, profile=args.profile, rate=args.rate, size=args.size)))
        return 0
    if not os.environ.get("RELAYLAB_PASSWORD"):
        parser.error("RELAYLAB_PASSWORD is required")
    report = execute(args, os.environ["RELAYLAB_PASSWORD"].encode())
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Echo {report['echo_verified']}/{report['echo_sent']}, "
          f"cleanup unconfirmed {report['cleanup_unconfirmed']}, report {args.report}")
    if args.profile == "stop":
        controlled = report["cycles"][-1].get("error") == "controlled stop"
        return 0 if controlled and not report["cleanup_unconfirmed"] else 1
    return 0 if all(c["status"] == "success" for c in report["cycles"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
