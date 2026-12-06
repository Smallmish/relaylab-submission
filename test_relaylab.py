import os
import struct
import unittest
from unittest.mock import Mock, patch

import relaylab as lab


class CodecTests(unittest.TestCase):
    def setUp(self):
        self.transaction = bytes(range(12))

    def test_padding_and_xor_address(self):
        peer = ("172.30.77.2", 49162)
        packet = lab.message(0x17, self.transaction, [(18, lab.xor_address(peer)), (19, b"abc")])
        kind, transaction, attributes, _ = lab.parse(packet)
        self.assertEqual((kind, transaction), (0x17, self.transaction))
        self.assertEqual(lab.decode_address(attributes[18]), peer)
        self.assertEqual(attributes[19], b"abc")
        self.assertEqual(packet[-4:], b"abc\0")

    def test_invalid_headers_and_attributes(self):
        valid = lab.message(1, self.transaction, [(19, b"abc")])
        invalid = [valid[:19], valid[:-1], b"\x80" + valid[1:],
                   valid[:4] + bytes(4) + valid[8:],
                   valid[:22] + b"\xff\xff" + valid[24:],
                   lab.message(1, self.transaction, [(0x1234, b"")])]
        for packet in invalid:
            with self.subTest(packet=packet), self.assertRaises(lab.ProtocolError):
                lab.parse(packet)

    def test_integrity(self):
        key = b"example key"
        packet = lab.message(0x103, self.transaction, [(13, struct.pack("!I", 120))], key)
        _, _, attrs, offset = lab.parse(packet)
        self.assertTrue(lab.verified(packet, offset, key, attrs[8]))
        modified = packet[:27] + bytes([packet[27] ^ 1]) + packet[28:]
        self.assertFalse(lab.verified(modified, offset, key, attrs[8]))
        self.assertFalse(lab.verified(packet, offset, b"wrong", attrs[8]))

    def test_optional_attribute_does_not_affect_integrity(self):
        key = b"example key"
        signed = lab.message(0x104, self.transaction, key=key)
        packet = signed[:2] + struct.pack("!H", 32) + signed[4:] + lab.attribute(0x8028, bytes(4))
        _, _, attrs, offset = lab.parse(packet)
        self.assertTrue(lab.verified(packet, offset, key, attrs[8]))


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.run = lab.Run(20)
        with patch.object(lab.socket, "socket"):
            self.client = lab.Client(self.run, b"password")

    def test_retry_438_once(self):
        stale = lab.TurnError(438, {20: b"relaylab", 21: b"fresh"})
        self.client.transaction = Mock(side_effect=[stale, {13: lab.U32.pack(120)}])
        self.assertEqual(self.client.refresh(120), 120)
        self.assertEqual(self.client.nonce, b"fresh")
        self.assertEqual(self.client.transaction.call_count, 2)

    def test_allocate_challenge_and_two_addresses(self):
        challenge = lab.TurnError(401, {20: b"relaylab", 21: b"nonce"})
        relay = (lab.SERVER[0], 49163)
        mapped = lab.xor_address(("172.30.77.3", 1234))
        self.client.transaction = Mock(side_effect=[
            {32: mapped}, challenge,
            {22: lab.xor_address(relay), 32: mapped, 13: lab.U32.pack(600)},
        ])
        self.client.allocate()
        self.assertEqual(self.client.relay, relay)
        self.assertEqual(self.client.nonce, b"nonce")

    def test_wrong_peer_ignored(self):
        self.client.peer = (lab.SERVER[0], 49162)
        self.run.receive = Mock(side_effect=[
            (b"", (0x17, b"", {18: lab.xor_address((lab.SERVER[0], 49163)), 19: b"wrong"}, None)),
            (b"", (0x17, b"", {18: lab.xor_address(self.client.peer), 19: b"right"}, None)),
        ])
        self.assertEqual(self.client.receive(1), b"right")
        self.assertEqual(self.run.invalid, 1)


class LimitsTests(unittest.TestCase):
    def test_rate_budget_and_cleanup_reserve(self):
        run = lab.Run(20)
        sock = Mock()
        clock = [run.started]

        def advance(delay):
            clock[0] += delay

        with patch.object(lab.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(lab.time, "sleep", side_effect=advance):
            first = run.send(sock, b"a")
            second = run.send(sock, b"b")
            self.assertAlmostEqual(second - first, 0.05, places=5)
            run.datagrams = 900
            with self.assertRaises(lab.Stopped):
                run.send(sock, b"c")
            run.stop()
            run.cleanup_deadline = clock[0] + 10
            run.send(sock, b"delete")
            self.assertEqual(run.datagrams, 901)
            run.datagrams = 1000
            with self.assertRaises(lab.Stopped):
                run.send(sock, b"delete")

    def test_size_and_cancel(self):
        run = lab.Run(5)
        sock = Mock()
        with self.assertRaises(lab.ProtocolError):
            run.send(sock, bytes(1201))
        run.stop()
        with self.assertRaises(lab.Stopped):
            run.send(sock, bytes(1))
        sock.send.assert_not_called()


class EchoTests(unittest.TestCase):
    def test_echo_outcomes(self):
        payload = os.urandom(64)
        previous = os.urandom(64)
        for status, reply in [("verified", payload), ("mismatch", payload[:-1]),
                              ("timeout", TimeoutError())]:
            with self.subTest(status=status):
                a, b = Mock(), Mock()
                a.send.return_value = 10
                b.receive.side_effect = [previous, payload]
                a.receive.side_effect = [previous, reply]
                report = dict.fromkeys(("echo_sent", "echo_verified", "echo_mismatch",
                                        "echo_timeout", "echo_duplicate"), 0)
                report["latency_ms"] = []
                with patch.object(lab.time, "monotonic", return_value=10.4):
                    lab.echo(a, b, payload, {previous[:20]}, report)
                self.assertEqual(report[f"echo_{status}"], 1)
                self.assertEqual(report["echo_duplicate"], 2)
                b.send.assert_called_once_with(payload)


if __name__ == "__main__":
    unittest.main()
