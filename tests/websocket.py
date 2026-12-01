"""Exercise the NIP-01 relay over the QEMU guest's public WebSocket endpoint."""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from contextlib import ExitStack
from http.client import HTTPConnection

from coincurve import PrivateKey
from websockets.exceptions import ConnectionClosedError, InvalidStatus
from websockets.sync.client import connect


HOST = "127.0.0.1"
PORT = int(os.environ["PORT"])
URL = f"ws://{HOST}:{PORT}/"
TIMEOUT = 10


def connection():
    return connect(URL, open_timeout=TIMEOUT, close_timeout=TIMEOUT)


def event(key, content, *, kind=1, tags=None, created_at=None):
    fields = {
        "pubkey": key.public_key_xonly.format().hex(),
        "created_at": int(time.time()) if created_at is None else created_at,
        "kind": kind,
        "tags": [] if tags is None else tags,
        "content": content,
    }
    canonical = [0, fields["pubkey"], fields["created_at"], kind, fields["tags"], content]
    encoded = json.dumps(canonical, ensure_ascii=False, separators=(",", ":")).encode()
    digest = hashlib.sha256(encoded).digest()
    return {**fields, "id": digest.hex(), "sig": key.sign_schnorr(digest).hex()}


def send(ws, *message):
    ws.send(json.dumps(message, ensure_ascii=False))


def receive(ws):
    frame = ws.recv(timeout=TIMEOUT)
    assert isinstance(frame, str), "Expected a WebSocket text message"
    return json.loads(frame)


def publish(ws, signed, *, accepted=True):
    send(ws, "EVENT", signed)
    reply = receive(ws)
    assert reply[:2] == ["OK", signed["id"]], reply
    assert len(reply) in (4, 5) and isinstance(reply[2], bool) and isinstance(reply[3], str), reply
    if accepted is not None:
        assert reply[2] is accepted, reply
    if not reply[2]:
        assert re.fullmatch(r"[a-z-]+: .+", reply[3]), reply
    return reply[3]


def subscribe(ws, sub, *filters):
    send(ws, "REQ", sub, *filters)
    events = []
    while True:
        reply = receive(ws)
        if reply == ["EOSE", sub]:
            return events
        assert reply[:2] == ["EVENT", sub] and len(reply) == 3, reply
        events.append(reply[2])


def request(method, path, headers=None):
    conn = HTTPConnection(HOST, PORT, timeout=TIMEOUT)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


class RelayTests(unittest.TestCase):
    def test_transport(self):
        with connection() as ws:
            self.assertEqual(request("GET", "/"), (200, b"Hello, world!\n"))
            self.assertEqual(request("HEAD", "/"), (200, b""))
            # Idle subscriptions must outlive the HTTP header read timeout.
            time.sleep(3.2)
            self.assertTrue(ws.ping(b"hello").wait(timeout=TIMEOUT))
            ws.send(['["REQ",', '"fragmented",{"limit":0}]'])
            self.assertEqual(receive(ws), ["EOSE", "fragmented"])
        self.assertEqual(ws.close_code, 1000)

        headers = {
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "invalid",
        }
        self.assertEqual(request("GET", "/", headers), (400, b""))
        self.assertEqual(request("GET", "/missing", headers), (404, b""))
        headers.update({"Sec-WebSocket-Version": "12", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        self.assertEqual(request("GET", "/", headers), (426, b""))

        for message, code in ((b"binary", 1003), ("x" * (64 * 1024 + 1), 1009)):
            with connection() as ws:
                ws.send(message)
                with self.assertRaises(ConnectionClosedError):
                    ws.recv(timeout=TIMEOUT)
                self.assertEqual(ws.close_code, code)

    def test_event_validation(self):
        key = PrivateKey()
        signed = event(key, '雪🌍 /<>&\u2028\n"\\\r\t\b\f', tags=[["t", "é"], ["alt"]])
        with connection() as ws:
            for changes in (
                {"sig": "00" * 64},
                {"pubkey": signed["pubkey"].upper()},
                {"content": "tampered"},
                {"tags": [["t", 0]]},
                {"kind": 65536},
                {"kind": True},
            ):
                publish(ws, signed | changes, accepted=False)
            self.assertEqual(subscribe(ws, "history", {"ids": [signed["id"]]}), [])
            send(ws, "CLOSE", "history")
            publish(ws, signed)
            self.assertEqual(subscribe(ws, "history", {"ids": [signed["id"]]}), [signed])

    def test_future_event(self):
        future = event(PrivateKey(), "future note", created_at=int(time.time()) + 86400)
        with connection() as ws:
            publish(ws, future, accepted=False)
            self.assertEqual(subscribe(ws, "future", {"ids": [future["id"]]}), [])

    def test_history_filters(self):
        key = PrivateKey()
        ts = int(time.time()) - 60
        p = PrivateKey().public_key_xonly.format().hex()
        e = "ab" * 32
        tags = [["Z", "topic", "hint"], ["t", "one"], ["t", "two"], ["e", e], ["p", p]]
        older = event(key, "older", created_at=ts, tags=tags)
        a = event(key, "first", created_at=ts + 1, tags=tags)
        b = event(key, "second", created_at=ts + 1, tags=tags)
        other = event(key, "another kind", kind=1234, created_at=ts + 2)
        author = {"authors": [older["pubkey"]]}
        tied = sorted([a, b], key=lambda item: item["id"])
        with connection() as ws:
            for item in (b, older, a, other):
                publish(ws, item)
            match = author | {
                "kinds": [1], "#Z": ["topic"], "#t": ["absent", "two"],
                "#p": [p], "#e": [e], "since": ts + 1, "until": ts + 1,
            }
            self.assertEqual(subscribe(ws, "q", match), tied)
            for condition in ({"ids": []}, {"authors": []}, {"kinds": []}, {"#t": []},
                              {"#Z": ["hint"]}, {"#z": ["topic"]}, {"since": ts + 3}):
                self.assertEqual(subscribe(ws, "q", author | condition), [])
            # Each filter has a distinct limit. An event matching both is delivered once.
            both = [author | {"kinds": [1], "limit": 1}, author | {"limit": 2}]
            self.assertEqual(subscribe(ws, "q", *both), [other, tied[0]])
            self.assertEqual(subscribe(ws, "q", author | {"limit": 0}, {"ids": [older["id"]]}), [older])
            self.assertEqual(subscribe(ws, "q", author | {"limit": 0}), [])

    def test_live_subscriptions(self):
        key = PrivateKey()
        first = event(key, "live")
        later = event(key, "after replacement")
        ephemeral = event(key, "", kind=20001)
        author = {"authors": [first["pubkey"]], "limit": 0}
        sub = "雪" * 64
        with connection() as publisher, connection() as one, connection() as two:
            self.assertEqual(subscribe(one, sub, author, author), [])
            self.assertEqual(subscribe(two, sub, author), [])
            publish(publisher, first)
            for ws in (one, two):
                self.assertEqual(receive(ws), ["EVENT", sub, first])
            publish(publisher, first)
            # Reusing an ID replaces just this socket's filters.
            self.assertEqual(subscribe(one, sub, author | {"kinds": [20001]}), [])
            send(two, "CLOSE", sub)
            self.assertEqual(subscribe(two, "barrier", {"ids": []}), [])
            publish(publisher, later)
            publish(publisher, ephemeral)
            self.assertEqual(receive(one), ["EVENT", sub, ephemeral])
            self.assertEqual(subscribe(two, "barrier", {"ids": []}), [])
            self.assertEqual(subscribe(one, sub, {"ids": [ephemeral["id"]]}), [])
            self.assertEqual(subscribe(two, sub, {"ids": [later["id"]]}), [later])

    def test_replacement(self):
        key = PrivateKey()
        ts = int(time.time()) - 60
        with connection() as ws:
            for kind in (0, 3, 19999, 30000):
                tags = [["d", "article"]] if kind == 30000 else []

                def signed(revision, timestamp):
                    content = json.dumps({"name": revision}) if kind == 0 else revision
                    return event(key, content, created_at=timestamp, tags=tags, kind=kind)

                old = signed("old", ts)
                tied = sorted([signed("a", ts + 1), signed("b", ts + 1)], key=lambda item: item["id"])
                publish(ws, old)
                publish(ws, tied[1])
                publish(ws, tied[0])
                publish(ws, old, accepted=None)
                query = {"kinds": [kind], "authors": [old["pubkey"]]}
                self.assertEqual(subscribe(ws, "latest", query), [tied[0]])
                send(ws, "CLOSE", "latest")
                if kind == 30000:
                    separate = event(key, "other", kind=kind, tags=[["d", "different"]], created_at=ts)
                    publish(ws, separate)
                    self.assertEqual(subscribe(ws, "address", query), [tied[0], separate])
                    self.assertEqual(subscribe(ws, "address", query | {"#d": ["different"]}), [separate])

    def test_history_to_live_handoff(self):
        key = PrivateKey()
        notes = [event(key, str(i)) for i in range(8)]
        with connection() as writer, connection() as reader:
            for note in notes[:4]:
                publish(writer, note)
            send(reader, "REQ", "handoff", {"authors": [notes[0]["pubkey"]]})
            for note in notes[4:]:
                publish(writer, note)
            before, after = [], []
            seen_eose = False
            while len(before) + len(after) < len(notes) or not seen_eose:
                reply = receive(reader)
                if reply == ["EOSE", "handoff"]:
                    self.assertFalse(seen_eose)
                    seen_eose = True
                else:
                    self.assertEqual(reply[:2], ["EVENT", "handoff"])
                    (after if seen_eose else before).append(reply[2]["id"])
            self.assertCountEqual(before + after, [note["id"] for note in notes])
            self.assertTrue(set(note["id"] for note in notes[:4]).issubset(before))

    def test_live_delivery_during_fragmented_request(self):
        note = event(PrivateKey(), "concurrent delivery")
        with connection() as writer, connection() as reader:
            self.assertEqual(subscribe(reader, "live", {"ids": [note["id"]]}), [])

            def fragments():
                yield '["REQ","partial",'
                # Finish this request only after the idle reader receives a live update.
                publish(writer, note)
                self.assertEqual(receive(reader), ["EVENT", "live", note])
                yield '{"ids":[]}]'

            reader.send(fragments())
            self.assertEqual(receive(reader), ["EOSE", "partial"])

    def test_subscription_capacity(self):
        with connection() as ws:
            for index in range(16):
                self.assertEqual(subscribe(ws, str(index), {"limit": 0}), [])
            send(ws, "REQ", "extra", {"limit": 0})
            reply = receive(ws)
            self.assertEqual(reply[:2], ["CLOSED", "extra"])
            self.assertRegex(reply[2], r"^[a-z-]+: .+")
            send(ws, "CLOSE", "0")
            self.assertEqual(subscribe(ws, "extra", {"limit": 0}), [])

    def test_live_fanout_at_connection_capacity(self):
        item = event(PrivateKey(), "fanout", kind=20001)
        with ExitStack() as clients:
            writer = clients.enter_context(connection())
            readers = [clients.enter_context(connection()) for _ in range(31)]
            for ws in readers:
                self.assertEqual(subscribe(ws, "live", {"ids": [item["id"]]}), [])
            with self.assertRaises(InvalidStatus) as refused:
                clients.enter_context(connection())
            self.assertEqual(refused.exception.response.status_code, 503)
            self.assertEqual(request("GET", "/"), (200, b"Hello, world!\n"))
            publish(writer, item)
            for ws in readers:
                self.assertEqual(receive(ws), ["EVENT", "live", item])
            readers.pop().close()
            replacement = clients.enter_context(connection())
            self.assertEqual(subscribe(replacement, "live", {"ids": [item["id"]]}), [])

    def test_invalid_requests(self):
        with connection() as ws:
            ws.send("not JSON")
            self.assertEqual(receive(ws)[0], "NOTICE")
            send(ws, "UNKNOWN")
            self.assertEqual(receive(ws)[0], "NOTICE")
            for key in ("ids", "authors", "#e", "#p"):
                for entry in ("a" * 63, "A" * 64):
                    send(ws, "REQ", "bad", {key: [entry]})
                    reply = receive(ws)
                    self.assertEqual(reply[:2], ["CLOSED", "bad"])
                    self.assertRegex(reply[2], r"^[a-z-]+: .+")
            self.assertEqual(subscribe(ws, "valid", {"limit": 0}), [])

    def test_nak_client(self):
        # Use an independent Nostr client's relay connection, signer and query decoder.
        with tempfile.TemporaryDirectory() as config:
            def nak(*args, payload):
                result = subprocess.run(
                    ["nak", "--config-path", config, *args], input=json.dumps(payload),
                    text=True, stdout=subprocess.PIPE, timeout=30, check=True,
                )
                return json.loads(result.stdout)

            note = nak("event", "--sec", PrivateKey().to_hex(), URL, payload={"kind": 1, "content": "nak interop"})
            self.assertEqual(nak("req", URL, payload={"ids": [note["id"]]}), note)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--empty"]:
        with connection() as ws:
            assert subscribe(ws, "after-reboot", {}) == [], "Events survived reboot"
    else:
        unittest.main(verbosity=2)
