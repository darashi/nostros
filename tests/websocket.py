import os
import time
from http.client import HTTPConnection

from websockets.exceptions import ConnectionClosedError
from websockets.sync.client import connect


host = "127.0.0.1"
port = int(os.environ["PORT"])
url = f"ws://{host}:{port}/"
greeting = "Hello, world!\n"


def request(method, path, headers=None):
    conn = HTTPConnection(host, port, timeout=3)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


with connect(url, open_timeout=3, close_timeout=3) as ws:
    assert ws.recv(timeout=3) == greeting
    assert request("GET", "/") == (200, greeting.encode())
    assert request("HEAD", "/") == (200, b"")
    with connect(url, open_timeout=3, close_timeout=3) as second:
        assert second.recv(timeout=3) == greeting

    # An idle WebSocket must outlive the three-second HTTP header timeout.
    time.sleep(3.2)
    assert ws.ping(b"hello").wait(timeout=3)
    ws.send(["Hello, ", "world!"])
    assert ws.recv(timeout=3) == "Hello, world!"
    binary = bytes(range(256)) * 16
    ws.send(binary)
    assert ws.recv(timeout=3) == binary

assert ws.close_code == 1000
headers = {
    "Connection": "Upgrade",
    "Upgrade": "websocket",
    "Sec-WebSocket-Version": "13",
    "Sec-WebSocket-Key": "invalid",
}
assert request("GET", "/", headers) == (400, b"")
assert request("GET", "/missing", headers) == (404, b"")
headers.update({"Sec-WebSocket-Version": "12", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
assert request("GET", "/", headers) == (426, b"")

with connect(url, open_timeout=3, close_timeout=3) as ws:
    assert ws.recv(timeout=3) == greeting
    ws.send(bytes(4097))
    try:
        ws.recv(timeout=3)
    except ConnectionClosedError:
        assert ws.close_code == 1009
    else:
        raise AssertionError("Expected the server to close an oversized message")
