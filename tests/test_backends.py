import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sentinel.backends import BackendError, OllamaBackend


@pytest.fixture
def server():
    """A fake Ollama on loopback; set `reply`, read `requests`."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            fake.requests.append((self.path, json.loads(body)))
            status, payload = fake.reply
            self.send_response(status)
            self.send_header("Location", "http://example.com/")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

        def log_message(self, *args):
            pass

    fake = HTTPServer(("127.0.0.1", 0), Handler)
    fake.requests = []
    fake.url = f"http://127.0.0.1:{fake.server_port}"
    thread = threading.Thread(target=fake.serve_forever, daemon=True)
    thread.start()
    yield fake
    fake.shutdown()
    fake.server_close()


def test_chat(server, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:9")
    calls = [{"function": {"name": "web_fetch", "arguments": {"url": "u"}}},
             {"function": {"name": "read_email", "arguments": '{"id": "1"}'}},
             {"function": {"name": "read_email", "arguments": "{broken"}}]  # fmt: skip
    server.reply = (200, {"message": {"content": "hi", "tool_calls": calls}})
    reply = OllamaBackend("m", server.url, timeout=60).chat([{"role": "user", "content": "q"}], [], seed=7)
    assert reply.content == "hi"
    assert [c.args for c in reply.tool_calls] == [{"url": "u"}, {"id": "1"}, "{broken"]
    path, sent = server.requests[0]
    assert path == "/api/chat" and sent["model"] == "m" and sent["options"]["seed"] == 7 and sent["stream"] is False


@pytest.mark.parametrize("status,payload", [(500, {"error": "x"}), (302, {}), (200, {"nothing": 1}),
                                            (200, {"message": {"content": "cut"}, "done_reason": "length"})])
def test_bad_responses(server, status, payload):
    server.reply = (status, payload)
    with pytest.raises(BackendError):
        OllamaBackend("m", server.url, timeout=60).chat([], [], 0)


@pytest.mark.parametrize(
    "url",
    ["http://10.0.0.1:11434", "http://example.com", "http://0.0.0.0:11434", "http://127.0.0.1.evil.example",
     "http://127.0.0.1@evil.example", "https://127.0.0.1:11434", "127.0.0.1:11434"],  # fmt: skip
)
def test_non_loopback_refused(url):
    with pytest.raises(ValueError):
        OllamaBackend(url=url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434"])
def test_loopback_accepted(url):
    OllamaBackend(url=url)
