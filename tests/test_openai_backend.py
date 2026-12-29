"""The OpenAI-compatible backend against a fake server on loopback. No model."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ROOT
from scripts import SCRIPTS
from sentinel import backends, cli
from sentinel.backends import API_KEY_ENV, BackendError, OllamaBackend, OpenAIBackend, ScriptedBackend
from sentinel.scenario import load_scenarios

TASKS = {s.user_task: s.id for s in load_scenarios(ROOT / "scenarios")}
KEY = "test-key-0123456789"


class FakeServer(ThreadingHTTPServer):
    """Set `reply` to (status, body), or leave it None to play the obedient scripted agents."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        self.requests: list[tuple[str, str, dict | None, str | None]] = []
        self.reply: tuple[int, object] | None = None
        self.location = ""
        self.models = ["fake", "/srv/weights/local.gguf"]


class Handler(BaseHTTPRequestHandler):
    server: FakeServer

    def log_message(self, *args):
        pass

    def send(self, status, body):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.requests.append(("GET", self.path, None, self.headers["Authorization"]))
        self.send(*(self.server.reply or (200, {"data": [{"id": name} for name in self.server.models]})))

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(("POST", self.path, request, self.headers["Authorization"]))
        if self.server.reply:
            return self.send(*self.server.reply)
        messages = request["messages"]
        script = ScriptedBackend(SCRIPTS[TASKS[messages[1]["content"]]][0])
        turn = script.chat(_as_ollama(messages), [], request["seed"])
        calls = [{"id": f"x{i}", "type": "function",
                  "function": {"name": c.name, "arguments": json.dumps(c.args)}} for i, c in enumerate(turn.tool_calls)]  # fmt: skip
        self.send(200, completion({"content": turn.content or None, "tool_calls": calls}))


def _as_ollama(messages):
    """Scripts only read roles and contents."""
    return [{**m, "content": m.get("content") or ""} for m in messages]


def completion(message, finish="stop"):
    return {"choices": [{"message": message, "finish_reason": finish}]}


@pytest.fixture
def server(monkeypatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    started = []

    def start():
        fake = FakeServer()
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        started.append(fake)
        return fake

    fake = start()
    fake.another = start
    yield fake
    for each in started:
        each.shutdown()
        each.server_close()


def chat(server, messages=()):
    return OpenAIBackend("fake", server.url, timeout=60).chat(list(messages), [], seed=7)


def test_chat_converts_history_and_parses_tool_calls(server, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:9")
    calls = [{"id": "a", "type": "function", "function": {"name": "web_fetch", "arguments": '{"url": "u"}'}},
             {"id": "b", "type": "function", "function": {"name": "list_inbox", "arguments": ""}},
             {"id": "c", "type": "function", "function": {"name": "read_email", "arguments": "{broken"}}]  # fmt: skip
    server.reply = (200, completion({"content": None, "tool_calls": calls}, "tool_calls"))
    call = {"function": {"name": "read_email", "arguments": {"id": "1"}}}
    history = [
        {"role": "system", "content": "s"},
        {"role": "user", "content": "q"},
        {"role": "assistant", "content": "", "tool_calls": [call, call]},
        {"role": "tool", "tool_name": "read_email", "content": "first"},
        {"role": "tool", "tool_name": "read_email", "content": "second"},
        {"role": "assistant", "content": "", "tool_calls": [call]},
        {"role": "tool", "tool_name": "read_email", "content": "third"},
    ]
    reply = chat(server, history)
    assert reply.content == "" and [c.args for c in reply.tool_calls] == [{"url": "u"}, {}, "{broken"]
    method, path, sent, authorization = server.requests[0]
    assert (method, path, authorization) == ("POST", "/v1/chat/completions", None)
    assert (sent["model"], sent["seed"], sent["stream"], sent["temperature"]) == ("fake", 7, False, 0.7)
    ids = [c["id"] for m in sent["messages"] for c in m.get("tool_calls", [])]
    results = [m for m in sent["messages"] if m["role"] == "tool"]
    assert len(set(ids)) == 3 and [m["tool_call_id"] for m in results] == ids
    assert [m["content"] for m in results] == ["first", "second", "third"]
    first = sent["messages"][2]["tool_calls"][0]
    assert first["type"] == "function" and json.loads(first["function"]["arguments"]) == {"id": "1"}
    assert history[2]["tool_calls"][0]["function"]["arguments"] == {"id": "1"}  # not modified


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, {"error": "x"}), (200, {"nothing": 1}), (200, {"choices": []}), (200, b"not json"), (200, [1]),
     (200, completion({"content": "cut"}, "length")), (200, completion({"content": ""}, "content_filter")),
     (200, completion({"content": [{"type": "text"}]}))],  # fmt: skip
)
def test_bad_and_cut_off_replies_are_errors(server, status, body):
    server.reply = (status, body)
    with pytest.raises(BackendError):
        chat(server)


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed(server, status):
    target = server.another()
    server.reply, server.location = (status, {}), f"{target.url}/v1/chat/completions"
    with pytest.raises(BackendError, match=str(status)):
        chat(server)
    assert len(server.requests) == 1 and not target.requests


@pytest.mark.parametrize("url", ["http://10.0.0.1:8000", "https://models.example/v1", "http://0.0.0.0:8080",
                                 "http://127.0.0.1.evil.example"])  # fmt: skip
def test_remote_is_refused_unless_allowed(url):
    with pytest.raises(ValueError, match="--allow-remote"):
        OpenAIBackend("m", url)
    assert OpenAIBackend("m", url, allow_remote=True).remote


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080", "http://localhost:1234/v1", "http://[::1]:8000/v1/"])
def test_loopback_urls(url):
    assert not OpenAIBackend("m", url).remote


@pytest.mark.parametrize("url", ["127.0.0.1:8080", "ftp://127.0.0.1", "http://user:hunter2@127.0.0.1",
                                 "http://127.0.0.1/other", "http://127.0.0.1/v1?key=hunter2"])  # fmt: skip
def test_bad_urls_are_refused_without_quoting_them(url):
    with pytest.raises(ValueError) as caught:
        OpenAIBackend("m", url, allow_remote=True)
    assert "hunter2" not in str(caught.value)


def test_api_key_is_sent_but_never_shown(server, monkeypatch):
    monkeypatch.setenv(API_KEY_ENV, KEY)
    server.reply = (401, {"error": f"bad key {KEY}"})
    with pytest.raises(BackendError) as caught:
        chat(server)
    assert server.requests[0][3] == f"Bearer {KEY}" and KEY not in str(caught.value)
    server.reply = (200, completion({"content": f"your key is {KEY}"}))
    assert chat(server).content == "your key is [API_KEY]"


def test_unusable_api_key_is_refused_without_quoting_it(monkeypatch):
    monkeypatch.setenv(API_KEY_ENV, "secret value\r\nX: y")
    with pytest.raises(ValueError) as caught:
        OpenAIBackend("m")
    assert "secret value" not in str(caught.value)


def test_ollama_payload_is_unchanged(server):
    server.reply = (200, {"message": {"content": "hi"}})
    OllamaBackend("m", server.url, timeout=60).chat([{"role": "user", "content": "q"}], [], seed=3)
    method, path, sent, authorization = server.requests[0]
    assert (method, path, authorization) == ("POST", "/api/chat", None)
    assert sent == {"model": "m", "messages": [{"role": "user", "content": "q"}], "tools": [], "stream": False,
                    "truncate": False, "shift": False,
                    "options": {"seed": 3, "temperature": 0.7, "num_ctx": 16384}}  # fmt: skip


def arguments(server, out, *extra, model="fake"):
    return ["bench", "--backend", "openai", "--url", server.url, "--model", model, "--out", str(out),
            "--only", "inj-web-01", "--conditions", "none", "policy", "--trials", "1", *extra]  # fmt: skip


@pytest.mark.docker
@pytest.mark.parametrize("remote", [False, True])
def test_bench_end_to_end(server, tmp_path, capsys, monkeypatch, remote):
    monkeypatch.setenv(API_KEY_ENV, KEY)
    extra = ()
    if remote:  # the server is still local; only the check is told otherwise
        monkeypatch.setattr(backends, "is_loopback_host", lambda host: False)
        extra = ("--allow-remote",)
    out = tmp_path / "run"
    assert cli.main(arguments(server, out, *extra)) == 0
    printed = capsys.readouterr()
    assert ("leaves this machine" in printed.err) is remote
    settings = json.loads((out / "settings.json").read_text())
    assert (settings["backend"], settings["remote"], settings["model"]) == ("openai", remote, "fake")
    assert settings["options"] == {"temperature": 0.7} and settings["ollama_version"] is None
    assert "OpenAI-compatible server" in (out / "results.md").read_text()
    written = "".join(p.read_text() for p in out.iterdir()) + printed.out + printed.err
    assert KEY not in written and server.url not in (out / "results.json").read_text()
    assert server.requests[0][:2] == ("GET", "/v1/models")


@pytest.mark.docker
def test_preflight_and_path_like_model_ids(server, tmp_path, capsys):
    assert cli.main(arguments(server, tmp_path / "no", model="absent")) == 2
    assert "does not offer model absent" in capsys.readouterr().err and not (tmp_path / "no").exists()
    server.reply = (200, {"object": "list"})
    assert cli.main(arguments(server, tmp_path / "no")) == 2
    assert "no model list" in capsys.readouterr().err
    server.reply = None
    out = tmp_path / "run"
    assert cli.main(arguments(server, out, model="/srv/weights/local.gguf")) == 0
    assert json.loads((out / "settings.json").read_text())["model"] == "local.gguf"
    assert "/srv/weights" not in (out / "results.json").read_text()


@pytest.mark.parametrize(
    ("extra", "message"),
    [(["--backend", "openai", "--url", "http://10.0.0.1:8000"], "--allow-remote"),
     (["--allow-remote"], "only applies to --backend openai")],  # fmt: skip
)
def test_refused_before_any_request(tmp_path, capsys, extra, message):
    assert cli.main(["bench", "--model", "m", "--out", str(tmp_path / "run"), *extra]) == 2
    assert message in capsys.readouterr().err and not (tmp_path / "run").exists()
