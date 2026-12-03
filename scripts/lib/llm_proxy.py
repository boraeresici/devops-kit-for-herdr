# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Egress proxy for the LLM scan stage (S2.5, Fable review #1).

The scanner runs in a jail with no network at all. Its only way out is a UNIX socket in
/work, served by this proxy on the host, which:
- accepts exactly one kind of request: POST to the provider's chat endpoint
  (anthropic: /v1/messages, openrouter: /api/v1/chat/completions), with a JSON body,
  Content-Length, no chunked encoding, bounded header and body sizes;
- vets the body: only the fields SkillSpector uses, the pinned model only, no tools,
  server tools, MCP servers, streaming or routing/plugins; max_tokens is lowered to a cap;
- sends it only to the fixed provider host over HTTPS, with a fixed set of headers and
  the real API key added here: the key never enters the jail (the scanner gets a dummy);
- caps the number of requests and response sizes per scan.
A compromised scanner can therefore only spend a bounded number of model calls on the
scan key; it cannot reach any other host, the host loopback, or the key itself.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import threading
import urllib.parse

PROVIDERS = {
    "anthropic": {"host": "api.anthropic.com", "path": "/v1/messages",
                  "auth": lambda key: {"x-api-key": key},
                  "pass": {"anthropic-version": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")}},
    "openrouter": {"host": "openrouter.ai", "path": "/api/v1/chat/completions",
                   "auth": lambda key: {"authorization": f"Bearer {key}"}, "pass": {}},
}
# Fields SkillSpector v2.13.7 sends (observed), per provider. Anything else is refused.
ALLOWED_FIELDS = {
    "anthropic": {"model", "messages", "max_tokens", "output_config", "system", "temperature", "top_p", "top_k",
                  "stop_sequences"},
    "openrouter": {"model", "messages", "max_tokens", "response_format", "temperature", "top_p", "stop", "seed"},
}
MAX_TOKENS_CAP = 8192
MAX_CONCURRENT = 8
SLOT_WAIT = 240  # seconds a request may wait for a free slot
CONNECTION_DEADLINE = 300
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
UPSTREAM_TIMEOUT = 180


def _text_only(content) -> bool:
    """A string, or a list of {"type": "text", "text": str} blocks (cache_control allowed)."""
    if isinstance(content, str):
        return True
    if not isinstance(content, list) or not content:
        return False
    return all(isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
               and set(b) <= {"type", "text", "cache_control"} for b in content)


class LlmProxy:
    def __init__(self, provider: str, key: str, unix_path: str, model: str, max_requests: int = 120,
                 connect=None) -> None:
        if provider not in PROVIDERS:
            raise ValueError("unknown provider")
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,100}", model or ""):
            raise ValueError("a pinned model name is required")
        self.provider = provider
        self.model = model
        self.spec = PROVIDERS[provider]
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self.key = key
        self.max_requests = max_requests
        self.count = 0
        self.succeeded = 0  # upstream replied 2xx (RT1-05)
        self.refused = 0
        # Diagnostics (counts and fixed names only, never content): why requests were refused,
        # which HTTP statuses and error types the provider answered, which unknown fields came.
        self.refusals: dict[str, int] = {}
        self.statuses: dict[str, int] = {}
        self.error_types: dict[str, int] = {}
        self.unexpected_fields: set[str] = set()
        self._lock = threading.Lock()
        self._connect = connect or self._https
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(unix_path)
        os.chmod(unix_path, 0o600)
        self.sock.listen(64)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self._thread.join(timeout=5)

    # --- upstream ---------------------------------------------------------------------------
    def _https(self, host: str) -> http.client.HTTPSConnection:
        ctx = ssl.create_default_context()
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if proxy:  # host-side egress proxy (e.g. a corporate one); never used inside the jail
            p = urllib.parse.urlsplit(proxy)
            conn = http.client.HTTPSConnection(p.hostname, p.port or (443 if p.scheme == "https" else 80),
                                               timeout=UPSTREAM_TIMEOUT, context=ctx)
            conn.set_tunnel(host, 443)
            return conn
        return http.client.HTTPSConnection(host, 443, timeout=UPSTREAM_TIMEOUT, context=ctx)

    # --- serving ----------------------------------------------------------------------------
    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                if self._stop.is_set():
                    return
                self._stop.wait(0.05)  # e.g. EMFILE: keep serving
                continue
            # Wait for a free slot instead of refusing: SkillSpector runs more LLM calls in
            # parallel than MAX_CONCURRENT, and a refusal fails its analysis (first CI run).
            # Further connections wait in the listen backlog meanwhile.
            waited = 0.0
            while not self._slots.acquire(timeout=0.5):
                waited += 0.5
                if self._stop.is_set() or waited >= SLOT_WAIT:
                    break
            else:
                threading.Thread(target=self._guarded, args=(conn,), daemon=True).start()
                continue
            self._refuse(conn, 503, "too many concurrent requests")
            conn.close()
            continue

    def _guarded(self, conn) -> None:
        try:
            self._handle(conn)
        finally:
            self._slots.release()

    def vet(self, body: dict) -> bytes | None:
        """The body to forward (re-serialized, max_tokens capped), or None to refuse."""
        extra = set(body) - ALLOWED_FIELDS[self.provider]
        if extra:
            with self._lock:
                self.unexpected_fields |= {f for f in extra if isinstance(f, str)
                                           and re.fullmatch(r"[a-z_]{1,40}", f)} if len(self.unexpected_fields) < 20 else set()
            return None
        if body.get("model") != self.model:
            return None
        if not isinstance(body.get("messages"), list) or not body["messages"]:
            return None
        # Text only (RT1-05): image/document blocks with URL sources would let the provider fetch
        # attacker-chosen URLs on the scanner's behalf.
        for m in body["messages"]:
            if not (isinstance(m, dict) and set(m) <= {"role", "content"} and m.get("role") in ("user", "assistant", "system")
                    and _text_only(m.get("content"))):
                return None
        if "system" in body and not _text_only(body["system"]):
            return None
        mt = body.get("max_tokens")
        if mt is not None and not (isinstance(mt, int) and not isinstance(mt, bool) and mt > 0):
            return None
        body = dict(body, max_tokens=min(mt or MAX_TOKENS_CAP, MAX_TOKENS_CAP))
        oc = body.get("output_config")
        if oc is not None:
            fmt = oc.get("format") if isinstance(oc, dict) else None
            if set(oc) - {"format", "effort"} or not (isinstance(fmt, dict) and fmt.get("type") == "json_schema"
                                                     and set(fmt) <= {"type", "schema"}):
                return None
        rf = body.get("response_format")
        if rf is not None and not (isinstance(rf, dict) and rf.get("type") in ("json_schema", "json_object")):
            return None
        return json.dumps(body, separators=(",", ":")).encode()

    @staticmethod
    def _reply(conn, status: int, body: bytes = b"", ctype: str = "application/json") -> None:
        reason = http.client.responses.get(status, "Error")
        head = (f"HTTP/1.1 {status} {reason}\r\ncontent-type: {ctype}\r\ncontent-length: {len(body)}\r\n"
                "connection: close\r\n\r\n").encode("ascii")
        try:
            conn.sendall(head + body)
        except OSError:
            pass

    def _bump(self, table: dict, key: str) -> None:
        with self._lock:
            if key in table or len(table) < 20:
                table[key] = table.get(key, 0) + 1

    def _refuse(self, conn, status: int, why: str) -> None:
        with self._lock:
            self.refused += 1
        self._bump(self.refusals, why)
        self._reply(conn, status, json.dumps({"error": {"type": "hdk_proxy", "message": why}}).encode())

    def _handle(self, conn) -> None:
        import time
        deadline = time.monotonic() + CONNECTION_DEADLINE
        try:
            conn.settimeout(30)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > MAX_HEADER_BYTES:
                    return self._refuse(conn, 431, "headers too large")
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3 or parts[0] != "POST" or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
                return self._refuse(conn, 405, "only POST")
            if parts[1].split("?", 1)[0] != self.spec["path"]:
                return self._refuse(conn, 403, "endpoint not allowed")
            headers = {}
            for ln in lines[1:]:
                name, sep, value = ln.partition(":")
                if not sep:
                    return self._refuse(conn, 400, "bad header")
                headers[name.strip().lower()] = value.strip()
            if "transfer-encoding" in headers:
                return self._refuse(conn, 400, "chunked bodies not accepted")
            try:
                length = int(headers.get("content-length", ""))
            except ValueError:
                return self._refuse(conn, 411, "content-length required")
            if not 0 < length <= MAX_BODY_BYTES:
                return self._refuse(conn, 413, "body too large")
            with self._lock:
                exhausted = self.count >= self.max_requests
            if exhausted:  # check before reading the body
                return self._refuse(conn, 429, "request budget for this scan used up")
            body = rest
            while len(body) < length:
                if time.monotonic() > deadline:
                    return self._refuse(conn, 408, "request too slow")
                chunk = conn.recv(min(65536, length - len(body)))
                if not chunk:
                    return
                body += chunk
            body = body[:length]
            try:
                parsed = json.loads(body)
                if not isinstance(parsed, dict):
                    raise ValueError
            except ValueError:
                return self._refuse(conn, 400, "JSON object body required")
            try:
                body = self.vet(parsed)
            except Exception:  # RT1-05: a malformed body is a counted refusal, never a crash
                body = None
            if body is None:
                return self._refuse(conn, 403, "request body not allowed (model, fields or tools)")
            length = len(body)
            with self._lock:
                if self.count >= self.max_requests:
                    over = True
                else:
                    self.count += 1
                    over = False
            if over:
                return self._refuse(conn, 429, "request budget for this scan used up")
            out = {"content-type": "application/json", "content-length": str(length),
                   "user-agent": "hdk-llm-proxy/1"}
            for name, rx in self.spec["pass"].items():
                if name in headers and rx.fullmatch(headers[name]):
                    out[name] = headers[name]
            out.update(self.spec["auth"](self.key))  # the real key is added only here
            self._forward(conn, out, body)
        except (OSError, UnicodeError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _forward(self, conn, headers: dict, body: bytes) -> None:
        try:
            up = self._connect(self.spec["host"])
            up.request("POST", self.spec["path"], body=body, headers=headers)
            resp = up.getresponse()
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            ctype = resp.getheader("content-type", "application/json")
            up.close()
        except (OSError, http.client.HTTPException):
            return self._refuse(conn, 502, "upstream unreachable")
        if len(data) > MAX_RESPONSE_BYTES:
            return self._refuse(conn, 502, "upstream response too large")
        if not re.fullmatch(r"[A-Za-z0-9/.+;=\- ]{1,100}", ctype or ""):
            ctype = "application/json"
        self._bump(self.statuses, str(resp.status) if 100 <= resp.status <= 599 else "other")
        if 200 <= resp.status < 300:
            with self._lock:
                self.succeeded += 1
        else:
            try:
                et = json.loads(data).get("error", {}).get("type")
            except (ValueError, AttributeError):
                et = None
            self._bump(self.error_types, et if isinstance(et, str) and re.fullmatch(r"[a-z_]{1,40}", et)
                       else "unparsed")
        self._reply(conn, resp.status if 100 <= resp.status <= 599 else 502, data, ctype)


# Runs inside the jail: listens on 127.0.0.1:PORT in the jail's own (empty) network
# namespace and relays each connection to the proxy's UNIX socket in /work.
RELAY = r"""
import os, socket, sys, threading
port, path, ready = int(sys.argv[1]), sys.argv[2], sys.argv[3]
# "lo" was brought up by jail_drop.py before privileges were dropped.
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(32)
open(ready, "w").close()
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def handle(c):
    u = socket.socket(socket.AF_UNIX)
    try: u.connect(path)
    except OSError: c.close(); return
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    pipe(u, c)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""
