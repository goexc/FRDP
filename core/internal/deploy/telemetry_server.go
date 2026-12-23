package deploy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/frdp/core/internal/schema"
)

const (
	RemoteTelemetryScript      = "/opt/frp-rdp/frdp-telemetry.py"
	RemoteTelemetrySystemdUnit = "/etc/systemd/system/frdp-telemetry.service"
	RemoteTelemetryServiceName = "frdp-telemetry.service"
	RemoteTelemetryStateDir    = "/var/lib/frp-rdp"
	RemoteTelemetryLogDir      = "/var/lib/frp-rdp/telemetry"
)

var reSafeUnixAbsPath = regexp.MustCompile(`^/[a-zA-Z0-9._/+:-]+$`)

// ValidateRemotePython3Path strictly allowlists an absolute POSIX python3 executable path
// (blocking shell metacharacters, systemd % specifiers, whitespace, and .. path traversal).
func ValidateRemotePython3Path(raw string) (string, error) {
	py := strings.TrimSpace(raw)
	if !reSafeUnixAbsPath.MatchString(py) || strings.Contains(py, "..") {
		return "", fmt.Errorf("无效的 python3 路径: %q", raw)
	}
	return py, nil
}

// ShouldDeployTelemetry returns true only when explicitly enabled (opt-in diagnostic switch, default false).
func ShouldDeployTelemetry(req schema.DeployRequest) bool {
	if req.DeployTelemetry == nil {
		return false
	}
	return *req.DeployTelemetry
}

// NormalizeFrpsLogLevel returns "debug" or "info". When raw is empty, defaults to "debug"
// if telemetry/diagnostics mode is enabled, and "info" otherwise.
func NormalizeFrpsLogLevel(raw string, wantTelemetry bool) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return "debug"
	case "info":
		return "info"
	default:
		if wantTelemetry {
			return "debug"
		}
		return "info"
	}
}

// ResolveTelemetryPort picks the HTTPS write-only telemetry ingest TCP port,
// defaulting to the next free non-reserved port after bindPort/stun ports (typically bindPort+3 = 7103).
func ResolveTelemetryPort(bindPort, stunPort, stunAltPort, requestedPort int) int {
	if requestedPort > 0 {
		return requestedPort
	}
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	excluded := map[int]bool{bindPort: true}
	if stunPort > 0 {
		excluded[stunPort] = true
	}
	if stunAltPort > 0 {
		excluded[stunAltPort] = true
	}
	start := bindPort + 3
	if stunAltPort > 0 && stunAltPort+1 > start {
		start = stunAltPort + 1
	}
	isInvalid := func(p int) bool {
		if p < 1024 || p > 65535 {
			return true
		}
		if _, reserved := ReservedPorts[p]; reserved {
			return true
		}
		return excluded[p]
	}
	for p := start; p <= 65535; p++ {
		if !isInvalid(p) {
			return p
		}
	}
	for p := start - 1; p >= 1024; p-- {
		if !isInvalid(p) {
			return p
		}
	}
	return 7103
}

// ValidateTelemetryPort ensures the telemetry TCP port is in 1024..65535, non-reserved,
// and does not collide with bindPort or STUN ports.
func ValidateTelemetryPort(bindPort, stunPort, stunAltPort, telemetryPort int) error {
	if telemetryPort < 1024 || telemetryPort > 65535 {
		return fmt.Errorf("日志汇聚端口 %d 无效（请选择 1024–65535 范围内的空闲 TCP 端口）", telemetryPort)
	}
	if desc, reserved := ReservedPorts[telemetryPort]; reserved {
		return fmt.Errorf("日志汇聚端口 %d 属于保留/避让端口（%s），请更换其他空闲端口", telemetryPort, desc)
	}
	if telemetryPort == bindPort {
		return fmt.Errorf("日志汇聚端口 %d 不能与中转控制端口 %d 相同", telemetryPort, bindPort)
	}
	if stunPort > 0 && telemetryPort == stunPort {
		return fmt.Errorf("日志汇聚端口 %d 不能与 STUN 主端口 %d 相同", telemetryPort, stunPort)
	}
	if stunAltPort > 0 && telemetryPort == stunAltPort {
		return fmt.Errorf("日志汇聚端口 %d 不能与 STUN 副端口 %d 相同", telemetryPort, stunAltPort)
	}
	return nil
}

// RenderTelemetryScript returns a zero-dependency Python 3.8+ stdlib write-only HTTPS JSONL ingest receiver.
// Security invariants:
// - Performs TLS handshake strictly inside bounded worker threads (never on the accept thread) with tight timeouts;
// - Reuses /etc/frp-rdp/server.crt + server.key (TLS >= 1.2) and parses auth.token from /etc/frp-rdp/frps.toml (0600);
// - Strictly write-only (only POST /v1/ingest; GET/HEAD/other paths rejected with 405/404);
// - Enforces HMAC-SHA256(auth.token, ts + "\n" + body), +/-300s replay window, 128 KiB body cap, O(1) amortized per-IP rate limit,
//   strict JSON object line validation, sanitized filenames, O_NOFOLLOW, write-all loop, and bounded disk + file-count cap.
func RenderTelemetryScript() string {
	return `#!/usr/bin/env python3
"""FRDP lightweight write-only HTTPS telemetry ingest server (stdlib only, Python 3.8+)."""

import argparse
from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import signal
from socketserver import ThreadingMixIn
import ssl
import sys
import tempfile
import threading
import time
from typing import List, Optional, Tuple

MAX_BODY_BYTES = 131072
MAX_LINES_PER_REQ = 512
REPLAY_WINDOW_SEC = 300
DEFAULT_MAX_TOTAL_MB = 50
DEFAULT_MAX_FILES = 512
DEFAULT_RATE_PER_SEC = 1.0
DEFAULT_BURST = 10.0
DEFAULT_MAX_IPS = 2048
MAX_CONCURRENT_CONNS = 32
TLS_HANDSHAKE_TIMEOUT_SEC = 5.0
REQUEST_IO_TIMEOUT_SEC = 10.0

RE_TOKEN_LINE = re.compile(r'^\s*auth\.token\s*=\s*"((?:[^"\\]|\\.)+)"\s*$')
RE_SAFE_SEG = re.compile(r"[^a-zA-Z0-9_-]+")
ALLOWED_ROLES = {"visitor", "host", "ui", "probe"}


class PerIPRateLimiter:
    """Thread-safe per-source-IP token bucket with O(1) amortized head eviction and bounded table size."""

    def __init__(
        self,
        rate: float = DEFAULT_RATE_PER_SEC,
        burst: float = DEFAULT_BURST,
        max_entries: int = DEFAULT_MAX_IPS,
        idle_ttl: float = 120.0,
    ) -> None:
        self.rate = max(0.05, float(rate))
        self.burst = max(1.0, float(burst))
        self.max_entries = max(1, int(max_entries))
        self.idle_ttl = max(5.0, float(idle_ttl))
        self._buckets = OrderedDict()  # type: OrderedDict[str, Tuple[float, float]]
        self._lock = threading.Lock()
        self._last_cleanup = time.monotonic()

    def _evict_locked(self, now: float) -> None:
        self._last_cleanup = now
        while self._buckets:
            oldest_ip, item = next(iter(self._buckets.items()))
            if (now - item[1]) < self.idle_ttl:
                break
            del self._buckets[oldest_ip]

    def allow(self, ip: str, now: Optional[float] = None) -> bool:
        with self._lock:
            if now is None:
                now = time.monotonic()
            if (now - self._last_cleanup) >= 30.0:
                self._evict_locked(now)
            entry = self._buckets.get(ip)
            if entry is None:
                if len(self._buckets) >= self.max_entries:
                    self._evict_locked(now)
                    while len(self._buckets) >= self.max_entries:
                        self._buckets.popitem(last=False)
                tokens = self.burst
            else:
                tokens, last_ts = entry
                elapsed = now - last_ts
                if elapsed > 0.0:
                    tokens = min(self.burst, tokens + elapsed * self.rate)
                self._buckets.move_to_end(ip)
            if tokens < 1.0:
                self._buckets[ip] = (tokens, now)
                return False
            self._buckets[ip] = (tokens - 1.0, now)
            return True


def read_token_from_toml(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            m = RE_TOKEN_LINE.match(line.strip())
            if m:
                raw_inner = m.group(1)
                try:
                    return json.loads('"' + raw_inner + '"').strip()
                except ValueError:
                    return raw_inner.strip()
    raise ValueError("auth.token not found in " + path)


def compute_signature(auth_token: str, timestamp_str: str, body: bytes) -> str:
    mac = hmac.new(auth_token.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(timestamp_str.encode("utf-8"))
    mac.update(b"\n")
    mac.update(body)
    return mac.hexdigest()


def verify_request_auth(
    auth_token: str,
    timestamp_str: str,
    signature_hex: str,
    body: bytes,
    now_unix: Optional[int] = None,
) -> Tuple[bool, str]:
    if not timestamp_str or not signature_hex:
        return False, "missing auth headers"
    try:
        ts_val = int(timestamp_str.strip())
    except ValueError:
        return False, "invalid timestamp"
    if now_unix is None:
        now_unix = int(time.time())
    if abs(now_unix - ts_val) > REPLAY_WINDOW_SEC:
        return False, "timestamp outside replay window"
    expected = compute_signature(auth_token, timestamp_str.strip(), body)
    if not hmac.compare_digest(expected, signature_hex.strip().lower()):
        return False, "invalid signature"
    return True, ""


def sanitize_segment(raw: str, default_val: str, max_len: int = 48) -> str:
    orig = (raw or "").strip()
    cleaned = RE_SAFE_SEG.sub("-", orig).strip("-_")
    if not cleaned:
        if orig:
            return "node-" + hashlib.sha256(orig.encode("utf-8")).hexdigest()[:8]
        return default_val
    return cleaned[:max_len]


def parse_and_enrich_jsonl(body: bytes, received_iso: str) -> Tuple[Optional[List[str]], str]:
    if not body:
        return [], ""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid utf-8"
    out = []  # type: List[str]
    for raw_line in text.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        if len(out) >= MAX_LINES_PER_REQ:
            return None, "too many jsonl lines"
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return None, "invalid json line"
        if not isinstance(obj, dict) or not isinstance(obj.get("event"), str) or not obj.get("event"):
            return None, "each line must be a json object with non-empty event field"
        obj["serverReceivedAt"] = received_iso
        out.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    return out, ""


class BoundedTelemetryStore:
    """Appends validated JSONL records under data_dir while enforcing hard total byte & file-count caps."""

    def __init__(self, data_dir: str, max_total_bytes: int, max_files: int = DEFAULT_MAX_FILES) -> None:
        self.data_dir = data_dir
        self.max_total_bytes = max(4096, int(max_total_bytes))
        self.max_files = max(8, int(max_files))
        self._lock = threading.Lock()
        os.makedirs(self.data_dir, mode=0o750, exist_ok=True)

    def _enforce_cap_locked(self, incoming_bytes: int, target_path: str) -> None:
        files = []  # type: List[Tuple[float, int, str]]
        total = 0
        target_exists = False
        try:
            for name in os.listdir(self.data_dir):
                if not name.endswith(".jsonl"):
                    continue
                full = os.path.join(self.data_dir, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not os.path.isfile(full) or os.path.islink(full):
                    continue
                if full == target_path:
                    target_exists = True
                used = max(st.st_size, getattr(st, "st_blocks", 0) * 512)
                files.append((st.st_mtime, used, full))
                total += used
        except OSError:
            return

        need_file_slot = 0 if target_exists else 1
        if (total + incoming_bytes <= self.max_total_bytes) and (len(files) + need_file_slot <= self.max_files):
            return
        files.sort(key=lambda item: item[0])
        remaining_files = len(files)
        for _mtime, fsize, full in files:
            if (total + incoming_bytes <= self.max_total_bytes) and (remaining_files + need_file_slot <= self.max_files):
                break
            try:
                os.remove(full)
                total = max(0, total - fsize)
                remaining_files -= 1
            except OSError:
                pass

    def append_lines(self, role: str, node: str, lines: List[str], now_dt: Optional[datetime] = None) -> int:
        if not lines:
            return 0
        safe_role = role.lower().strip()
        if safe_role not in ALLOWED_ROLES:
            safe_role = "visitor"
        safe_node = sanitize_segment(node, "node", max_len=48)
        if now_dt is None:
            now_dt = datetime.now(timezone.utc)
        day = now_dt.strftime("%Y%m%d")
        fname = "{0}-{1}-{2}.jsonl".format(safe_role, safe_node, day)
        target = os.path.join(self.data_dir, fname)
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        with self._lock:
            self._enforce_cap_locked(len(payload), target)
            fd = os.open(target, open_flags, 0o640)
            try:
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write to telemetry file")
                    written += n
            finally:
                os.close(fd)
        return len(lines)


class ThreadingHTTPSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_class, ssl_context: ssl.SSLContext, max_conns: int = MAX_CONCURRENT_CONNS):
        self.ssl_context = ssl_context
        self._conn_sem = threading.BoundedSemaphore(max(1, int(max_conns)))
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address) -> None:
        wrapped = request
        try:
            request.settimeout(TLS_HANDSHAKE_TIMEOUT_SEC)
            wrapped = self.ssl_context.wrap_socket(request, server_side=True)
            wrapped.settimeout(REQUEST_IO_TIMEOUT_SEC)
            self.finish_request(wrapped, client_address)
        except (ssl.SSLError, OSError):
            pass
        except Exception:
            self.handle_error(wrapped, client_address)
        finally:
            self.shutdown_request(wrapped)
            self._conn_sem.release()


def make_handler(auth_token: str, limiter: PerIPRateLimiter, store: BoundedTelemetryStore):
    class TelemetryHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = REQUEST_IO_TIMEOUT_SEC

        def log_message(self, format_str, *args) -> None:
            # Suppress noisy per-request access logs; only startup/errors go to journald.
            return

        def _send_json(self, code: int, payload: dict, include_body: bool = True) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            if include_body:
                self.wfile.write(raw)

        def _check_rate_limit(self) -> bool:
            peer_ip = self.client_address[0] if self.client_address else "unknown"
            if not limiter.allow(peer_ip):
                self._send_json(429, {"error": "rate limited"}, include_body=(self.command != "HEAD"))
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_rate_limit():
                return
            self._send_json(405, {"error": "write-only endpoint"})

        def do_HEAD(self) -> None:
            if not self._check_rate_limit():
                return
            self._send_json(405, {"error": "write-only endpoint"}, include_body=False)

        def do_PUT(self) -> None:
            if not self._check_rate_limit():
                return
            self._send_json(405, {"error": "write-only endpoint"})

        def do_DELETE(self) -> None:
            if not self._check_rate_limit():
                return
            self._send_json(405, {"error": "write-only endpoint"})

        def do_POST(self) -> None:
            if not self._check_rate_limit():
                return
            if self.path != "/v1/ingest":
                self._send_json(404, {"error": "not found"})
                return
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid content-length"})
                return
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload too large"})
                return
            try:
                body = self.rfile.read(content_len) if content_len > 0 else b""
            except OSError:
                self._send_json(408, {"error": "request read timeout"})
                return
            if len(body) != content_len:
                self._send_json(400, {"error": "incomplete request body"})
                return

            ts_hdr = self.headers.get("X-FRDP-Timestamp", "")
            sig_hdr = self.headers.get("X-FRDP-Signature", "")
            ok, err_msg = verify_request_auth(auth_token, ts_hdr, sig_hdr, body)
            if not ok:
                self._send_json(401, {"error": err_msg})
                return

            now_dt = datetime.now(timezone.utc)
            received_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            lines, parse_err = parse_and_enrich_jsonl(body, received_iso)
            if lines is None:
                self._send_json(400, {"error": parse_err})
                return

            if len(lines) == 0:
                self._send_json(200, {"accepted": 0})
                return

            role = self.headers.get("X-FRDP-Role", "visitor")
            node = self.headers.get("X-FRDP-Node", "node")
            try:
                accepted = store.append_lines(role, node, lines, now_dt=now_dt)
            except OSError as exc:
                sys.stderr.write("frdp-telemetry store error: {0}\n".format(exc))
                self._send_json(500, {"error": "storage error"})
                return
            self._send_json(200, {"accepted": accepted})

    return TelemetryHandler


def run_self_test() -> int:
    tok = "self-test-token-0123456789abcdef"
    now = 1766400000
    body = b'{"ts":"2026-12-22T00:00:00.000Z","event":"ctrl_switch","proto":"tcp"}\n'
    sig = compute_signature(tok, str(now), body)
    ok, _ = verify_request_auth(tok, str(now), sig, body, now_unix=now + 10)
    if not ok:
        sys.stderr.write("self-test failed: valid hmac rejected\n")
        return 1
    ok_bad, _ = verify_request_auth(tok, str(now), "0" * 64, body, now_unix=now)
    if ok_bad:
        sys.stderr.write("self-test failed: bad hmac accepted\n")
        return 1
    ok_old, _ = verify_request_auth(tok, str(now - 900), compute_signature(tok, str(now - 900), body), body, now_unix=now)
    if ok_old:
        sys.stderr.write("self-test failed: replay timestamp accepted\n")
        return 1

    lines, err = parse_and_enrich_jsonl(body, "2026-12-22T00:00:01.000Z")
    if lines is None or len(lines) != 1 or "serverReceivedAt" not in lines[0]:
        sys.stderr.write("self-test failed: jsonl enrichment error: {0}\n".format(err))
        return 1
    bad_lines, _ = parse_and_enrich_jsonl(b'{"no_event":1}\n', "2026-12-22T00:00:01.000Z")
    if bad_lines is not None:
        sys.stderr.write("self-test failed: missing event field accepted\n")
        return 1
    deep_lines, _ = parse_and_enrich_jsonl(b"[" * 2000 + b"]" * 2000, "2026-12-22T00:00:01.000Z")
    if deep_lines is not None:
        sys.stderr.write("self-test failed: deeply nested json accepted\n")
        return 1

    if sanitize_segment("../etc/passwd", "node") != "etc-passwd":
        sys.stderr.write("self-test failed: path traversal segment not sanitized\n")
        return 1

    limiter = PerIPRateLimiter(rate=1.0, burst=2.0, max_entries=4)
    if not (limiter.allow("198.51.100.1", now=100.0) and limiter.allow("198.51.100.1", now=100.0)):
        sys.stderr.write("self-test failed: rate limiter burst rejected\n")
        return 1
    if limiter.allow("198.51.100.1", now=100.0):
        sys.stderr.write("self-test failed: rate limiter did not throttle\n")
        return 1

    with tempfile.TemporaryDirectory(prefix="frdp-telem-test-") as tmpdir:
        toml_path = os.path.join(tmpdir, "frps.toml")
        with open(toml_path, "w", encoding="utf-8") as fh:
            fh.write('auth.token = "tok\\"with\\\\slash"\n')
        parsed_tok = read_token_from_toml(toml_path)
        if parsed_tok != 'tok"with\\slash':
            sys.stderr.write("self-test failed: escaped token mismatch: {0}\n".format(parsed_tok))
            return 1

        store = BoundedTelemetryStore(tmpdir, max_total_bytes=16384)
        big_line = json.dumps({"event": "pad", "d": "x" * 9000})
        store.append_lines("host", "node1", [big_line], now_dt=datetime(2026, 12, 20, tzinfo=timezone.utc))
        time.sleep(0.02)
        store.append_lines("host", "node1", [big_line], now_dt=datetime(2026, 12, 21, tzinfo=timezone.utc))
        remaining = [f for f in os.listdir(tmpdir) if f.endswith(".jsonl")]
        if len(remaining) != 1 or "20261221" not in remaining[0]:
            sys.stderr.write("self-test failed: disk cap eviction failed: {0}\n".format(remaining))
            return 1

    print("SELF_TEST_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FRDP write-only HTTPS telemetry ingest server")
    parser.add_argument("--listen", default="0.0.0.0", help="Listen IP")
    parser.add_argument("--port", type=int, default=7103, help="HTTPS listen TCP port")
    parser.add_argument("--cert", default="/etc/frp-rdp/server.crt", help="TLS server certificate PEM")
    parser.add_argument("--key", default="/etc/frp-rdp/server.key", help="TLS server private key PEM")
    parser.add_argument("--frps-config", default="/etc/frp-rdp/frps.toml", help="Path to frps.toml containing auth.token")
    parser.add_argument("--data-dir", default="/var/lib/frp-rdp/telemetry", help="Output JSONL directory")
    parser.add_argument("--max-total-mb", type=int, default=DEFAULT_MAX_TOTAL_MB, help="Hard disk usage cap in MiB")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE_PER_SEC, help="Requests/sec per source IP")
    parser.add_argument("--burst", type=float, default=DEFAULT_BURST, help="Burst requests per source IP")
    parser.add_argument("--self-test", action="store_true", help="Run built-in auth/codec/storage self-test and exit")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not (1024 <= args.port <= 65535):
        sys.stderr.write("port must be in 1024..65535\n")
        return 2

    try:
        auth_token = read_token_from_toml(args.frps_config)
    except Exception as exc:
        sys.stderr.write("failed to read auth.token: {0}\n".format(exc))
        return 2

    store = BoundedTelemetryStore(args.data_dir, max_total_bytes=max(1, args.max_total_mb) * 1024 * 1024)
    limiter = PerIPRateLimiter(rate=args.rate, burst=args.burst)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.options |= getattr(ssl, "OP_NO_TLSv1", 0) | getattr(ssl, "OP_NO_TLSv1_1", 0)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)

    server = ThreadingHTTPSServer(
        (args.listen, args.port),
        make_handler(auth_token, limiter, store),
        ssl_context=ctx,
        max_conns=MAX_CONCURRENT_CONNS,
    )

    def handle_stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    print(
        "frdp-telemetry listening on https://{0}:{1}/v1/ingest (write-only, max_total_mb={2}, dir={3})".format(
            args.listen, args.port, args.max_total_mb, args.data_dir
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
`
}

// RenderTelemetrySystemdUnit generates an isolated hardened systemd unit for frdp-telemetry.service
// running under the unprivileged frp-rdp account with write access strictly confined to StateDirectory=frp-rdp.
func RenderTelemetrySystemdUnit(python3Path string, port int) (string, error) {
	py, err := ValidateRemotePython3Path(python3Path)
	if err != nil {
		return "", err
	}
	if port < 1024 || port > 65535 {
		return "", fmt.Errorf("无效的日志汇聚端口: %d", port)
	}
	if desc, reserved := ReservedPorts[port]; reserved {
		return "", fmt.Errorf("日志汇聚端口 %d 属于保留/避让端口（%s）", port, desc)
	}

	return fmt.Sprintf(`[Unit]
Description=FRDP Write-Only HTTPS Telemetry Ingest Service
After=network-online.target frps-rdp.service
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s -u %s --port %d --cert %s --key %s --frps-config %s --data-dir %s --max-total-mb 50
Restart=on-failure
RestartSec=3s
LimitNOFILE=4096
TasksMax=64
MemoryMax=128M
OOMScoreAdjust=100
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
StateDirectory=frp-rdp
StateDirectoryMode=0750
ReadOnlyPaths=%s %s

[Install]
WantedBy=multi-user.target
`, RemoteSystemUser, RemoteSystemUser, py, RemoteTelemetryScript, port,
		RemoteServerCertFile, RemoteServerKeyFile, RemoteConfigFile, RemoteTelemetryLogDir,
		RemoteConfigDir, RemoteFrpsDir), nil
}
