package deploy

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/fatedier/golib/net/stun"

	"github.com/frdp/core/internal/schema"
)

const (
	RemoteStunScript      = "/opt/frp-rdp/frdp-stun.py"
	RemoteStunSystemdUnit = "/etc/systemd/system/frdp-stun.service"
	RemoteStunServiceName = "frdp-stun.service"
)

// ShouldDeployStun returns true when self-hosted STUN deployment is enabled (default true when nil).
func ShouldDeployStun(req schema.DeployRequest) bool {
	if req.DeployStun == nil {
		return true
	}
	return *req.DeployStun
}

// ResolveStunPorts computes default primary and secondary UDP STUN ports derived from bindPort,
// automatically skipping reserved ports and bindPort itself.
func ResolveStunPorts(bindPort, stunPort, stunAltPort int) (int, int) {
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	pickNext := func(start int, exclude ...int) int {
		isExcluded := func(p int) bool {
			if p < 1024 || p > 65535 {
				return true
			}
			if _, reserved := ReservedPorts[p]; reserved {
				return true
			}
			for _, ex := range exclude {
				if p == ex {
					return true
				}
			}
			return false
		}
		for p := start; p <= 65535; p++ {
			if !isExcluded(p) {
				return p
			}
		}
		for p := start - 1; p >= 1024; p-- {
			if !isExcluded(p) {
				return p
			}
		}
		return start
	}

	p1 := stunPort
	if p1 <= 0 {
		p1 = pickNext(bindPort+1, bindPort)
	}
	p2 := stunAltPort
	if p2 <= 0 {
		p2 = pickNext(p1+1, bindPort, p1)
	}
	return p1, p2
}

// ValidateStunPorts verifies that both UDP STUN ports are valid, distinct, non-reserved, and distinct from bindPort.
func ValidateStunPorts(bindPort, stunPort, stunAltPort int) error {
	for _, item := range []struct {
		label string
		port  int
	}{
		{"STUN 主端口", stunPort},
		{"STUN 副端口", stunAltPort},
	} {
		if item.port < 1024 || item.port > 65535 {
			return fmt.Errorf("%s %d 无效（请选择 1024–65535 范围内的空闲 UDP 端口）", item.label, item.port)
		}
		if desc, reserved := ReservedPorts[item.port]; reserved {
			return fmt.Errorf("%s %d 属于保留/避让端口（%s），请更换其他空闲 UDP 端口", item.label, item.port, desc)
		}
		if item.port == bindPort {
			return fmt.Errorf("%s %d 不能与中转控制端口 %d 相同", item.label, item.port, bindPort)
		}
	}
	if stunPort == stunAltPort {
		return fmt.Errorf("STUN 主端口 (%d) 与副端口 (%d) 不能相同（FRP NAT 检测需要两个独立 UDP 端口）", stunPort, stunAltPort)
	}
	return nil
}

// ResolvePublicIPv4 determines the reachable public IPv4 of the target relay server for STUN OTHER-ADDRESS.
func ResolvePublicIPv4(host string, sess *SSHSession) (string, error) {
	trimmed := strings.TrimSpace(host)
	if ip := net.ParseIP(trimmed); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	if sess != nil {
		if v4 := sess.RemoteIPv4(); v4 != "" {
			return v4, nil
		}
	}
	if trimmed != "" {
		if ipAddr, err := net.ResolveIPAddr("ip4", trimmed); err == nil && ipAddr != nil && ipAddr.IP != nil {
			if v4 := ipAddr.IP.To4(); v4 != nil {
				return v4.String(), nil
			}
		}
	}
	return "", fmt.Errorf("无法解析服务器 %q 的 IPv4 公网地址（FRP STUN 需要 IPv4 地址）", trimmed)
}

// RenderStunScript returns a zero-dependency Python 3 stdlib RFC 5389 / RFC 5780 STUN Binding server.
// It only responds to strictly valid STUN Binding Requests (no TURN relay, no amplification vector),
// enforces per-source-IP token-bucket rate limiting with bounded memory, and advertises
// OTHER-ADDRESS / CHANGED-ADDRESS across two UDP ports for FRDP P2P nathole discovery.
func RenderStunScript() string {
	return `#!/usr/bin/env python3
"""FRDP lightweight stateless STUN Binding server (RFC 5389 / RFC 5780)."""

import argparse
from collections import OrderedDict
import ipaddress
import selectors
import signal
import socket
import struct
import sys
import time
from typing import Optional, Tuple

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101

ATTR_MAPPED_ADDRESS = 0x0001
ATTR_CHANGED_ADDRESS = 0x0005
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_OTHER_ADDRESS = 0x802C

DEFAULT_RATE_PER_SEC = 5.0
DEFAULT_BURST = 20.0
DEFAULT_MAX_IPS = 4096
DEFAULT_IDLE_TTL = 60.0
DEFAULT_CLEANUP_INTERVAL = 30.0


class PerIPRateLimiter:
    """Lightweight per-source-IP token bucket with bounded table size and periodic idle eviction."""

    def __init__(
        self,
        rate: float = DEFAULT_RATE_PER_SEC,
        burst: float = DEFAULT_BURST,
        max_entries: int = DEFAULT_MAX_IPS,
        idle_ttl: float = DEFAULT_IDLE_TTL,
        cleanup_interval: float = DEFAULT_CLEANUP_INTERVAL,
    ) -> None:
        self.rate = max(0.1, float(rate))
        self.burst = max(1.0, float(burst))
        self.max_entries = max(1, int(max_entries))
        self.idle_ttl = max(1.0, float(idle_ttl))
        self.cleanup_interval = max(1.0, float(cleanup_interval))
        self._buckets = OrderedDict()  # type: OrderedDict[str, Tuple[float, float]]
        self._last_cleanup = time.monotonic()

    def _evict_stale(self, now: float) -> None:
        self._last_cleanup = now
        stale = [ip for ip, item in self._buckets.items() if (now - item[1]) >= self.idle_ttl]
        for ip in stale:
            del self._buckets[ip]

    def allow(self, ip: str, now: Optional[float] = None) -> bool:
        if now is None:
            now = time.monotonic()
        if (now - self._last_cleanup) >= self.cleanup_interval:
            self._evict_stale(now)

        entry = self._buckets.get(ip)
        if entry is None:
            if len(self._buckets) >= self.max_entries:
                self._evict_stale(now)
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


def pack_ipv4_attr(attr_type: int, ip_bytes: bytes, port: int, xor: bool = False) -> bytes:
    if xor:
        port ^= MAGIC_COOKIE >> 16
        cookie_bytes = struct.pack("!I", MAGIC_COOKIE)
        ip_bytes = bytes(a ^ b for a, b in zip(ip_bytes, cookie_bytes))
    return struct.pack("!HHBBH", attr_type, 8, 0, 1, port) + ip_bytes


def build_binding_response(
    data: bytes,
    peer_ip: str,
    peer_port: int,
    public_ip_bytes: bytes,
    other_port: int,
) -> Optional[bytes]:
    if len(data) < 20 or len(data) > 1280:
        return None
    msg_type, msg_len, cookie, txid = struct.unpack("!HHI12s", data[:20])
    if msg_type != BINDING_REQUEST or cookie != MAGIC_COOKIE:
        return None
    if (msg_len % 4) != 0 or (20 + msg_len) != len(data):
        return None
    try:
        peer_ip_bytes = socket.inet_aton(peer_ip)
    except OSError:
        return None

    attrs = (
        pack_ipv4_attr(ATTR_XOR_MAPPED_ADDRESS, peer_ip_bytes, peer_port, xor=True)
        + pack_ipv4_attr(ATTR_MAPPED_ADDRESS, peer_ip_bytes, peer_port, xor=False)
        + pack_ipv4_attr(ATTR_OTHER_ADDRESS, public_ip_bytes, other_port, xor=False)
        + pack_ipv4_attr(ATTR_CHANGED_ADDRESS, public_ip_bytes, other_port, xor=False)
    )
    header = struct.pack("!HHI12s", BINDING_SUCCESS, len(attrs), MAGIC_COOKIE, txid)
    return header + attrs


def run_self_test(public_ip_bytes: bytes, port: int, alt_port: int) -> int:
    txid = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
    req = struct.pack("!HHI12s", BINDING_REQUEST, 0, MAGIC_COOKIE, txid)
    resp = build_binding_response(req, "203.0.113.9", 54321, public_ip_bytes, alt_port)
    if resp is None or len(resp) != 68:
        sys.stderr.write("self-test failed: unexpected response length\n")
        return 1
    msg_type, msg_len, cookie, r_txid = struct.unpack("!HHI12s", resp[:20])
    if msg_type != BINDING_SUCCESS or msg_len != 48 or cookie != MAGIC_COOKIE or r_txid != txid:
        sys.stderr.write("self-test failed: invalid STUN header\n")
        return 1
    if build_binding_response(b"invalid-packet", "203.0.113.9", 54321, public_ip_bytes, alt_port) is not None:
        sys.stderr.write("self-test failed: malformed packet not dropped\n")
        return 1

    # Verify per-IP token bucket: burst, throttling, per-IP isolation, refill, and bounded eviction.
    limiter = PerIPRateLimiter(rate=5.0, burst=20.0, max_entries=4, idle_ttl=10.0, cleanup_interval=5.0)
    t0 = 1000.0
    for i in range(20):
        if not limiter.allow("198.51.100.1", now=t0):
            sys.stderr.write("self-test failed: burst packet {0} rejected prematurely\n".format(i))
            return 1
    if limiter.allow("198.51.100.1", now=t0):
        sys.stderr.write("self-test failed: packet above burst limit was not throttled\n")
        return 1
    if not limiter.allow("198.51.100.2", now=t0):
        sys.stderr.write("self-test failed: independent source IP was falsely throttled\n")
        return 1
    if not limiter.allow("198.51.100.1", now=t0 + 0.25):
        sys.stderr.write("self-test failed: token refill did not recover after elapsed time\n")
        return 1
    if limiter.allow("198.51.100.1", now=t0 + 0.25):
        sys.stderr.write("self-test failed: steady-state rate limit not enforced after refill\n")
        return 1

    # Bounded table eviction check.
    for idx in range(10):
        limiter.allow("198.51.100.{0}".format(10 + idx), now=t0 + 1.0)
    if len(limiter._buckets) > 4:
        sys.stderr.write("self-test failed: rate limiter table exceeded max_entries\n")
        return 1

    # Idle TTL cleanup check.
    limiter.allow("198.51.100.99", now=t0 + 25.0)
    if len(limiter._buckets) != 1:
        sys.stderr.write("self-test failed: idle rate limiter entries were not evicted\n")
        return 1

    print("SELF_TEST_OK port={0} alt_port={1}".format(port, alt_port))
    return 0


def bind_udp(listen_addr: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen_addr, port))
    sock.setblocking(False)
    return sock


def main() -> int:
    parser = argparse.ArgumentParser(description="FRDP lightweight STUN server")
    parser.add_argument("--listen", default="0.0.0.0", help="IPv4 listen address")
    parser.add_argument("--public-ip", required=True, help="Public IPv4 advertised in OTHER-ADDRESS")
    parser.add_argument("--port", type=int, required=True, help="Primary UDP STUN port")
    parser.add_argument("--alt-port", type=int, required=True, help="Secondary UDP STUN port")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE_PER_SEC, help="Sustained packets/sec per source IP")
    parser.add_argument("--burst", type=float, default=DEFAULT_BURST, help="Burst packet capacity per source IP")
    parser.add_argument("--max-ips", type=int, default=DEFAULT_MAX_IPS, help="Maximum tracked source IPs")
    parser.add_argument("--self-test", action="store_true", help="Run built-in packet codec and rate-limit self-test and exit")
    args = parser.parse_args()

    try:
        pub_ip = ipaddress.IPv4Address(args.public_ip)
    except ipaddress.AddressValueError as exc:
        sys.stderr.write("invalid --public-ip: {0}\n".format(exc))
        return 2
    if not (1024 <= args.port <= 65535 and 1024 <= args.alt_port <= 65535) or args.port == args.alt_port:
        sys.stderr.write("ports must be distinct and within 1024..65535\n")
        return 2

    public_ip_bytes = pub_ip.packed
    if args.self_test:
        return run_self_test(public_ip_bytes, args.port, args.alt_port)

    running = True

    def handle_stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    limiter = PerIPRateLimiter(rate=args.rate, burst=args.burst, max_entries=args.max_ips)
    sock_primary = bind_udp(args.listen, args.port)
    sock_alt = bind_udp(args.listen, args.alt_port)
    sel = selectors.DefaultSelector()
    sel.register(sock_primary, selectors.EVENT_READ, args.alt_port)
    sel.register(sock_alt, selectors.EVENT_READ, args.port)

    print(
        "frdp-stun listening on {0}:{1} and {0}:{2} (public-ip={3}, rate={4}/s, burst={5}, max-ips={6})".format(
            args.listen, args.port, args.alt_port, args.public_ip, args.rate, args.burst, args.max_ips
        ),
        flush=True,
    )

    try:
        while running:
            events = sel.select(timeout=1.0)
            for key, _ in events:
                sock = key.fileobj
                other_port = key.data
                while True:
                    try:
                        data, addr = sock.recvfrom(2048)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    if not limiter.allow(addr[0]):
                        continue
                    resp = build_binding_response(data, addr[0], addr[1], public_ip_bytes, other_port)
                    if resp is not None:
                        try:
                            sock.sendto(resp, addr)
                        except OSError:
                            pass
    finally:
        sel.close()
        sock_primary.close()
        sock_alt.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
`
}

// RenderStunSystemdUnit generates an isolated hardened systemd unit for frdp-stun.service
// running under the unprivileged frp-rdp user.
func RenderStunSystemdUnit(python3Path, publicIP string, stunPort, stunAltPort int) (string, error) {
	py := strings.TrimSpace(python3Path)
	if !strings.HasPrefix(py, "/") || strings.ContainsAny(py, " \t\r\n'\"\\;") {
		return "", fmt.Errorf("无效的 python3 路径: %q", python3Path)
	}
	ip := net.ParseIP(strings.TrimSpace(publicIP))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("无效的 STUN 公网 IPv4 地址: %q", publicIP)
	}
	if stunPort < 1024 || stunPort > 65535 || stunAltPort < 1024 || stunAltPort > 65535 || stunPort == stunAltPort {
		return "", fmt.Errorf("无效的 STUN 端口组合: %d / %d", stunPort, stunAltPort)
	}

	return fmt.Sprintf(`[Unit]
Description=FRDP Lightweight STUN Server (RFC 5389/5780)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s -u %s --public-ip %s --port %d --alt-port %d
Restart=on-failure
RestartSec=3s
LimitNOFILE=4096
OOMScoreAdjust=-500
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=%s

[Install]
WantedBy=multi-user.target
`, RemoteSystemUser, RemoteSystemUser, py, RemoteStunScript, ip.To4().String(), stunPort, stunAltPort, RemoteFrpsDir), nil
}

func doProbeStunBinding(conn *net.UDPConn, client *stun.Client, target *net.UDPAddr, timeout time.Duration, maxAttempts int) (stun.BindingResponse, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	tx, err := stun.NewBindingTransaction(target)
	if err != nil {
		return stun.BindingResponse{}, err
	}
	overallDeadline := time.Now().Add(timeout)
	perAttempt := timeout / time.Duration(maxAttempts)
	if perAttempt < 500*time.Millisecond {
		perAttempt = 500 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		remaining := time.Until(overallDeadline)
		if remaining <= 0 {
			break
		}
		stepTimeout := perAttempt
		if attempt == maxAttempts-1 || stepTimeout > remaining {
			stepTimeout = remaining
		}
		if err := conn.SetReadDeadline(time.Now().Add(stepTimeout)); err != nil {
			return stun.BindingResponse{}, err
		}
		resp, err := client.Do(tx)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			return stun.BindingResponse{}, err
		}
	}
	return stun.BindingResponse{}, lastErr
}

// ProbeStun executes a genuine two-step STUN discovery using the exact golib/net/stun codec
// that embedded FRP v0.72.0 uses (primary -> OTHER-ADDRESS over the same UDP socket),
// with 2-attempt UDP retransmission per step to avoid false failures on single-packet loss.
func ProbeStun(stunServer string, timeout time.Duration) (ok bool, latencyMs int64, mappedAddr, otherAddr, errMsg string) {
	target := strings.TrimSpace(stunServer)
	if target == "" {
		return false, 0, "", "", "STUN 服务器地址为空"
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return false, 0, "", "", fmt.Sprintf("创建本地 UDP 套接字失败: %v", err)
	}
	defer conn.Close()

	client, err := stun.NewClient(conn)
	if err != nil {
		return false, 0, "", "", fmt.Sprintf("初始化 STUN 客户端失败: %v", err)
	}

	primaryAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return false, 0, "", "", fmt.Sprintf("解析 STUN 地址 %s 失败: %v", target, err)
	}

	start := time.Now()
	resp1, err := doProbeStunBinding(conn, client, primaryAddr, timeout, 2)
	if err != nil {
		elapsed := time.Since(start).Milliseconds()
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return false, elapsed, "", "", fmt.Sprintf("主端口 %s 响应超时（请确认云安全组已放行该 UDP 端口）", target)
		}
		return false, elapsed, "", "", fmt.Sprintf("主端口 %s 探测失败: %v", target, err)
	}
	if resp1.MappedAddr == nil {
		return false, time.Since(start).Milliseconds(), "", "", "STUN 响应缺少 MAPPED-ADDRESS"
	}
	mappedAddr = resp1.MappedAddr.String()
	if resp1.OtherAddr == nil {
		return false, time.Since(start).Milliseconds(), mappedAddr, "", "STUN 服务端未返回 OTHER-ADDRESS（FRP P2P 需要双地址响应）"
	}
	otherAddr = resp1.OtherAddr.String()

	resp2, err := doProbeStunBinding(conn, client, resp1.OtherAddr, timeout, 2)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return false, elapsed, mappedAddr, otherAddr, fmt.Sprintf("副端口 %s 响应超时（请确认云安全组已放行该 UDP 端口）", otherAddr)
		}
		return false, elapsed, mappedAddr, otherAddr, fmt.Sprintf("副端口 %s 探测失败: %v", otherAddr, err)
	}
	if resp2.MappedAddr == nil {
		return false, elapsed, mappedAddr, otherAddr, "副端口 STUN 响应缺少 MAPPED-ADDRESS"
	}
	return true, elapsed, mappedAddr, otherAddr, ""
}
