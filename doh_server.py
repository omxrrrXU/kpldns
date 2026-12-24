#!/usr/bin/env python3
"""Public DNS-over-HTTPS front end for the KPLDNS resolver."""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import os
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from kpldns import DEFAULT_CACHE_SIZE, DEFAULT_DOH_URL, MAX_PACKET_SIZE, Resolver, question_end


MAX_CLIENTS = 10_000
MAX_THREADS = 128


class RateLimiter:
    """Bounded in-memory token buckets keyed by client IP."""

    def __init__(self, rate_per_second: float, burst: int) -> None:
        self.rate = rate_per_second
        self.burst = float(burst)
        self.clients: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self.lock = threading.Lock()
        self.last_cleanup = 0.0

    def allow(self, address: str) -> bool:
        now = time.monotonic()
        with self.lock:
            previous = self.clients.get(address)
            if previous is None:
                if len(self.clients) >= MAX_CLIENTS:
                    self._cleanup(now)
                if len(self.clients) >= MAX_CLIENTS:
                    return False
                tokens = self.burst
            else:
                tokens, updated = previous
                tokens = min(self.burst, tokens + (now - updated) * self.rate)

            allowed = tokens >= 1.0
            if allowed:
                tokens -= 1.0
            self.clients[address] = (tokens, now)
            self.clients.move_to_end(address)
            if now - self.last_cleanup >= 60:
                self._cleanup(now)
            return allowed

    def _cleanup(self, now: float) -> None:
        expired_before = now - max(60.0, self.burst / self.rate * 2.0)
        expired = [address for address, (_, updated) in self.clients.items()
                   if updated < expired_before]
        for address in expired:
            del self.clients[address]
        self.last_cleanup = now


class BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address, handler_class, resolver, limiter) -> None:
        self.resolver = resolver
        self.limiter = limiter
        self._slots = threading.BoundedSemaphore(MAX_THREADS)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class DoHHandler(BaseHTTPRequestHandler):
    server_version = "KPLDNS"
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(10)

    @property
    def resolver(self) -> Resolver:
        return self.server.resolver  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send(200, b"ok", "text/plain; charset=utf-8")
            return
        if parsed.path != "/dns-query":
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if not self._rate_allowed():
            self._rate_limited()
            return
        try:
            values = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4)
            encoded = values.get("dns", [""])[0]
            if not encoded or len(encoded) > 90_000:
                raise ValueError("missing or oversized DNS message")
            padding = "=" * (-len(encoded) % 4)
            query = base64.b64decode(encoded + padding, altchars=b"-_", validate=True)
        except (ValueError, binascii.Error):
            self._send(400, b"invalid DNS message", "text/plain; charset=utf-8")
            return
        self._resolve_and_send(query)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/dns-query":
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/dns-message":
            self._send(415, b"expected application/dns-message", "text/plain; charset=utf-8")
            return
        if not self._rate_allowed():
            self._rate_limited()
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            length = -1
        if length < 12 or length > MAX_PACKET_SIZE:
            self._send(413 if length > MAX_PACKET_SIZE else 400,
                       b"invalid DNS message size", "text/plain; charset=utf-8")
            return
        query = self.rfile.read(length)
        if len(query) != length:
            self._send(400, b"incomplete DNS message", "text/plain; charset=utf-8")
            return
        self._resolve_and_send(query)

    def _client_address(self) -> str:
        # Caddy replaces this header with the actual peer address. The app's
        # backend port is not published by Compose, so clients cannot bypass it.
        forwarded = self.headers.get("X-Forwarded-For", "").split(",", 1)[0].strip()
        candidate = forwarded or self.client_address[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return str(ipaddress.ip_address(self.client_address[0]))

    def _rate_allowed(self) -> bool:
        return self.server.limiter.allow(self._client_address())  # type: ignore[attr-defined]

    def _rate_limited(self) -> None:
        self._send(429, b"rate limit exceeded", "text/plain; charset=utf-8",
                   {"Retry-After": "1"})

    def _resolve_and_send(self, query: bytes) -> None:
        if len(query) > MAX_PACKET_SIZE:
            self._send(413, b"DNS message too large", "text/plain; charset=utf-8")
            return
        try:
            question_end(query)
        except ValueError:
            self._send(400, b"invalid DNS message", "text/plain; charset=utf-8")
            return
        response = self.resolver.resolve(query)
        self._send(200, response, "application/dns-message")

    def _send(self, status: int, body: bytes, content_type: str,
              extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def log_message(self, _format: str, *_args) -> None:
        # Do not log client addresses, URLs, or DNS messages.
        return


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve KPLDNS over HTTPS behind a trusted TLS proxy.")
    parser.add_argument("--bind", default=os.getenv("KPLDNS_BIND", "127.0.0.1"),
                        help="backend bind address (default: 127.0.0.1; use 0.0.0.0 inside Docker)")
    parser.add_argument("--port", type=int, default=int(os.getenv("KPLDNS_HTTP_PORT", "8053")))
    parser.add_argument("--doh-url", default=os.getenv("KPLDNS_DOH_URL", DEFAULT_DOH_URL),
                        help="encrypted upstream resolver URL")
    parser.add_argument("--cache-size", type=int,
                        default=int(os.getenv("KPLDNS_CACHE_SIZE", str(DEFAULT_CACHE_SIZE))))
    parser.add_argument("--rate-per-second", type=float,
                        default=float(os.getenv("KPLDNS_RATE_PER_SECOND", "20")))
    parser.add_argument("--burst", type=int, default=int(os.getenv("KPLDNS_BURST", "100")))
    args = parser.parse_args()
    if not 1 <= args.port <= 65_535:
        parser.error("--port must be between 1 and 65535")
    if args.rate_per_second <= 0 or args.burst < 1:
        parser.error("rate must be positive and burst must be at least 1")

    resolver = Resolver(args.doh_url, args.cache_size)
    limiter = RateLimiter(args.rate_per_second, args.burst)
    try:
        server = BoundedHTTPServer((args.bind, args.port), DoHHandler, resolver, limiter)
    except OSError as exc:
        print(f"KPLDNS DoH backend could not listen on {args.bind}:{args.port}: {exc}")
        return 1
    print(f"KPLDNS DoH backend listening on {args.bind}:{args.port}")
    print(f"Encrypted upstream: {args.doh_url}")
    print("Query names and client addresses are not logged. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nKPLDNS DoH backend stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
