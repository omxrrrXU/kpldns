#!/usr/bin/env python3
"""KPLDNS: a loopback-only DNS cache that forwards queries over HTTPS."""

from __future__ import annotations

import argparse
import http.client
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict


DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
MAX_PACKET_SIZE = 65_535
MAX_CACHE_TTL = 300
DEFAULT_CACHE_SIZE = 512


def skip_name(packet: bytes, offset: int) -> int:
    """Return the byte after a DNS name, including compressed names."""
    while True:
        if offset >= len(packet):
            raise ValueError("DNS name runs past packet")
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("short DNS compression pointer")
            return offset + 2
        if length & 0xC0:
            raise ValueError("invalid DNS label")
        offset += 1
        if offset + length > len(packet):
            raise ValueError("DNS label runs past packet")
        offset += length


def question_end(packet: bytes) -> int:
    if len(packet) < 12:
        raise ValueError("short DNS header")
    qdcount = int.from_bytes(packet[4:6], "big")
    if qdcount == 0:
        raise ValueError("DNS request has no question")
    offset = 12
    for _ in range(qdcount):
        offset = skip_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("short DNS question")
        offset += 4
    return offset


def answer_ttl(packet: bytes) -> int | None:
    """Return the smallest answer/resource TTL, or None if there is no answer."""
    if len(packet) < 12:
        return None
    qdcount = int.from_bytes(packet[4:6], "big")
    record_counts = [int.from_bytes(packet[6:8], "big"),
                     int.from_bytes(packet[8:10], "big"),
                     int.from_bytes(packet[10:12], "big")]
    offset = 12
    try:
        for _ in range(qdcount):
            offset = skip_name(packet, offset) + 4
            if offset > len(packet):
                return None
        ttls: list[int] = []
        for section, count in enumerate(record_counts):
            for _ in range(count):
                offset = skip_name(packet, offset)
                if offset + 10 > len(packet):
                    return None
                rtype = int.from_bytes(packet[offset:offset + 2], "big")
                ttl = int.from_bytes(packet[offset + 4:offset + 8], "big")
                rdlength = int.from_bytes(packet[offset + 8:offset + 10], "big")
                offset += 10
                if offset + rdlength > len(packet):
                    return None
                # OPT records carry EDNS flags in the TTL field, not a cache TTL.
                if section == 0 and rtype != 41:
                    ttls.append(ttl)
                offset += rdlength
        return min(ttls) if ttls else None
    except (IndexError, ValueError):
        return None


def error_reply(query: bytes, rcode: int) -> bytes:
    """Build a compact DNS error response while keeping a valid question."""
    if len(query) < 12:
        return b""
    qdcount = int.from_bytes(query[4:6], "big")
    q_end = 12
    valid_questions = 0
    try:
        q_end = question_end(query)
        valid_questions = qdcount
    except ValueError:
        q_end = 12
        valid_questions = 0
    query_flags = int.from_bytes(query[2:4], "big")
    flags = 0x8000 | (query_flags & 0x7900) | 0x0080 | (rcode & 0x0F)
    header = (query[:2] + flags.to_bytes(2, "big") +
              valid_questions.to_bytes(2, "big") + b"\x00\x00\x00\x00\x00\x00")
    return header + query[12:q_end]


class Resolver:
    def __init__(self, doh_url: str, cache_size: int) -> None:
        self.doh_url = doh_url
        self.cache_size = max(1, cache_size)
        self.cache: OrderedDict[bytes, tuple[float, bytes]] = OrderedDict()
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.failures = 0
        self.context = ssl.create_default_context()

    def resolve(self, query: bytes) -> bytes:
        if len(query) > MAX_PACKET_SIZE:
            return error_reply(query, 1)
        try:
            question_end(query)
        except ValueError:
            return error_reply(query, 1)
        if int.from_bytes(query[2:4], "big") & 0x8000:
            return error_reply(query, 1)

        key = b"\x00\x00" + query[2:]
        now = time.monotonic()
        with self.lock:
            cached = self.cache.get(key)
            if cached is not None:
                expires, response = cached
                if expires > now:
                    self.cache.move_to_end(key)
                    self.hits += 1
                    return query[:2] + response[2:]
                del self.cache[key]
            self.misses += 1

        request = urllib.request.Request(
            self.doh_url,
            data=key,
            headers={
                "Accept": "application/dns-message",
                "Content-Type": "application/dns-message",
                "User-Agent": "KPLDNS/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5, context=self.context) as reply:
                response = reply.read(MAX_PACKET_SIZE + 1)
            if len(response) < 12 or len(response) > MAX_PACKET_SIZE:
                raise ValueError("upstream returned an invalid DNS packet")
            if not (int.from_bytes(response[2:4], "big") & 0x8000):
                raise ValueError("upstream response is not marked as a DNS response")
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError,
                OSError, ValueError) as exc:
            with self.lock:
                self.failures += 1
            print(f"KPLDNS: encrypted upstream lookup failed ({type(exc).__name__})", file=sys.stderr)
            return error_reply(query, 2)

        ttl = answer_ttl(response)
        if ttl is not None and ttl > 0:
            expires = time.monotonic() + min(ttl, MAX_CACHE_TTL)
            with self.lock:
                self.cache[key] = (expires, response)
                self.cache.move_to_end(key)
                while len(self.cache) > self.cache_size:
                    self.cache.popitem(last=False)
        return query[:2] + response[2:]


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        query, sock = self.request
        reply = self.server.resolver.resolve(query)  # type: ignore[attr-defined]
        if reply:
            try:
                sock.sendto(reply, self.client_address)
            except OSError:
                pass


def recv_exact(sock, size: int) -> bytes:
    chunks: list[bytes] = []
    received = 0
    while received < size:
        chunk = sock.recv(size - received)
        if not chunk:
            raise ConnectionError("client closed the DNS connection")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


class TCPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        try:
            length = int.from_bytes(recv_exact(self.request, 2), "big")
            if length < 12:
                return
            query = recv_exact(self.request, length)
            reply = self.server.resolver.resolve(query)  # type: ignore[attr-defined]
            if reply and len(reply) <= 65_535:
                self.wfile.write(len(reply).to_bytes(2, "big") + reply)
        except (ConnectionError, OSError):
            return


class ThreadingUDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadingTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Private, loopback-only DNS cache using DNS over HTTPS.")
    parser.add_argument("--port", type=int, default=5353,
                        help="local DNS port (5353 by default; use 53 for system-wide DNS)")
    parser.add_argument("--doh-url", default=DEFAULT_DOH_URL,
                        help="DNS-over-HTTPS endpoint (default: Cloudflare)")
    parser.add_argument("--cache-size", type=int, default=DEFAULT_CACHE_SIZE,
                        help=f"maximum cached answers (default: {DEFAULT_CACHE_SIZE})")
    args = parser.parse_args()
    if not 1 <= args.port <= 65_535:
        parser.error("--port must be between 1 and 65535")

    resolver = Resolver(args.doh_url, args.cache_size)
    try:
        udp = ThreadingUDPServer(("127.0.0.1", args.port), UDPHandler)
        tcp = ThreadingTCPServer(("127.0.0.1", args.port), TCPHandler)
    except OSError as exc:
        print(f"KPLDNS could not listen on 127.0.0.1:{args.port}: {exc}", file=sys.stderr)
        return 1

    udp.resolver = resolver  # type: ignore[attr-defined]
    tcp.resolver = resolver  # type: ignore[attr-defined]
    tcp_thread = threading.Thread(target=tcp.serve_forever, name="kpldns-tcp", daemon=True)
    tcp_thread.start()
    print(f"KPLDNS is listening on 127.0.0.1:{args.port} (UDP + TCP)")
    print(f"Encrypted upstream: {args.doh_url}")
    print("Queries are not logged. Press Ctrl+C to stop.")
    try:
        udp.serve_forever()
    except KeyboardInterrupt:
        print("\nKPLDNS stopped.")
    finally:
        udp.shutdown()
        tcp.shutdown()
        udp.server_close()
        tcp.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
