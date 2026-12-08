#!/usr/bin/env python3
"""Standalone pure-Python RFC 7208 recursive SPF DNS lookup counter (MIT License).

Walks nested `include:`, `redirect=`, `a`, `mx`, `ptr`, and `exists:` mechanisms
over public DNS (1.1.1.1 / 8.8.8.8) with automatic TCP fallback on truncated UDP
packets. Flags PermError when recursive lookups exceed the RFC 7208 limit of 10.
"""
from __future__ import annotations

import json
import random
import re
import socket
import struct
import sys
from typing import Any


def _encode_qname(name: str) -> bytes:
    parts = [p.encode("ascii", "ignore") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_name(buf: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_off = off
    n = len(buf)
    while off < n and depth < 16:
        ln = buf[off]
        if ln == 0:
            if not jumped:
                end_off = off + 1
            break
        if (ln & 0xC0) == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end_off = off + 2
                jumped = True
            off = ptr
            depth += 1
            continue
        off += 1
        labels.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
        if not jumped:
            end_off = off
    return ".".join(labels), end_off


def query_txt(domain: str, server: str = "1.1.1.1", use_tcp: bool = False, timeout: float = 3.0) -> tuple[str, list[str]]:
    tid = random.randint(1, 65535)
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _encode_qname(domain) + struct.pack("!HH", 16, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if use_tcp else socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        if use_tcp:
            sock.connect((server, 53))
            sock.sendall(struct.pack("!H", len(q)) + q)
            hdr = sock.recv(2)
            if len(hdr) < 2:
                return "error", []
            total = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < total:
                chunk = sock.recv(total - len(data))
                if not chunk:
                    break
                data += chunk
        else:
            sock.sendto(q, (server, 53))
            data, _ = sock.recvfrom(4096)
        if len(data) < 12:
            return "error", []
        rtid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
        if rtid != tid:
            return "error", []
        if bool(flags & 0x0200) and not use_tcp:
            return query_txt(domain, server=server, use_tcp=True, timeout=timeout)
        rcode = flags & 0x0F
        if rcode == 3:
            return "nxdomain", []
        if rcode != 0:
            return "error", []
        off = 12
        for _ in range(qd):
            _, off = _decode_name(data, off)
            off += 4
        out: list[str] = []
        for _ in range(an):
            if off >= len(data):
                break
            _, off = _decode_name(data, off)
            if off + 10 > len(data):
                break
            at, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            off += rdlen
            if at != 16:
                continue
            chunks, i = [], 0
            while i < len(rdata):
                cl = rdata[i]
                i += 1
                chunks.append(rdata[i:i + cl].decode("utf-8", "replace"))
                i += cl
            out.append("".join(chunks))
        return "ok", out
    except Exception:
        return "error", []
    finally:
        sock.close()


def count_spf_lookups(domain: str, resolver=query_txt, max_depth: int = 8) -> dict[str, Any]:
    visited: set[str] = set()
    chain: list[str] = []
    lookups = 0
    void_lookups = 0
    raw_spf = ""
    status = "missing"

    def walk(dom: str, depth: int) -> None:
        nonlocal lookups, void_lookups, raw_spf, status
        if depth > max_depth or dom in visited or lookups > 35:
            return
        visited.add(dom)
        st, txts = resolver(dom)
        if st != "ok":
            if depth > 0:
                void_lookups += 1
            return
        spfs = [t for t in txts if t.lower().startswith("v=spf1")]
        if not spfs:
            if depth > 0:
                void_lookups += 1
            return
        if depth == 0:
            raw_spf = spfs[0]
            status = "multiple_spf_permerror" if len(spfs) > 1 else "ok"
        for tok in spfs[0].split()[1:]:
            t = tok.lstrip("+-~?").lower()
            if t.startswith("include:"):
                tgt = t.split(":", 1)[1].strip(".")
                lookups += 1
                chain.append(f"include:{tgt}")
                if tgt:
                    walk(tgt, depth + 1)
            elif t.startswith("redirect="):
                tgt = t.split("=", 1)[1].strip(".")
                lookups += 1
                chain.append(f"redirect={tgt}")
                if tgt:
                    walk(tgt, depth + 1)
            elif t == "a" or t.startswith("a:") or t == "mx" or t.startswith("mx:") or t.startswith("ptr") or t.startswith("exists:"):
                lookups += 1
                chain.append(t)

    walk(domain.strip().lower().rstrip("."), 0)
    return {
        "domain": domain,
        "status": status,
        "recursive_lookups": lookups,
        "rfc7208_limit": 10,
        "permerror_over_10": status == "ok" and lookups > 10,
        "void_lookups": void_lookups,
        "raw_spf": raw_spf,
        "chain": chain,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2 or not re.fullmatch(r"[a-zA-Z0-9.-]{3,253}", sys.argv[1]):
        print("Usage: python3 check_spf_lookups.py <domain>", file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(count_spf_lookups(sys.argv[1]), indent=2))
