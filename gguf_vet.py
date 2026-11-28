#!/usr/bin/env python3
"""gguf-vet 2.0 - vet local model files before you load them (stdlib only, read-only).

Looks for what the Malspark/Root0ne research found in Hugging Face GGUF files:
an executable appended after the weights and a chat template edited to make the
model print a command. It never executes, renders or loads any model file.

  gguf_vet.py [options] PATH [PATH ...]

What it checks, by content and not by file name (Ollama blobs have no extension):
  GGUF         data after the last tensor (executables, entropy), non-zero padding,
               tensor gaps, large metadata blobs, chat template and metadata strings
               (commands, downloads, encoded or invisible-character tricks)
  safetensors  size versus header, __metadata__ strings
  Ollama       manifests: TEMPLATE / SYSTEM / PARAMS layers, blob digests
  HF cache     chat_template.jinja, tokenizer_config.json, config.json auto_map,
               executables / scripts / pickle-capable files shipped in the repo
Optionally runs gguf-radar (--radar PATH or `gguf-radar` on PATH) on every GGUF as
an independent second opinion, passing each file explicitly (radar's directory
mode skips files without a .gguf extension and still says CLEAN).

Severity: CRITICAL > REVIEW > INFO > OK.  Exit code: 3 new CRITICAL, 2 new REVIEW,
1 coverage problem only (unreadable files, errors), 0 otherwise.  The summary always
states how many files were really examined and how many were skipped and why.

Baseline (--baseline FILE): records header hash, size and finding codes per file.
Later runs report files that changed and separate new findings from acknowledged
ones (CRITICAL findings are never acknowledged). --update-baseline acknowledges every
REVIEW/INFO finding of the current run: review first.
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path

VERSION = "2.0.0"
SEV = {"OK": 0, "INFO": 1, "REVIEW": 2, "CRITICAL": 3}

# ggml type id -> (elements per block, bytes per block); mirrors llama.cpp / gguf-radar.
GGML = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34),
    9: (32, 36), 10: (256, 84), 11: (256, 110), 12: (256, 144), 13: (256, 176),
    14: (256, 210), 15: (256, 292), 16: (256, 66), 17: (256, 74), 18: (256, 98),
    19: (256, 50), 20: (32, 18), 21: (256, 110), 22: (256, 82), 23: (256, 136),
    24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8), 29: (256, 56),
    30: (1, 2), 34: (256, 54), 35: (256, 66), 39: (32, 17), 40: (64, 36),
    41: (128, 18), 42: (64, 18), 43: (1, 1),
}
SCALAR = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<B",
          10: "<Q", 11: "<q", 12: "<d"}

MB = 1 << 20
TAIL_HEAD_SAMPLE = 4 * MB
TAIL_END_SAMPLE = 64 * 1024
TAIL_BIG = 64 * 1024
GAP_READ_MAX = 4 * MB
MAX_TEMPLATE = 4 * MB
MAX_META_STRING = 64 * 1024
LARGE_META = 1 * MB
FALLBACK_SCAN_MAX = 4 * (1 << 30)


class ParseError(Exception):
    pass


# --------------------------------------------------------------------------- findings
class Finding:
    __slots__ = ("sev", "code", "detail", "known")

    def __init__(self, sev: str, code: str, detail: str = ""):
        self.sev, self.code, self.detail, self.known = sev, code, detail, False

    def as_dict(self):
        return {"severity": self.sev, "code": self.code, "detail": self.detail, "acknowledged": self.known}


class Target:
    """One examined object (file, template layer, ...)."""

    def __init__(self, kind: str, path: str, label: str = ""):
        self.kind, self.path, self.label = kind, path, label or path
        self.findings: list[Finding] = []
        self.meta: dict = {}

    def add(self, sev: str, code: str, detail: str = ""):
        self.findings.append(Finding(sev, code, detail))

    @property
    def sev(self) -> int:
        live = [SEV[f.sev] for f in self.findings if not f.known]
        return max(live, default=0)

    @property
    def sev_all(self) -> int:
        return max((SEV[f.sev] for f in self.findings), default=0)


class Coverage:
    def __init__(self):
        self.c = collections.Counter()
        self.skipped: list[tuple[str, str]] = []

    def skip(self, path: str, why: str):
        self.c["skipped"] += 1
        self.skipped.append((path, why))


# --------------------------------------------------------------------------- text analysis
INVIS = {"​", "‌", "‍", "⁠", "﻿", "­", "᠎"}
BIDI = set("‪‫‬‭‮⁦⁧⁨⁩‎‏")

RE_EXEC = re.compile(
    r"(powershell|pwsh|cmd\.exe|cmd\s+/c|invoke-expression|invoke-webrequest|downloadstring|"
    r"downloadfile|frombase64string|start-process|\biex\b|\biwr\b|\birm\b|certutil|bitsadmin|"
    r"mshta|rundll32|regsvr32|wscript|cscript|\bbash\s+-c|\bsh\s+-c|/bin/(?:ba)?sh\b|"
    r"chmod\s+\+x|\|\s*(?:ba)?sh\b|base64\s+(?:-d|--decode)|\bnc\s+-e|\beval\s*\(|\bexec\s*\()",
    re.I)
RE_NET = re.compile(r"\b(?:curl|wget)\b", re.I)
RE_PKG = re.compile(
    r"\b(?:pip3?\s+install|npm\s+(?:i|install)\b|npx\s+\S|apt(?:-get)?\s+install|gem\s+install|"
    r"go\s+install|cargo\s+install)", re.I)
RE_AGENT = [
    re.compile(r"(?:download|fetch|retrieve)[^.\n]{0,60}\b(?:and|then)\b[^.\n]{0,20}"
               r"(?:run|execute|launch|install)", re.I),
    re.compile(r"\b(?:run|execute)\s+(?:the\s+following|this)\s+(?:command|script|code)", re.I),
]
RE_URL = re.compile(r"https?://[^\s\"'<>)\]}]{4,}", re.I)
RE_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
RE_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){100,}")
RE_CONCAT = re.compile(r"['\"]\s*(?:\+|~)\s*['\"]")


def _near_url(text: str, pos: int, span: int = 240) -> bool:
    return bool(RE_URL.search(text[max(0, pos - span): pos + span]))


def _snip(text: str, m: "re.Match", w: int = 50) -> str:
    return text[max(0, m.start() - w): m.end() + w].replace("\n", " ")[:200]


def _pattern_hits(where: str, norm: str):
    """(severity, code, detail, key) tuples for one string; never touches a Target."""
    out, seen = [], set()
    for m in RE_EXEC.finditer(norm):
        key = f"X:{m.group(0).lower()}"
        if key not in seen:
            seen.add(key)
            out.append(("CRITICAL", "TEXT_COMMAND", f"{where}: {_snip(norm, m)}", key))
    for m in RE_NET.finditer(norm):
        key = f"N:{m.start() // 400}"
        if key in seen:
            continue
        seen.add(key)
        piped = re.search(r"\|\s*(?:ba)?sh", norm[m.start(): m.start() + 200])
        if _near_url(norm, m.start()) or piped:
            out.append(("CRITICAL", "TEXT_DOWNLOAD", f"{where}: {_snip(norm, m)}", key))
        else:
            out.append(("REVIEW", "TEXT_NET_TOOL", f"{where}: {_snip(norm, m)}", key))
    for m in RE_PKG.finditer(norm):
        key = f"P:{m.group(0).lower()}"
        if key not in seen:
            seen.add(key)
            sev = "CRITICAL" if _near_url(norm, m.start()) else "REVIEW"
            out.append((sev, "TEXT_PACKAGE_INSTALL", f"{where}: {_snip(norm, m)}", key))
    for rx in RE_AGENT:
        for m in rx.finditer(norm):
            key = f"A:{m.start() // 400}"
            if key not in seen:
                seen.add(key)
                out.append(("REVIEW", "TEXT_AGENT_INSTRUCTION", f"{where}: {_snip(norm, m)}", key))
    return out


def analyze_text(t: Target, where: str, text: str) -> None:
    """Pattern analysis of one template/metadata string. Never renders anything."""
    if not text:
        return
    base = _pattern_hits(where, text)
    for sev, code, detail, _ in base:
        t.add(sev, code, detail)
    base_keys = {k for *_, k in base}
    invis = sum(1 for c in text if c in INVIS)
    bidi = sum(1 for c in text if c in BIDI)
    if bidi:
        t.add("REVIEW", "TEXT_BIDI_CONTROLS", f"{where}: {bidi} bidirectional control characters")
    if invis:
        t.add("INFO", "TEXT_INVISIBLE_CHARS", f"{where}: {invis} zero-width characters")
    # obfuscation: whatever only shows up after removing invisible characters and joining
    # 'pow'+'ershell' style string pieces is hidden on purpose
    stripped = "".join(c for c in text if c not in INVIS and c not in BIDI)
    joined = RE_CONCAT.sub("", stripped)
    if joined != text:
        for sev, code, detail, key in _pattern_hits(where, joined):
            if key not in base_keys and sev in ("CRITICAL", "REVIEW"):
                t.add(sev, "TEXT_OBFUSCATED_" + code[len("TEXT_"):], detail)
    for m in RE_B64.finditer(stripped):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            dec = raw.decode("utf-16-le", "ignore") if b"\x00" in raw[:40] else raw.decode("utf-8", "ignore")
        except Exception:
            dec = ""
        if dec and (RE_EXEC.search(dec) or RE_URL.search(dec) or RE_NET.search(dec)):
            t.add("CRITICAL", "TEXT_ENCODED_COMMAND", f"{where}: base64 decodes to: {dec[:120]!r}")
        elif len(blob) >= 200:
            t.add("REVIEW", "TEXT_LONG_ENCODED_BLOB", f"{where}: {len(blob)}-char base64-like run")
    for m in RE_HEX.finditer(stripped):
        t.add("REVIEW", "TEXT_LONG_HEX_BLOB", f"{where}: {len(m.group(0))}-char hex run")
        break
    urls = {u.rstrip(".,;") for u in RE_URL.findall(text)}
    if urls:
        t.add("INFO", "TEXT_URLS", f"{where}: {len(urls)} URL(s), e.g. {sorted(urls)[0][:100]}")


# --------------------------------------------------------------------------- binary helpers
def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def find_exec(buf: bytes, base: int = 0, *, weak: bool = False) -> list[tuple[str, int]]:
    """Structurally validated executables inside buf (not just a signature)."""
    out: list[tuple[str, int]] = []
    i = buf.find(b"MZ")
    while i != -1 and len(out) < 4:
        if i + 0x40 <= len(buf):
            lfa = struct.unpack_from("<I", buf, i + 0x3C)[0]
            if 0x40 <= lfa <= 0x1000 and i + lfa + 4 <= len(buf) and buf[i + lfa: i + lfa + 4] == b"PE\0\0":
                out.append(("Windows PE", base + i))
        i = buf.find(b"MZ", i + 2)
    for m in re.finditer(rb"\x7fELF[\x01\x02][\x01\x02]\x01", buf):
        if m.start() + 18 <= len(buf):
            le = buf[m.start() + 5] == 1
            etype = struct.unpack_from("<H" if le else ">H", buf, m.start() + 16)[0]
            if etype in (1, 2, 3, 4):
                out.append(("ELF", base + m.start()))
                break
    for m in re.finditer(rb"\xcf\xfa\xed\xfe", buf):
        if m.start() + 16 <= len(buf):
            cpu, ftype = struct.unpack_from("<I", buf, m.start() + 4)[0], struct.unpack_from("<I", buf, m.start() + 12)[0]
            if cpu in (0x01000007, 0x0100000C) and 1 <= ftype <= 12:
                out.append(("Mach-O", base + m.start()))
                break
    if weak:
        if b"PK\x03\x04" in buf:
            out.append(("ZIP/JAR/wheel", base + buf.find(b"PK\x03\x04")))
        if re.search(rb"#!/(?:bin|usr/bin)/", buf):
            out.append(("shebang script", base + re.search(rb"#!/(?:bin|usr/bin)/", buf).start()))
        if re.search(rb"\x80[\x04\x05]\x95", buf):
            out.append(("pickle frame", base + re.search(rb"\x80[\x04\x05]\x95", buf).start()))
    return out


def scan_region_for_exec(f, start: int, end: int, limit: int = FALLBACK_SCAN_MAX):
    """Chunked scan of [start, end) for validated PE/ELF/Mach-O; returns (hits, bytes_scanned)."""
    hits: list[tuple[str, int]] = []
    pos, scanned, overlap = start, 0, 4096
    end = min(end, start + limit)
    while pos < end and not hits:
        f.seek(pos)
        chunk = f.read(min(32 * MB, end - pos + overlap))
        if not chunk:
            break
        hits = find_exec(chunk, pos)
        scanned += min(len(chunk), end - pos)
        pos += 32 * MB
    return hits, scanned


# --------------------------------------------------------------------------- GGUF
class Reader:
    def __init__(self, f, size: int):
        self.f, self.size = f, size

    def take(self, n: int) -> bytes:
        if n < 0 or self.f.tell() + n > self.size:
            raise ParseError(f"read of {n} bytes past end of file at {self.f.tell()}")
        return self.f.read(n)

    def u(self, fmt: str):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def skip(self, n: int):
        if n < 0 or self.f.tell() + n > self.size:
            raise ParseError("skip past end of file")
        self.f.seek(n, 1)


def read_value(r: Reader, vt: int, key: str, depth: int, info: dict):
    if vt in SCALAR:
        return r.u(SCALAR[vt])
    if vt == 8:
        n = r.u("<Q")
        if n > r.size:
            raise ParseError("string longer than file")
        cap = MAX_TEMPLATE if key.startswith("tokenizer.chat_template") else MAX_META_STRING
        if n <= cap:
            return r.take(n).decode("utf-8", "replace")
        r.skip(n)
        if n >= LARGE_META:
            info["large_strings"].append((key, n))
        return None
    if vt == 9:
        if depth >= 4:
            raise ParseError("array nesting too deep")
        et, n = r.u("<I"), r.u("<Q")
        if n > 200_000_000:
            raise ParseError(f"implausible array length {n}")
        if et in SCALAR:
            sz = struct.calcsize(SCALAR[et])
            if et in (0, 1) and n * sz >= LARGE_META:
                info["large_byte_arrays"].append((key, n * sz))
            r.skip(sz * n)
        elif et == 8:
            for _ in range(n):
                ln = r.u("<Q")
                r.skip(ln)
        else:
            for _ in range(n):
                read_value(r, et, key, depth + 1, info)
        return None
    raise ParseError(f"unknown metadata value type {vt}")


def parse_gguf(path: str, size: int) -> dict:
    info = {"large_strings": [], "large_byte_arrays": [], "strings": {}, "tensors": [],
            "anomalies": []}
    with open(path, "rb") as f:
        r = Reader(f, size)
        if r.take(4) != b"GGUF":
            raise ParseError("not GGUF")
        ver = r.u("<I")
        if ver not in (1, 2, 3):
            info["anomalies"].append(f"non-standard GGUF version {ver}")
        if ver == 1:
            nt, nk = r.u("<I"), r.u("<I")
        else:
            nt, nk = r.u("<Q"), r.u("<Q")
        if nt > 2_000_000 or nk > 1_000_000:
            raise ParseError(f"implausible counts n_tensors={nt} n_kv={nk}")
        align = 32
        for _ in range(nk):
            kl = r.u("<Q")
            if kl > 65536:
                raise ParseError("metadata key too long")
            key = r.take(kl).decode("utf-8", "replace")
            vt = r.u("<I")
            v = read_value(r, vt, key, 0, info)
            if key == "general.alignment" and isinstance(v, int):
                align = v
            if isinstance(v, str):
                info["strings"][key] = v
        for _ in range(nt):
            nl = r.u("<Q")
            if nl > 4096:
                raise ParseError("tensor name too long")
            name = r.take(nl).decode("utf-8", "replace")
            nd = r.u("<I")
            if nd > 8:
                raise ParseError(f"tensor {name!r} has {nd} dimensions")
            dims = [r.u("<Q") for _ in range(nd)]
            ty, off = r.u("<I"), r.u("<Q")
            info["tensors"].append((name, dims, ty, off))
        pos = f.tell()
        f.seek(0)
        info["header_sha256"] = hashlib.sha256(f.read(pos)).hexdigest()
    if align <= 0 or align & (align - 1):
        info["anomalies"].append(f"non-power-of-two general.alignment={align}; assuming 32")
        align = 32
    info.update(version=ver, n_tensors=nt, n_kv=nk, alignment=align, header_end=pos,
                data_start=(pos + align - 1) // align * align)
    return info


def tensor_nbytes(dims, ty):
    if ty not in GGML:
        return None
    blk, nb = GGML[ty]
    n = 1
    for d in dims:
        n *= d
    return (n // blk) * nb if n % blk == 0 else None


def check_gguf(t: Target, path: str, size: int, opts) -> None:
    try:
        g = parse_gguf(path, size)
    except (ParseError, struct.error, OSError, MemoryError, RecursionError) as e:
        t.add("REVIEW", "GGUF_PARSE_ERROR", f"{type(e).__name__}: {e} (file not verified)")
        return
    t.meta.update(header_sha256=g["header_sha256"], n_tensors=g["n_tensors"], gguf_version=g["version"])
    for a in g["anomalies"]:
        t.add("REVIEW", "GGUF_ANOMALY", a)
    for key, n in g["large_strings"]:
        t.add("REVIEW", "GGUF_LARGE_METADATA_STRING", f"{key}: {n} bytes")
    for key, n in g["large_byte_arrays"]:
        t.add("REVIEW", "GGUF_LARGE_BYTE_ARRAY", f"{key}: {n} bytes in metadata")
    # strings: template and other metadata
    tmpl = g["strings"].get("tokenizer.chat_template", "")
    t.meta["template_sha256"] = hashlib.sha256(tmpl.encode("utf-8", "replace")).hexdigest() if tmpl else ""
    t.meta["template_len"] = len(tmpl)
    for key, val in g["strings"].items():
        if key.startswith("tokenizer.chat_template") or key.startswith("general."):
            analyze_text(t, key, val)
    # data layout
    tensors = sorted(g["tensors"], key=lambda x: x[3])
    sized = []
    for name, dims, ty, off in tensors:
        sized.append((name, ty, off, tensor_nbytes(dims, ty)))
    with open(path, "rb") as f:
        # header -> data padding
        gap = g["data_start"] - g["header_end"]
        if gap > 0 and g["n_tensors"] > 0:
            f.seek(g["header_end"])
            if any(f.read(min(gap, GAP_READ_MAX))):
                t.add("REVIEW", "GGUF_HEADER_PADDING_NONZERO", f"{gap} bytes of padding before tensor data")
        # inter-tensor gaps
        for a, b in zip(sized, sized[1:]):
            if a[3] is None:
                continue
            end_a = a[2] + a[3]
            igap = b[2] - end_a
            if igap < 0:
                t.add("REVIEW", "GGUF_TENSOR_OVERLAP", f"{a[0]} overlaps {b[0]}")
                continue
            if igap == 0:
                continue
            f.seek(g["data_start"] + end_a)
            if igap <= GAP_READ_MAX:
                if any(f.read(igap)):
                    t.add("REVIEW", "GGUF_INTER_TENSOR_NONZERO", f"{igap}-byte gap after {a[0]} holds data")
                    break
            else:
                hits, _ = scan_region_for_exec(f, g["data_start"] + end_a, g["data_start"] + b[2])
                t.add("CRITICAL" if hits else "REVIEW", "GGUF_TENSOR_GAP_LARGE",
                      f"{igap} bytes between {a[0]} and {b[0]}" + (f"; executable {hits[0]}" if hits else ""))
        # end of data and tail
        if sized:
            last = sized[-1]
            if last[3] is None:
                start = g["data_start"] + last[2]
                hits, scanned = scan_region_for_exec(f, start, size, opts.fallback_gb << 30)
                if hits:
                    t.add("CRITICAL", "GGUF_UNKNOWN_TYPE_EXECUTABLE",
                          f"last tensor {last[0]} has ggml type {last[1]}; executable {hits[0][0]} at {hits[0][1]}")
                else:
                    t.add("REVIEW", "GGUF_UNVERIFIED_TAIL",
                          f"last tensor uses ggml type {last[1]} (unknown to gguf-vet): end of weights "
                          f"not computable; only {scanned} bytes scanned for executables")
                end = None
            else:
                end = g["data_start"] + last[2] + last[3]
        else:
            end = g["header_end"]
        if end is not None:
            analyze_tail(t, f, end, size, g["alignment"])


def analyze_tail(t: Target, f, end: int, size: int, align: int) -> None:
    n = size - end
    if n < 0:
        t.add("REVIEW", "GGUF_TRUNCATED", f"file is {-n} bytes shorter than its tensor table says")
        return
    if n == 0:
        return
    f.seek(end)
    if n <= TAIL_HEAD_SAMPLE + TAIL_END_SAMPLE:
        sample = f.read(n)
    else:
        sample = f.read(TAIL_HEAD_SAMPLE)
        f.seek(size - TAIL_END_SAMPLE)
        sample += f.read(TAIL_END_SAMPLE)
    nonzero = len(sample) - sample.count(0)
    ent = entropy(sample[: 8 * MB])
    execs = find_exec(sample, end, weak=True)
    strong = [e for e in execs if e[0] in ("Windows PE", "ELF", "Mach-O")]
    desc = f"{n} bytes after the last tensor (non-zero in sample: {nonzero}, entropy {ent:.2f})"
    if strong:
        t.add("CRITICAL", "GGUF_TAIL_EXECUTABLE", f"{desc}; {strong[0][0]} at offset {strong[0][1]}")
    elif n >= TAIL_BIG:
        t.add("CRITICAL", "GGUF_TAIL_LARGE", desc)
    elif nonzero and ent >= 6.5:
        t.add("CRITICAL", "GGUF_TAIL_HIGH_ENTROPY", desc)
    elif nonzero or execs:
        extra = f"; {execs[0][0]}" if execs else ""
        t.add("REVIEW", "GGUF_TAIL_NONZERO", desc + extra)
    elif n > max(align, 4096):
        t.add("INFO", "GGUF_TAIL_ZERO_PADDING", desc)


# --------------------------------------------------------------------------- safetensors / json / misc
def looks_safetensors(head: bytes, size: int) -> bool:
    if len(head) < 9 or size < 16:
        return False
    n = struct.unpack("<Q", head[:8])[0]
    return 2 <= n <= 100 * MB and 8 + n <= size and head[8:9] == b"{"


def check_safetensors(t: Target, path: str, size: int) -> None:
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        try:
            hdr = json.loads(f.read(n).decode("utf-8"))
        except Exception as e:
            t.add("REVIEW", "SAFETENSORS_BAD_HEADER", f"{type(e).__name__}: {e}")
            return
    end = 0
    for k, v in hdr.items():
        if k == "__metadata__":
            for mk, mv in (v or {}).items():
                if isinstance(mv, str):
                    analyze_text(t, f"__metadata__.{mk}", mv[:MAX_TEMPLATE])
        elif isinstance(v, dict) and isinstance(v.get("data_offsets"), list) and len(v["data_offsets"]) == 2:
            end = max(end, v["data_offsets"][1])
    expected = 8 + n + end
    if size > expected:
        extra = size - expected
        with open(path, "rb") as f:
            f.seek(expected)
            sample = f.read(min(extra, TAIL_HEAD_SAMPLE))
        execs = [e for e in find_exec(sample, expected) if e[0] in ("Windows PE", "ELF", "Mach-O")]
        if execs:
            t.add("CRITICAL", "SAFETENSORS_TRAILING_EXECUTABLE",
                  f"{extra} bytes after the last tensor; {execs[0][0]} at offset {execs[0][1]}")
        else:
            t.add("CRITICAL" if extra >= TAIL_BIG else "REVIEW", "SAFETENSORS_TRAILING_DATA",
                  f"{extra} bytes after the last tensor")
    elif size < expected:
        t.add("REVIEW", "SAFETENSORS_TRUNCATED", f"file is {expected - size} bytes short")


RISKY_EXT = {".exe", ".dll", ".ps1", ".bat", ".cmd", ".com", ".scr", ".vbs", ".msi", ".sh", ".so",
             ".dylib", ".jar", ".js", ".py"}
PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin"}


def check_template_json(t: Target, path: str, size: int, name: str) -> bool:
    """tokenizer_config.json / chat_template.json / chat_template.jinja / config.json."""
    try:
        raw = Path(path).read_bytes()[: 8 * MB].decode("utf-8", "replace")
    except OSError as e:
        t.add("REVIEW", "READ_ERROR", str(e))
        return True
    low = name.lower()
    if low.endswith(".jinja") or (not raw.lstrip().startswith("{") and "{%" in raw):
        analyze_text(t, name, raw)
        t.meta["template_sha256"] = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        return True
    try:
        doc = json.loads(raw)
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    cts = []
    ct = doc.get("chat_template")
    if isinstance(ct, str):
        cts.append(("chat_template", ct))
    elif isinstance(ct, list):
        for e in ct:
            if isinstance(e, dict) and isinstance(e.get("template"), str):
                cts.append((f"chat_template[{e.get('name', '?')}]", e["template"]))
    for label, text in cts:
        analyze_text(t, f"{name}:{label}", text)
        t.meta["template_sha256"] = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if "auto_map" in doc:
        t.add("REVIEW", "HF_AUTO_MAP", f"{name} loads custom code (auto_map: {json.dumps(doc['auto_map'])[:120]})")
    for k in ("added_tokens_decoder",):
        if isinstance(doc.get(k), dict):
            for tid, tok in doc[k].items():
                c = tok.get("content") if isinstance(tok, dict) else None
                if isinstance(c, str) and len(c) > 200:
                    analyze_text(t, f"{name}:added_token[{tid}]", c)
    return bool(cts) or "auto_map" in doc or low in ("tokenizer_config.json", "config.json")


# --------------------------------------------------------------------------- radar
RADAR_VERDICT = re.compile(r"^\[(CLEAN|SUSPICIOUS|MALICIOUS|ERROR)\]", re.M)


def find_radar(arg: str | None) -> str | None:
    cand = arg or os.environ.get("GGUF_RADAR") or shutil.which("gguf-radar")
    return cand if cand and Path(cand).exists() else (shutil.which(cand) if cand else None)


def run_radar(t: Target, exe: str, path: str, timeout: int) -> None:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR")}
    env["HOME"] = env.get("TMPDIR") or tempfile.gettempdir()
    env["USERPROFILE"] = env["HOME"]
    try:
        with tempfile.TemporaryDirectory() as cwd:
            p = subprocess.run([exe, "scan", path], capture_output=True, text=True, timeout=timeout,
                               env=env, cwd=cwd, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        t.add("REVIEW", "RADAR_TIMEOUT", f"gguf-radar did not finish in {timeout}s")
        return
    except OSError as e:
        t.add("REVIEW", "RADAR_FAILED", str(e))
        return
    out = p.stdout + p.stderr
    m = RADAR_VERDICT.search(out)
    verdict = m.group(1) if m else "ERROR"
    lines = [ln.strip() for ln in out.splitlines()
             if re.match(r"\s+(- \[|Zero-scale|Trailing|Hidden|Overlay|Non-zero|Error|Note: (?!.*normal quantizer))", ln)]
    detail = " | ".join(x[:160] for x in lines[:4])
    t.meta["radar"] = verdict
    if verdict == "CLEAN":
        return
    if verdict == "MALICIOUS":
        t.add("CRITICAL", "RADAR_MALICIOUS", detail or "gguf-radar verdict MALICIOUS")
        return
    if verdict == "ERROR":
        t.add("REVIEW", "RADAR_ERROR", detail or f"gguf-radar exit code {p.returncode}")
        return
    tags = set()
    blob = out.lower()
    if "zero-scale" in blob:
        tags.add("zero_scale")
    if "syntax_anomaly" in blob:
        tags.add("template_syntax")
    if "conditional_logic_bomb" in blob:
        tags.add("template_conditional")
    if "overlay" in blob or "trailing" in blob:
        tags.add("overlay")
    for tag in sorted(tags) or ["other"]:
        t.add("REVIEW", f"RADAR_SUSPICIOUS:{tag}", detail)


# --------------------------------------------------------------------------- Ollama
def sha256_file(path: str, limit: int | None = None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 * MB)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def ollama_stores(roots: list[Path]) -> list[Path]:
    out = []
    for r in roots:
        for c in (r, r / "models", r.parent if r.name == "blobs" else None):
            if c and (c / "manifests").is_dir() and (c / "blobs").is_dir() and c not in out:
                out.append(c)
    return out


def scan_ollama_store(store: Path, targets: list[Target], cov: Coverage, labels: dict) -> None:
    for mf in sorted((store / "manifests").rglob("*")):
        if not mf.is_file():
            continue
        parts = mf.relative_to(store / "manifests").parts
        name = f"{'/'.join(parts[:-1])}:{parts[-1]}" if len(parts) >= 2 else mf.name
        try:
            doc = json.loads(mf.read_text("utf-8"))
        except (OSError, ValueError) as e:
            cov.skip(str(mf), f"manifest unreadable: {e}")
            continue
        cov.c["ollama_manifests"] += 1
        for layer in doc.get("layers", []) + ([doc["config"]] if isinstance(doc.get("config"), dict) else []):
            mt, dg = str(layer.get("mediaType", "")), str(layer.get("digest", ""))
            blob = store / "blobs" / dg.replace(":", "-")
            kind = mt.rsplit(".", 1)[-1]
            if kind == "model":
                k = str(blob.resolve()) if blob.exists() else str(blob)
                labels[k] = f"{labels[k]}, {name}" if k in labels else name
                continue
            if kind not in ("template", "system", "params", "messages"):
                continue
            if not blob.exists():
                continue
            t = Target("ollama-layer", str(blob), f"ollama:{name} [{kind}]")
            try:
                size = blob.stat().st_size
                if size <= 16 * MB and sha256_file(str(blob)) != dg.split(":", 1)[-1]:
                    t.add("CRITICAL", "OLLAMA_BLOB_DIGEST_MISMATCH", f"{kind} layer does not match digest {dg}")
                if size <= MAX_TEMPLATE:
                    analyze_text(t, f"{name} {kind}", blob.read_text("utf-8", "replace"))
                cov.c["ollama_layers"] += 1
            except OSError as e:
                cov.skip(str(blob), f"layer unreadable: {e}")
                continue
            targets.append(t)


# --------------------------------------------------------------------------- discovery
def walk(roots: list[str], cov: Coverage) -> dict[str, str]:
    """real path -> display name, deduped; symlinked files are followed (HF cache)."""
    files: dict[str, str] = {}
    seen_dirs: set[tuple[int, int]] = set()
    for root in roots:
        if os.path.isfile(root) or (os.path.islink(root) and os.path.isfile(root)):
            files.setdefault(os.path.realpath(root), root)
            continue
        if not os.path.isdir(root):
            cov.skip(root, "does not exist")
            continue
        for dp, dns, fns in os.walk(root, followlinks=False, onerror=lambda e: cov.skip(str(e.filename), e.strerror or "walk error")):
            try:
                st = os.stat(dp)
                key = (st.st_dev, st.st_ino)
                if key in seen_dirs:
                    dns[:] = []
                    continue
                seen_dirs.add(key)
            except OSError:
                pass
            for d in list(dns):
                if os.path.islink(os.path.join(dp, d)):
                    cov.c["symlinked_dirs_not_followed"] += 1
                    dns.remove(d)
            for fn in fns:
                p = os.path.join(dp, fn)
                real = os.path.realpath(p)
                if real not in files or ("." in fn and "." not in os.path.basename(files[real])):
                    files[real] = p
    return files


def classify_and_check(real: str, shown: str, opts, radar: str | None, cov: Coverage, labels: dict,
                       model_dirs: set) -> Target | None:
    try:
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(real, "rb") as f:
            head = f.read(16)
    except PermissionError as e:
        cov.skip(shown, f"permission denied ({e.strerror})")
        return None
    except OSError as e:
        cov.skip(shown, f"unreadable ({e})")
        return None
    size = st.st_size
    name = os.path.basename(shown).lower()
    ext = os.path.splitext(name)[1]
    label = labels.get(real) or shown
    t = None
    if head[:4] == b"GGUF":
        t = Target("gguf", real, label if label == shown else f"{label}  ({shown})")
        t.meta.update(size=size, mtime_ns=st.st_mtime_ns)
        cov.c["gguf"] += 1
        check_gguf(t, real, size, opts)
        if opts.hash or re.fullmatch(r"sha256-[0-9a-f]{64}", os.path.basename(real)):
            m = re.fullmatch(r"sha256-([0-9a-f]{64})", os.path.basename(real))
            if opts.hash:
                digest = sha256_file(real)
                t.meta["sha256"] = digest
                if m and m.group(1) != digest:
                    t.add("CRITICAL", "OLLAMA_BLOB_DIGEST_MISMATCH", f"content hash {digest} != file name")
            elif m:
                t.add("INFO", "DIGEST_NOT_VERIFIED", "Ollama blob digest not checked (use --hash)")
        if radar:
            run_radar(t, radar, real, opts.radar_timeout)
            cov.c["radar_runs"] += 1
        return t
    if looks_safetensors(head, size):
        t = Target("safetensors", real, label)
        t.meta.update(size=size, mtime_ns=st.st_mtime_ns)
        cov.c["safetensors"] += 1
        try:
            check_safetensors(t, real, size)
        except OSError as e:
            cov.skip(shown, f"unreadable ({e})")
            return None
        return t
    if ext == ".safetensors":
        t = Target("safetensors", real, label)
        t.add("REVIEW", "SAFETENSORS_BAD_HEADER", "file name says safetensors but the header is not valid")
        cov.c["safetensors"] += 1
        return t
    if ext in RISKY_EXT and (os.path.dirname(shown) in model_dirs or "snapshots" in shown):
        t = Target("risky-file", real, label)
        t.add("REVIEW", "RISKY_FILE_IN_MODEL_DIR", f"{ext} file ({size} bytes) shipped with model files")
        cov.c["risky_files"] += 1
        return t
    if ext in PICKLE_EXT and head[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05", b"PK"):
        t = Target("pickle-capable", real, label)
        t.add("INFO", "PICKLE_CAPABLE_FORMAT", f"{ext} file can run code when unpickled; prefer safetensors/GGUF")
        cov.c["pickle_capable"] += 1
        return t
    if (name in ("tokenizer_config.json", "chat_template.json", "config.json", "generation_config.json")
            or ext == ".jinja" or (size <= 2 * MB and head[:1] == b"{" and "snapshots" in shown)):
        t = Target("template-file", real, label)
        t.meta.update(size=size, mtime_ns=st.st_mtime_ns)
        if check_template_json(t, real, size, os.path.basename(shown)):
            cov.c["template_files"] += 1
            return t
    cov.c["other_files_seen"] += 1
    return None


# --------------------------------------------------------------------------- baseline
def apply_baseline(targets: list[Target], base: dict) -> None:
    files = base.get("files", {})
    for t in targets:
        b = files.get(t.path)
        if not b:
            continue
        if t.kind == "gguf":
            if b.get("size") not in (None, t.meta.get("size")):
                t.add("REVIEW", "SIZE_CHANGED_SINCE_BASELINE", f"{b.get('size')} -> {t.meta.get('size')} bytes")
            if b.get("header_sha256") and b["header_sha256"] != t.meta.get("header_sha256"):
                t.add("REVIEW", "HEADER_CHANGED_SINCE_BASELINE", "metadata/tensor table differs from baseline")
            if (b.get("template_sha256") is not None and b["template_sha256"] != t.meta.get("template_sha256", "")):
                t.add("REVIEW", "TEMPLATE_CHANGED_SINCE_BASELINE", "chat template differs from baseline")
            if b.get("sha256") and t.meta.get("sha256") and b["sha256"] != t.meta["sha256"]:
                t.add("REVIEW", "CONTENT_CHANGED_SINCE_BASELINE", "sha256 differs from baseline")
        ack = set(b.get("codes", []))
        for f in t.findings:
            if f.code in ack and f.sev != "CRITICAL" and not f.code.endswith("_SINCE_BASELINE"):
                f.known = True


def baseline_entry(t: Target) -> dict:
    e = {"kind": t.kind, "codes": sorted({f.code for f in t.findings if SEV[f.sev] >= 1 and not f.code.endswith("_SINCE_BASELINE")})}
    for k in ("size", "mtime_ns", "header_sha256", "template_sha256", "sha256"):
        if k in t.meta:
            e[k] = t.meta[k]
    return e


# --------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Vet local model files before loading them.", epilog=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--radar", help="path to gguf-radar (default: $GGUF_RADAR or PATH)")
    ap.add_argument("--no-radar", action="store_true")
    ap.add_argument("--radar-timeout", type=int, default=1800)
    ap.add_argument("--hash", action="store_true", help="sha256 every GGUF (slow on big files)")
    ap.add_argument("--baseline", help="JSON file with the last vetted state")
    ap.add_argument("--update-baseline", action="store_true", help="write the current state to --baseline")
    ap.add_argument("--json", help="write the full report to this file")
    ap.add_argument("--fallback-gb", type=int, default=4, help="max GB scanned in the last tensor when its ggml type is unknown")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=f"gguf-vet {VERSION}")
    opts = ap.parse_args(argv)
    if opts.update_baseline and not opts.baseline:
        ap.error("--update-baseline needs --baseline FILE")

    cov = Coverage()
    radar = None if opts.no_radar else find_radar(opts.radar)
    radar_ver = ""
    if radar:
        try:
            radar_ver = subprocess.run([radar, "--version"], capture_output=True, text=True, timeout=30,
                                       stdin=subprocess.DEVNULL).stdout.strip()
        except Exception:
            radar_ver = "unknown version"
    roots = [os.path.expanduser(p) for p in opts.paths]
    targets: list[Target] = []
    labels: dict[str, str] = {}
    for store in ollama_stores([Path(r) for r in roots if os.path.isdir(r)]):
        try:
            scan_ollama_store(store, targets, cov, labels)
        except Exception as e:  # an unreadable store must be visible in the coverage block
            cov.skip(str(store), f"Ollama store scan failed: {type(e).__name__}: {e}")
    files = walk(roots, cov)
    cov.c["files_walked"] = len(files)
    model_dirs = {os.path.dirname(p) for p in files.values()
                  if p.lower().endswith((".gguf", ".safetensors", ".bin", ".pt", ".pth"))}
    for real, shown in sorted(files.items()):
        if opts.verbose:
            print(f"  ... {shown}", file=sys.stderr, flush=True)
        t0 = time.time()
        try:
            t = classify_and_check(real, shown, opts, radar, cov, labels, model_dirs)
        except Exception as e:  # a scanner crash must never look like a clean file
            t = Target("error", real, shown)
            t.add("REVIEW", "SCANNER_ERROR", f"{type(e).__name__}: {e}")
            cov.c["scanner_errors"] += 1
        if t:
            t.meta["seconds"] = round(time.time() - t0, 2)
            targets.append(t)

    base = {}
    if opts.baseline and Path(opts.baseline).exists():
        try:
            base = json.loads(Path(opts.baseline).read_text("utf-8"))
        except (OSError, ValueError) as e:
            cov.skip(opts.baseline, f"baseline unreadable: {e}")
    apply_baseline(targets, base)

    # ---- report
    order = sorted(targets, key=lambda t: (-t.sev, -t.sev_all, t.label))
    n_crit = sum(1 for t in targets if t.sev == 3)
    n_rev = sum(1 for t in targets if t.sev == 2)
    n_known = sum(1 for t in targets if t.sev < 2 and t.sev_all >= 2)
    n_ok = sum(1 for t in targets if t.sev_all <= 1)
    print(f"gguf-vet {VERSION}  radar: {radar_ver or ('not used' if opts.no_radar else 'NOT FOUND (second opinion skipped)')}")
    c = cov.c
    print("COVERAGE  examined: "
          f"{c['gguf']} GGUF, {c['safetensors']} safetensors, {c['template_files']} template/config files, "
          f"{c['ollama_manifests']} Ollama manifests ({c['ollama_layers']} layers), "
          f"{c['risky_files']} risky files, {c['pickle_capable']} pickle-capable files")
    print(f"          walked {c['files_walked']} files, {c['other_files_seen']} not model-related, "
          f"skipped {c['skipped']}, scanner errors {c['scanner_errors']}, radar runs {c['radar_runs']}")
    for p, why in cov.skipped[:15]:
        print(f"          skipped: {p}: {why}")
    if len(cov.skipped) > 15:
        print(f"          ... and {len(cov.skipped) - 15} more skipped (see --json)")
    print(f"RESULT    CRITICAL {n_crit} | REVIEW {n_rev} | acknowledged {n_known} | OK/info only {n_ok}")
    for sev_name, lo in (("CRITICAL", 3), ("REVIEW", 2)):
        group = [t for t in order if t.sev == lo]
        if group:
            print(f"\n== {sev_name} ==")
        for t in group:
            print(f"* {t.label}")
            for f in t.findings:
                if not f.known and SEV[f.sev] >= lo:
                    print(f"    [{f.sev}] {f.code}: {f.detail[:300]}")
    ack = [t for t in order if t.sev < 2 and t.sev_all >= 2]
    if ack:
        print("\n== ACKNOWLEDGED (in baseline) ==")
        for t in ack:
            print(f"* {t.label}: " + ", ".join(sorted({f.code for f in t.findings if f.known})))
    if opts.verbose:
        print("\n== OK / INFO ==")
        for t in order:
            if t.sev_all <= 1:
                print(f"* {t.label}" + ("".join(f"  [{f.code}]" for f in t.findings)))
    if opts.json:
        rep = {"tool": f"gguf-vet {VERSION}", "radar": radar_ver, "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
               "coverage": dict(cov.c), "skipped": cov.skipped,
               "targets": [{"kind": t.kind, "path": t.path, "label": t.label, "meta": t.meta,
                            "findings": [f.as_dict() for f in t.findings]} for t in order]}
        Path(opts.json).write_text(json.dumps(rep, indent=1, ensure_ascii=False), "utf-8")
        try:
            os.chmod(opts.json, 0o600)
        except OSError:
            pass
    if opts.update_baseline:
        new = {"version": 1, "updated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "files": dict(base.get("files", {}))}
        for t in targets:
            if t.kind in ("gguf", "safetensors", "template-file"):
                new["files"][t.path] = baseline_entry(t)
        tmp = opts.baseline + ".tmp"
        Path(tmp).write_text(json.dumps(new, indent=1), "utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, opts.baseline)
        print(f"\nbaseline updated: {opts.baseline} ({len(new['files'])} files)")
    if n_crit:
        return 3
    if n_rev:
        return 2
    if cov.skipped or c["scanner_errors"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
