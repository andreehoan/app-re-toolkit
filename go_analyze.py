"""Go binary analyzer — parse gopclntab for function recovery.

Go embeds a PC-line table (gopclntab) that maps program counters to
function metadata. Garble obfuscates names but often preserves this
structure, so we can still recover function boundaries and sizes.

Supports Go 1.16+ (gopclntab format 1.16/1.18/1.20+).

Usage:
    python go_analyze.py <binary>
    python go_analyze.py <binary> --json
    python go_analyze.py <binary> --strings
"""

import sys
import json
import struct
from pathlib import Path

import pefile


# gopclntab magic bytes by Go version
GO_PCLNTAB_MAGICS = {
    b"\xfb\xff\xff\xff\x00\x00": "1.16",
    b"\xfa\xff\xff\xff\x00\x00": "1.18",
    b"\xf1\xff\xff\xff\x00\x00": "1.20+",
    b"\xf0\xff\xff\xff\x00\x00": "1.2-1.15",
}

# Known Go runtime strings that survive Garble
GO_RUNTIME_MARKERS = [
    b"runtime.main", b"runtime.goexit", b"runtime.newproc",
    b"runtime.mstart", b"runtime.mcall", b"runtime.gosched",
    b"go.buildid", b"runtime/debug.", b"runtime/pprof.",
]


def find_gopclntab(data: bytes) -> tuple[int, str, bytes] | None:
    """Scan binary for gopclntab magic header."""
    for magic, version in GO_PCLNTAB_MAGICS.items():
        # search through .rdata and .text sections
        offset = 0
        while True:
            idx = data.find(magic, offset)
            if idx == -1:
                break
            # validate: check alignment and structure
            # gopclntab header is typically 8-byte aligned
            if idx % 4 == 0:
                return idx, version, magic
            offset = idx + 1
    return None


def parse_gopclntab_116(data: bytes, start: int, pe: pefile.PE) -> list[dict]:
    """Parse Go 1.16+ gopclntab format.

    Header (Go 1.16):
        magic     [4]byte
        pad       [2]byte (0x00, 0x00)
        minLC     uint8   (instruction size: 1 for x86, 4 for ARM)
        ptrSize   uint8   (4 or 8)
        nfunc     int     (pointer-sized)
        nfiles    int     (pointer-sized)
        textStart uintptr
        funcnameOffset uintptr
        cutabOffset    uintptr
        filetabOffset  uintptr
        pctabOffset    uintptr
        pclnOffset     uintptr
    """
    functions = []

    # read header
    min_lc = data[start + 6]
    ptr_size = data[start + 7]
    if ptr_size not in (4, 8):
        return functions

    fmt = "<I" if ptr_size == 4 else "<Q"
    fsize = ptr_size
    header_offset = start + 8

    nfunc = struct.unpack_from(fmt, data, header_offset)[0]
    nfiles = struct.unpack_from(fmt, data, header_offset + fsize)[0]
    text_start = struct.unpack_from(fmt, data, header_offset + fsize * 2)[0]
    funcname_offset = struct.unpack_from(fmt, data, header_offset + fsize * 3)[0]

    if nfunc > 500000 or nfunc == 0:
        return functions

    # funcname table starts at gopclntab + funcnameOffset
    funcname_base = start + funcname_offset

    # function table: after header, each entry is (pc, funcoff) pairs
    # offset to functab: header is 8 + 6*ptrSize bytes
    functab_offset = header_offset + fsize * 6

    for i in range(min(nfunc, 100000)):
        entry_offset = functab_offset + i * fsize * 2
        if entry_offset + fsize * 2 > len(data):
            break

        func_pc = struct.unpack_from(fmt, data, entry_offset)[0]
        func_off = struct.unpack_from(fmt, data, entry_offset + fsize)[0]

        # _func structure at gopclntab + pclnOffset + func_off
        # first field after entryOff (uint32) is nameOff (int32)
        # in Go 1.16: _func starts at pclnOffset + func_off
        # but reading name is architecture-dependent

        # try to read function name from funcname table
        # _func layout (Go 1.16+):
        #   entryOff uint32   (offset from textStart)
        #   nameOff  int32    (offset into funcname table)
        func_struct_offset = start + struct.unpack_from(fmt, data, header_offset + fsize * 5)[0] + func_off
        if func_struct_offset + 8 > len(data):
            continue

        entry_off = struct.unpack_from("<I", data, func_struct_offset)[0]
        name_off = struct.unpack_from("<i", data, func_struct_offset + 4)[0]

        name = None
        name_addr = funcname_base + name_off
        if 0 <= name_addr < len(data):
            end = data.find(b"\x00", name_addr)
            if end > name_addr and end - name_addr < 500:
                raw_name = data[name_addr:end]
                try:
                    name = raw_name.decode("utf-8", errors="replace")
                except Exception:
                    pass

        functions.append({
            "index": i,
            "pc": hex(func_pc) if func_pc else hex(text_start + entry_off),
            "name": name,
            "garbled": name is not None and len(name) > 0 and not any(
                c in name for c in "._/") and len(name) < 20,
        })

    return functions


def parse_gopclntab_legacy(data: bytes, start: int) -> list[dict]:
    """Parse Go 1.2-1.15 gopclntab format (simpler).

    Header:
        magic     [4]byte
        pad       [2]byte
        minLC     uint8
        ptrSize   uint8
        nfunc     uintptr
    Then: nfunc entries of (pc uintptr, funcoff uintptr)
    """
    functions = []

    ptr_size = data[start + 7]
    if ptr_size not in (4, 8):
        return functions

    fmt = "<I" if ptr_size == 4 else "<Q"
    header_size = 8 + ptr_size

    nfunc = struct.unpack_from(fmt, data, start + 8)[0]
    if nfunc > 500000 or nfunc == 0:
        return functions

    for i in range(min(nfunc, 100000)):
        offset = header_size + start + i * ptr_size * 2
        if offset + ptr_size * 2 > len(data):
            break

        pc = struct.unpack_from(fmt, data, offset)[0]
        func_off = struct.unpack_from(fmt, data, offset + ptr_size)[0]

        # read name from _func structure
        func_struct = start + func_off
        if func_struct + ptr_size + 4 > len(data):
            continue

        # _func.nameoff is at offset ptrSize (after entry)
        name_off = struct.unpack_from("<I", data, func_struct + ptr_size)[0]
        name_addr = start + name_off
        name = None
        if 0 <= name_addr < len(data):
            end = data.find(b"\x00", name_addr)
            if end > name_addr and end - name_addr < 500:
                name = data[name_addr:end].decode("utf-8", errors="replace")

        functions.append({
            "index": i,
            "pc": hex(pc),
            "name": name,
            "garbled": name is not None and len(name) > 0 and not any(
                c in name for c in "._/") and len(name) < 20,
        })

    return functions


def extract_go_strings(data: bytes, min_length: int = 8) -> list[dict]:
    """Extract Go-specific strings: URLs, packages, error messages."""
    strings = []
    interesting_patterns = [
        b"http://", b"https://", b"ws://", b"wss://",
        b"go.", b"golang.", b"runtime.", b"runtime/",
        b"github.com/", b"golang.org/",
        b"error", b"panic", b"fatal",
        b".go:", b".go\"",
    ]

    # general string extraction from .rdata
    current = []
    start_pos = 0
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if not current:
                start_pos = i
            current.append(chr(b))
        else:
            if len(current) >= min_length:
                val = "".join(current)
                is_interesting = any(p.decode() in val for p in interesting_patterns)
                if is_interesting or len(current) >= 20:
                    strings.append({
                        "offset": hex(start_pos),
                        "value": val[:200],
                        "go_relevant": is_interesting,
                    })
            current = []

    return strings


def detect_garble(functions: list[dict]) -> dict:
    """Analyze function names to detect Garble obfuscation."""
    if not functions:
        return {"garbled": False, "confidence": 0}

    named = [f for f in functions if f.get("name")]
    if not named:
        return {"garbled": True, "confidence": 0.5, "reason": "no function names recovered"}

    garbled = [f for f in named if f.get("garbled")]
    readable = [f for f in named if not f.get("garbled") and f["name"]]
    runtime = [f for f in named if f.get("name", "").startswith("runtime.")]

    garble_ratio = len(garbled) / len(named) if named else 0

    return {
        "garbled": garble_ratio > 0.3,
        "garble_ratio": round(garble_ratio, 3),
        "total_functions": len(functions),
        "named_functions": len(named),
        "garbled_names": len(garbled),
        "readable_names": len(readable),
        "runtime_functions": len(runtime),
        "sample_garbled": [f["name"] for f in garbled[:10]],
        "sample_readable": [f["name"] for f in readable[:10]],
    }


def analyze(filepath: str) -> dict:
    pe = pefile.PE(filepath, fast_load=True)
    raw = Path(filepath).read_bytes()
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B

    # detect Go
    is_go = False
    go_version = None
    go_buildid = None

    for marker in GO_RUNTIME_MARKERS:
        if marker in raw:
            is_go = True
            break

    if not is_go:
        pe.close()
        return {"file": filepath, "is_go": False, "error": "Not a Go binary"}

    # find Go version string
    idx = raw.find(b"go1.")
    if idx >= 0:
        end = idx
        while end < len(raw) and end - idx < 20 and raw[end] != 0:
            end += 1
        go_version = raw[idx:end].decode("ascii", errors="replace")

    # find build ID
    idx = raw.find(b"go.buildid")
    if idx >= 0:
        # buildid is usually nearby as a string
        search_start = max(0, idx - 200)
        search_end = min(len(raw), idx + 200)
        chunk = raw[search_start:search_end]
        # look for the ID pattern (hex chars separated by /)
        import re
        match = re.search(rb'([0-9a-zA-Z_-]{8,}/[0-9a-zA-Z_-]{8,}/[0-9a-zA-Z_-]{8,}/[0-9a-zA-Z_-]{8,})', chunk)
        if match:
            go_buildid = match.group(1).decode("ascii", errors="replace")

    # find and parse gopclntab
    pclntab_result = find_gopclntab(raw)
    functions = []
    pclntab_version = None
    pclntab_offset = None

    if pclntab_result:
        pclntab_offset, pclntab_version, magic = pclntab_result
        if pclntab_version in ("1.16", "1.18", "1.20+"):
            functions = parse_gopclntab_116(raw, pclntab_offset, pe)
        else:
            functions = parse_gopclntab_legacy(raw, pclntab_offset)

    # garble detection
    garble_info = detect_garble(functions)

    # Go-relevant strings
    go_strings = extract_go_strings(raw)

    # package detection from function names
    packages = set()
    for f in functions:
        if f.get("name") and "." in f["name"]:
            pkg = f["name"].rsplit(".", 1)[0]
            if "/" in pkg:
                packages.add(pkg)
            elif not pkg.startswith("type.") and len(pkg) > 2:
                packages.add(pkg)

    pe.close()

    return {
        "file": filepath,
        "is_go": True,
        "architecture": "x86_64" if is_64 else "x86",
        "go_version": go_version,
        "go_buildid": go_buildid,
        "gopclntab": {
            "found": pclntab_result is not None,
            "offset": hex(pclntab_offset) if pclntab_offset else None,
            "format_version": pclntab_version,
            "function_count": len(functions),
        },
        "garble": garble_info,
        "packages": sorted(packages)[:50],
        "functions": functions,
        "go_strings": go_strings[:100],
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python go_analyze.py <binary> [--json] [--strings]", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags
    result = analyze(filepath)

    if not result.get("is_go"):
        print(f"Not a Go binary: {filepath}", file=sys.stderr)
        sys.exit(1)

    if "--strings" in flags:
        strings = result.get("go_strings", [])
        if as_json:
            print(json.dumps(strings, indent=2))
        else:
            for s in strings:
                marker = " [GO]" if s["go_relevant"] else ""
                print(f"  {s['offset']}: {s['value'][:100]}{marker}")
        return

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['architecture']})")
        print(f"Go version: {result['go_version'] or 'unknown'}")
        if result["go_buildid"]:
            print(f"Build ID: {result['go_buildid']}")

        pcl = result["gopclntab"]
        if pcl["found"]:
            print(f"\ngopclntab: format {pcl['format_version']} at {pcl['offset']}")
            print(f"  Functions: {pcl['function_count']}")
        else:
            print("\ngopclntab: NOT FOUND (possibly stripped)")

        g = result["garble"]
        if g.get("garbled"):
            print(f"\nGarble DETECTED (ratio={g['garble_ratio']}, "
                  f"{g['garbled_names']}/{g['named_functions']} garbled)")
            if g["sample_garbled"]:
                print(f"  Garbled: {', '.join(g['sample_garbled'][:5])}")
            if g["sample_readable"]:
                print(f"  Readable: {', '.join(g['sample_readable'][:5])}")
        else:
            print(f"\nNo Garble obfuscation detected")

        if result["packages"]:
            print(f"\nPackages ({len(result['packages'])}):")
            for pkg in result["packages"][:20]:
                print(f"  {pkg}")

        if result["functions"]:
            named = [f for f in result["functions"] if f.get("name")]
            print(f"\nFunctions (showing {min(30, len(named))}/{len(result['functions'])}):")
            for f in named[:30]:
                garble_flag = " [GARBLED]" if f.get("garbled") else ""
                print(f"  {f['pc']}  {f['name']}{garble_flag}")


if __name__ == "__main__":
    main()
