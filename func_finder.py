"""Function boundary detection — find function starts in stripped binaries.

Implements the core heuristics from Ghidra's FunctionStartAnalyzer:
1. Call target collection — every CALL target is a function start
2. Prologue pattern matching — push rbp; mov rbp, rsp; sub rsp, N; etc.
3. Export/symbol table entries
4. Go gopclntab parsing (delegated to go_analyze.py)

Works on x86/x64 PE binaries via capstone + pefile.

Usage:
    python func_finder.py <binary>
    python func_finder.py <binary> --json
    python func_finder.py <binary> --limit 50
"""

import sys
import json
from pathlib import Path

import pefile
import capstone


# x86-64 function prologue patterns (byte sequences)
PROLOGUE_PATTERNS_64 = [
    bytes([0x55, 0x48, 0x89, 0xE5]),           # push rbp; mov rbp, rsp
    bytes([0x48, 0x89, 0x5C, 0x24]),            # mov [rsp+X], rbx (MSVC)
    bytes([0x48, 0x83, 0xEC]),                   # sub rsp, imm8
    bytes([0x48, 0x81, 0xEC]),                   # sub rsp, imm32
    bytes([0x40, 0x53, 0x48, 0x83, 0xEC]),      # push rbx; sub rsp, imm8
    bytes([0x40, 0x55, 0x48, 0x8D, 0x6C]),      # push rbp; lea rbp, [rsp+X]
    bytes([0x40, 0x57, 0x48, 0x83, 0xEC]),      # push rdi; sub rsp, imm8
    bytes([0x57, 0x56, 0x53]),                   # push rdi; push rsi; push rbx
    bytes([0x41, 0x56, 0x41, 0x57]),             # push r14; push r15
    bytes([0x48, 0x8B, 0xC4]),                   # mov rax, rsp (MSVC)
    bytes([0xCC, 0xCC, 0x48]),                   # int3 padding before func (MSVC debug)
]

# x86-32 function prologue patterns
PROLOGUE_PATTERNS_32 = [
    bytes([0x55, 0x89, 0xE5]),                   # push ebp; mov ebp, esp
    bytes([0x55, 0x8B, 0xEC]),                   # push ebp; mov ebp, esp (alt encoding)
    bytes([0x83, 0xEC]),                          # sub esp, imm8
    bytes([0x81, 0xEC]),                          # sub esp, imm32
    bytes([0x56, 0x57]),                          # push esi; push edi
]


def get_executable_sections(pe: pefile.PE) -> list[dict]:
    sections = []
    for section in pe.sections:
        if section.Characteristics & 0x20000000:  # executable
            name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            sections.append({
                "name": name,
                "va": section.VirtualAddress,
                "raw_offset": section.PointerToRawData,
                "size": section.SizeOfRawData,
                "vsize": section.Misc_VirtualSize,
            })
    return sections


def find_call_targets(pe: pefile.PE, code: bytes, base_va: int, is_64: bool) -> set[int]:
    """Disassemble code and collect all direct CALL targets."""
    mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = True

    targets = set()
    for insn in md.disasm(code, base_va):
        if insn.mnemonic == "call" and len(insn.operands) == 1:
            op = insn.operands[0]
            if op.type == capstone.x86.X86_OP_IMM:
                target = op.imm
                # validate target is within the image
                if 0 < target < pe.OPTIONAL_HEADER.SizeOfImage + pe.OPTIONAL_HEADER.ImageBase:
                    targets.add(target)
    return targets


def find_prologue_matches(code: bytes, base_va: int, is_64: bool) -> set[int]:
    """Scan for known function prologue byte patterns."""
    patterns = PROLOGUE_PATTERNS_64 if is_64 else PROLOGUE_PATTERNS_32
    matches = set()

    for pattern in patterns:
        plen = len(pattern)
        start = 0
        while True:
            idx = code.find(pattern, start)
            if idx == -1:
                break
            matches.add(base_va + idx)
            start = idx + 1

    return matches


def find_export_functions(pe: pefile.PE) -> dict[int, str]:
    """Get function addresses from export table."""
    funcs = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                addr = pe.OPTIONAL_HEADER.ImageBase + exp.address
                name = exp.name.decode("utf-8", errors="replace") if exp.name else f"ordinal_{exp.ordinal}"
                funcs[addr] = name
    return funcs


def find_import_thunks(pe: pefile.PE) -> dict[int, str]:
    """Get import thunk addresses for labeling."""
    thunks = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace")
            for imp in entry.imports:
                if imp.address:
                    name = imp.name.decode("utf-8", errors="replace") if imp.name else f"ordinal_{imp.ordinal}"
                    thunks[imp.address] = f"{dll}!{name}"
    return thunks


def analyze(filepath: str, limit: int = 0) -> dict:
    pe = pefile.PE(filepath)
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    image_base = pe.OPTIONAL_HEADER.ImageBase
    exec_sections = get_executable_sections(pe)

    all_call_targets = set()
    all_prologue_matches = set()

    for sect in exec_sections:
        data = pe.get_data(sect["va"], sect["size"])
        va = image_base + sect["va"]

        call_targets = find_call_targets(pe, data, va, is_64)
        prologue_matches = find_prologue_matches(data, va, is_64)

        # filter call targets to executable sections only
        exec_ranges = [(image_base + s["va"], image_base + s["va"] + s["vsize"]) for s in exec_sections]
        for target in call_targets:
            if any(start <= target < end for start, end in exec_ranges):
                all_call_targets.add(target)

        all_prologue_matches |= prologue_matches

    # export functions
    export_funcs = find_export_functions(pe)
    import_thunks = find_import_thunks(pe)

    # merge all sources
    # priority: export name > call target > prologue match
    functions = {}

    for addr, name in export_funcs.items():
        functions[addr] = {"address": addr, "name": name, "source": "export"}

    for addr in all_call_targets:
        if addr not in functions:
            functions[addr] = {"address": addr, "name": None, "source": "call_target"}
        elif functions[addr]["source"] == "prologue":
            functions[addr]["source"] = "call_target+prologue"

    for addr in all_prologue_matches:
        if addr not in functions:
            functions[addr] = {"address": addr, "name": None, "source": "prologue"}
        elif functions[addr]["source"] == "call_target":
            functions[addr]["source"] = "call_target+prologue"

    # entry point
    entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    entry_va = image_base + entry_rva
    if entry_va not in functions:
        functions[entry_va] = {"address": entry_va, "name": "_entry", "source": "entry_point"}

    # sort by address
    sorted_funcs = sorted(functions.values(), key=lambda f: f["address"])

    # format addresses as hex
    for f in sorted_funcs:
        f["address"] = hex(f["address"])

    # confidence scoring
    for f in sorted_funcs:
        if f["source"] in ("export", "entry_point"):
            f["confidence"] = "high"
        elif f["source"] == "call_target+prologue":
            f["confidence"] = "high"
        elif f["source"] == "call_target":
            f["confidence"] = "medium"
        elif f["source"] == "prologue":
            f["confidence"] = "low"

    pe.close()

    if limit > 0:
        sorted_funcs = sorted_funcs[:limit]

    # summary stats
    by_source = {}
    for f in sorted_funcs:
        s = f["source"]
        by_source[s] = by_source.get(s, 0) + 1

    return {
        "file": filepath,
        "architecture": "x86_64" if is_64 else "x86",
        "image_base": hex(image_base),
        "function_count": len(sorted_funcs),
        "by_source": by_source,
        "by_confidence": {
            "high": sum(1 for f in sorted_funcs if f["confidence"] == "high"),
            "medium": sum(1 for f in sorted_funcs if f["confidence"] == "medium"),
            "low": sum(1 for f in sorted_funcs if f["confidence"] == "low"),
        },
        "import_thunks": {hex(k): v for k, v in import_thunks.items()},
        "functions": sorted_funcs,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python func_finder.py <binary> [--json] [--limit N]", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    limit = 0
    if "--limit" in flags:
        idx = flags.index("--limit")
        if idx + 1 < len(flags):
            limit = int(flags[idx + 1])

    result = analyze(filepath, limit=limit)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['architecture']})")
        print(f"Functions found: {result['function_count']}")
        print(f"  By source: {result['by_source']}")
        print(f"  By confidence: {result['by_confidence']}")
        print()

        for f in result["functions"][:100]:
            name = f["name"] or "sub_" + f["address"][2:]
            conf = f["confidence"][0].upper()
            print(f"  {f['address']}  [{conf}] {name:40s}  ({f['source']})")

        if result["function_count"] > 100:
            print(f"\n  ... showing 100/{result['function_count']} (use --limit or --json for full list)")


if __name__ == "__main__":
    main()
