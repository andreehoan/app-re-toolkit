"""String cross-reference finder — find WHERE strings are used in code.

Implements the core algorithm from Rizin's `aar` (analyze all references):
1. Extract strings from data sections
2. Disassemble code sections with capstone
3. For each instruction, check if operands reference data section addresses
4. Match those addresses against known string locations
5. Output: string -> [{address, instruction, function}]

This is the key capability that bridges "strings" (what's IN the binary)
with "xrefs" (where strings are USED). Critical for understanding Go+Garble,
Rust, and C/C++ binaries where symbols are stripped.

Usage:
    python string_xref.py <binary>
    python string_xref.py <binary> --json
    python string_xref.py <binary> --filter "password|token|api|key|secret"
    python string_xref.py <binary> --min-length 8
"""

import re
import sys
import json
from pathlib import Path

import pefile
import capstone


def extract_strings(pe: pefile.PE, image_base: int, min_length: int = 6) -> dict[int, str]:
    """Extract printable ASCII strings from all non-executable sections.
    Returns {virtual_address: string_value}."""
    strings = {}

    for section in pe.sections:
        # skip executable sections — we want data sections
        if section.Characteristics & 0x20000000:
            continue

        data = section.get_data()
        base_va = image_base + section.VirtualAddress

        current = []
        start_pos = 0
        for i, b in enumerate(data):
            if 0x20 <= b < 0x7F:
                if not current:
                    start_pos = i
                current.append(chr(b))
            else:
                if len(current) >= min_length:
                    va = base_va + start_pos
                    strings[va] = "".join(current)
                current = []
        if len(current) >= min_length:
            va = base_va + start_pos
            strings[va] = "".join(current)

    # also scan executable sections for inline strings (Go embeds strings in .text)
    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue

        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        data = section.get_data()
        base_va = image_base + section.VirtualAddress

        current = []
        start_pos = 0
        for i, b in enumerate(data):
            if 0x20 <= b < 0x7F:
                if not current:
                    start_pos = i
                current.append(chr(b))
            else:
                # only long strings in executable sections (reduce false positives)
                if len(current) >= max(min_length, 10):
                    va = base_va + start_pos
                    strings[va] = "".join(current)
                current = []
        if len(current) >= max(min_length, 10):
            va = base_va + start_pos
            strings[va] = "".join(current)

    return strings


def build_section_map(pe: pefile.PE, image_base: int) -> list[tuple[int, int, str, bool]]:
    """Build (start_va, end_va, name, is_executable) for each section."""
    sections = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        start = image_base + section.VirtualAddress
        end = start + section.Misc_VirtualSize
        is_exec = bool(section.Characteristics & 0x20000000)
        sections.append((start, end, name, is_exec))
    return sections


def is_in_data_section(addr: int, section_map: list) -> bool:
    """Check if an address falls in a non-executable (data) section."""
    for start, end, name, is_exec in section_map:
        if start <= addr < end:
            return True  # any section — strings can be in .text for Go
    return False


def find_nearest_string(addr: int, strings: dict[int, str], max_distance: int = 64) -> tuple[int, str] | None:
    """Find the nearest string at or before the given address."""
    # exact match first
    if addr in strings:
        return addr, strings[addr]

    # scan nearby (string might start before addr)
    for offset in range(1, max_distance):
        check = addr - offset
        if check in strings:
            s = strings[check]
            # make sure addr falls within the string
            if offset < len(s):
                return check, s
            break
    return None


def find_xrefs(pe: pefile.PE, strings: dict[int, str], func_starts: set[int] | None = None) -> list[dict]:
    """Disassemble code sections and find instructions referencing string addresses.

    Implements Rizin's xref algorithm:
    - For each instruction, resolve operand addresses
    - Check LEA, MOV with RIP-relative or absolute addressing
    - Match against known string locations
    """
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = True

    section_map = build_section_map(pe, image_base)
    xrefs = []
    seen = set()  # deduplicate

    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue

        data = section.get_data()
        base_va = image_base + section.VirtualAddress

        for insn in md.disasm(data, base_va):
            if not insn.operands:
                continue

            target_addr = None

            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM:
                    # immediate value — could be an address
                    candidate = op.imm
                    if candidate > 0x10000:  # filter out small constants
                        target_addr = candidate

                elif op.type == capstone.x86.X86_OP_MEM:
                    # memory reference — resolve RIP-relative and absolute
                    if is_64 and op.mem.base == capstone.x86.X86_REG_RIP:
                        # RIP-relative: target = next_instruction_address + displacement
                        target_addr = insn.address + insn.size + op.mem.disp
                    elif op.mem.base == 0 and op.mem.index == 0:
                        # absolute address
                        target_addr = op.mem.disp
                    elif op.mem.disp > 0x10000:
                        # base+displacement where displacement looks like an address
                        target_addr = op.mem.disp

            if target_addr is None:
                continue

            match = find_nearest_string(target_addr, strings)
            if match is None:
                continue

            str_addr, str_value = match
            key = (insn.address, str_addr)
            if key in seen:
                continue
            seen.add(key)

            # find which function this belongs to
            func_addr = None
            if func_starts:
                # find the largest function start <= insn.address
                candidates = [f for f in func_starts if f <= insn.address]
                if candidates:
                    func_addr = max(candidates)

            xrefs.append({
                "string_address": hex(str_addr),
                "string": str_value[:200],
                "ref_address": hex(insn.address),
                "instruction": f"{insn.mnemonic} {insn.op_str}",
                "function_address": hex(func_addr) if func_addr else None,
            })

    return xrefs


def analyze(filepath: str, min_length: int = 6, filter_pattern: str | None = None) -> dict:
    pe = pefile.PE(filepath)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B

    # extract strings
    strings = extract_strings(pe, image_base, min_length=min_length)

    # optionally filter strings
    if filter_pattern:
        regex = re.compile(filter_pattern, re.IGNORECASE)
        strings = {addr: s for addr, s in strings.items() if regex.search(s)}

    # quick function start detection (call targets only, for labeling)
    func_starts = set()
    mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = True
    for section in pe.sections:
        if section.Characteristics & 0x20000000:
            data = section.get_data()
            va = image_base + section.VirtualAddress
            for insn in md.disasm(data, va):
                if insn.mnemonic == "call" and insn.operands:
                    op = insn.operands[0]
                    if op.type == capstone.x86.X86_OP_IMM:
                        func_starts.add(op.imm)

    # add export functions
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                func_starts.add(image_base + exp.address)

    # find xrefs
    xrefs = find_xrefs(pe, strings, func_starts)

    # group by string
    by_string = {}
    for xref in xrefs:
        s = xref["string"]
        if s not in by_string:
            by_string[s] = []
        by_string[s].append({
            "ref_address": xref["ref_address"],
            "instruction": xref["instruction"],
            "function_address": xref["function_address"],
        })

    pe.close()

    return {
        "file": filepath,
        "architecture": "x86_64" if is_64 else "x86",
        "total_strings": len(strings),
        "strings_with_xrefs": len(by_string),
        "total_xrefs": len(xrefs),
        "xrefs": xrefs,
        "by_string": by_string,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python string_xref.py <binary> [--json] [--filter PATTERN] [--min-length N]",
              file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    filter_pattern = None
    if "--filter" in flags:
        idx = flags.index("--filter")
        if idx + 1 < len(flags):
            filter_pattern = flags[idx + 1]

    min_length = 6
    if "--min-length" in flags:
        idx = flags.index("--min-length")
        if idx + 1 < len(flags):
            min_length = int(flags[idx + 1])

    result = analyze(filepath, min_length=min_length, filter_pattern=filter_pattern)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['architecture']})")
        print(f"Strings: {result['total_strings']} total, {result['strings_with_xrefs']} with xrefs")
        print(f"Cross-references: {result['total_xrefs']}")
        print()

        # show strings sorted by xref count
        sorted_strings = sorted(result["by_string"].items(), key=lambda x: len(x[1]), reverse=True)
        for string_val, refs in sorted_strings[:50]:
            display = string_val[:80]
            print(f"  \"{display}\" ({len(refs)} refs)")
            for ref in refs[:5]:
                func = ref["function_address"] or "?"
                print(f"    {ref['ref_address']}  {ref['instruction']:40s}  func={func}")
            if len(refs) > 5:
                print(f"    ... and {len(refs) - 5} more refs")
            print()

        if len(sorted_strings) > 50:
            print(f"... showing 50/{len(sorted_strings)} strings (use --json for full list)")


if __name__ == "__main__":
    main()
