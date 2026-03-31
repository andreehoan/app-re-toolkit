"""Go function resolver — identify garbled functions via CFG signatures.

Simplified port of GoResolver (Volexity). Builds a signature for each
function based on its control flow graph (basic block count, edge count,
call targets, instruction mix). These signatures can be compared across
binary versions or against reference builds to identify renamed functions.

Also includes GoReSym-style moduledata/typelinks parsing for enhanced
symbol recovery beyond basic gopclntab.

Usage:
    python go_resolver.py <binary> --json                    # extract signatures
    python go_resolver.py <binary> --compare <reference>     # match against reference
    python go_resolver.py <binary> --types                   # extract Go type info
"""

import sys
import json
import struct
import hashlib
from pathlib import Path

import pefile
import capstone


# ---------------------------------------------------------------------------
# Function CFG signature
# ---------------------------------------------------------------------------

def compute_function_signature(md, code: bytes, func_va: int, func_size: int) -> dict:
    """Compute a CFG-based signature for a function."""
    instructions = list(md.disasm(code, func_va))
    if not instructions:
        return None

    basic_blocks = 1
    edges = 0
    calls = []
    call_count = 0
    jump_count = 0
    arith_count = 0
    mem_count = 0
    total_insns = len(instructions)
    mnemonics = {}

    leaders = {func_va}  # basic block start addresses

    for insn in instructions:
        # count instruction categories
        m = insn.mnemonic
        mnemonics[m] = mnemonics.get(m, 0) + 1

        if m in ("call", "syscall"):
            call_count += 1
            if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                calls.append(insn.operands[0].imm)

        if m.startswith("j"):
            jump_count += 1
            edges += 1
            if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                target = insn.operands[0].imm
                if func_va <= target < func_va + func_size:
                    leaders.add(target)
                    # fall-through edge too (for conditional jumps)
                    if m != "jmp":
                        edges += 1
                        leaders.add(insn.address + insn.size)

        if m in ("add", "sub", "mul", "div", "xor", "and", "or", "shl", "shr", "imul"):
            arith_count += 1

        if m in ("mov", "lea", "push", "pop", "movzx", "movsx"):
            mem_count += 1

        if m in ("ret", "retn"):
            break

    basic_blocks = len(leaders)

    # build a stable hash from the signature components
    sig_data = f"{basic_blocks}:{edges}:{call_count}:{jump_count}:{arith_count}:{total_insns}"
    sig_hash = hashlib.sha256(sig_data.encode()).hexdigest()[:16]

    # also hash the call target pattern (order-dependent)
    call_pattern = ":".join(hex(c) for c in sorted(calls))
    call_hash = hashlib.sha256(call_pattern.encode()).hexdigest()[:12] if calls else None

    # instruction mix ratio (for fuzzy matching)
    mix = {
        "call_ratio": round(call_count / max(total_insns, 1), 3),
        "jump_ratio": round(jump_count / max(total_insns, 1), 3),
        "arith_ratio": round(arith_count / max(total_insns, 1), 3),
    }

    return {
        "address": hex(func_va),
        "size": func_size,
        "basic_blocks": basic_blocks,
        "edges": edges,
        "instructions": total_insns,
        "calls": call_count,
        "call_targets": [hex(c) for c in calls],
        "jumps": jump_count,
        "sig_hash": sig_hash,
        "call_hash": call_hash,
        "mix": mix,
    }


def extract_signatures(filepath: str) -> dict:
    """Extract CFG signatures for all functions in a Go binary."""
    raw = Path(filepath).read_bytes()
    pe = pefile.PE(data=raw)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B

    if not is_64:
        pe.close()
        return {"error": "Only x86-64 supported"}

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    # find functions via call targets
    functions = {}
    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue
        data = section.get_data()
        va = image_base + section.VirtualAddress
        for insn in md.disasm(data, va):
            if insn.mnemonic == "call" and insn.operands:
                op = insn.operands[0]
                if op.type == capstone.x86.X86_OP_IMM:
                    functions[op.imm] = None

    # add exports
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                addr = image_base + exp.address
                name = exp.name.decode("utf-8", errors="replace") if exp.name else None
                functions[addr] = name

    # sort and compute boundaries
    sorted_addrs = sorted(functions.keys())
    signatures = []

    for i, addr in enumerate(sorted_addrs):
        next_addr = sorted_addrs[i + 1] if i + 1 < len(sorted_addrs) else addr + 0x10000
        func_size = min(next_addr - addr, 0x10000)

        # get function code
        rva = addr - image_base
        try:
            offset = pe.get_offset_from_rva(rva)
        except Exception:
            continue
        if offset is None or offset + func_size > len(raw):
            continue

        code = raw[offset:offset + func_size]
        sig = compute_function_signature(md, code, addr, func_size)
        if sig:
            sig["name"] = functions.get(addr)
            signatures.append(sig)

    pe.close()

    return {
        "file": filepath,
        "function_count": len(signatures),
        "signatures": signatures,
    }


def compare_binaries(target_path: str, reference_path: str) -> dict:
    """Compare function signatures between two binaries to identify renamed functions."""
    target = extract_signatures(target_path)
    reference = extract_signatures(reference_path)

    if "error" in target or "error" in reference:
        return {"error": "Failed to extract signatures"}

    # build lookup by sig_hash for reference
    ref_by_hash = {}
    for sig in reference["signatures"]:
        h = sig["sig_hash"]
        if h not in ref_by_hash:
            ref_by_hash[h] = []
        ref_by_hash[h].append(sig)

    # also by call_hash for secondary matching
    ref_by_calls = {}
    for sig in reference["signatures"]:
        if sig["call_hash"]:
            if sig["call_hash"] not in ref_by_calls:
                ref_by_calls[sig["call_hash"]] = []
            ref_by_calls[sig["call_hash"]].append(sig)

    matches = []
    unmatched = []

    for tsig in target["signatures"]:
        # try exact sig_hash match
        candidates = ref_by_hash.get(tsig["sig_hash"], [])

        if len(candidates) == 1:
            ref = candidates[0]
            matches.append({
                "target_address": tsig["address"],
                "target_name": tsig["name"],
                "reference_address": ref["address"],
                "reference_name": ref["name"],
                "confidence": "high",
                "match_type": "sig_hash",
            })
            continue

        # try call_hash match (call pattern is more specific)
        if tsig["call_hash"]:
            call_candidates = ref_by_calls.get(tsig["call_hash"], [])
            # intersect with sig_hash candidates if any
            if candidates and call_candidates:
                both = [c for c in call_candidates if c["sig_hash"] == tsig["sig_hash"]]
                if len(both) == 1:
                    ref = both[0]
                    matches.append({
                        "target_address": tsig["address"],
                        "target_name": tsig["name"],
                        "reference_address": ref["address"],
                        "reference_name": ref["name"],
                        "confidence": "high",
                        "match_type": "sig_hash+call_hash",
                    })
                    continue
            elif len(call_candidates) == 1:
                ref = call_candidates[0]
                matches.append({
                    "target_address": tsig["address"],
                    "target_name": tsig["name"],
                    "reference_address": ref["address"],
                    "reference_name": ref["name"],
                    "confidence": "medium",
                    "match_type": "call_hash",
                })
                continue

        # multiple candidates — fuzzy match on instruction mix
        if candidates:
            best = min(candidates, key=lambda c: abs(c["instructions"] - tsig["instructions"]))
            matches.append({
                "target_address": tsig["address"],
                "target_name": tsig["name"],
                "reference_address": best["address"],
                "reference_name": best["name"],
                "confidence": "low",
                "match_type": "fuzzy",
                "candidates": len(candidates),
            })
        else:
            unmatched.append(tsig)

    # named matches (garbled -> readable)
    named_matches = [m for m in matches if m["reference_name"] and not m["target_name"]]

    return {
        "target": target_path,
        "reference": reference_path,
        "target_functions": target["function_count"],
        "reference_functions": reference["function_count"],
        "total_matches": len(matches),
        "high_confidence": sum(1 for m in matches if m["confidence"] == "high"),
        "medium_confidence": sum(1 for m in matches if m["confidence"] == "medium"),
        "low_confidence": sum(1 for m in matches if m["confidence"] == "low"),
        "unmatched": len(unmatched),
        "named_recoveries": len(named_matches),
        "matches": matches,
        "recovered_names": named_matches[:50],
    }


# ---------------------------------------------------------------------------
# GoReSym-style type recovery
# ---------------------------------------------------------------------------

def find_moduledata(raw: bytes, pe: pefile.PE) -> dict | None:
    """Find and parse Go moduledata structure for type information.

    moduledata contains pointers to typelinks (all types), itablinks
    (interface implementations), and other metadata.
    """
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ptr_size = 8 if is_64 else 4
    fmt = "<Q" if is_64 else "<I"

    # moduledata is referenced by runtime.firstmoduledata
    # search for the pattern in .data section
    for section in pe.sections:
        if not (section.Characteristics & 0x80000000):  # writable
            continue

        data = section.get_data()
        va = image_base + section.VirtualAddress

        # moduledata starts with a pointer to pclntab
        # scan for valid pointers
        for offset in range(0, len(data) - ptr_size * 20, ptr_size):
            ptr = struct.unpack_from(fmt, data, offset)[0]

            # check if ptr points to valid pclntab
            rva = ptr - image_base
            try:
                file_offset = pe.get_offset_from_rva(rva)
            except Exception:
                continue

            if file_offset is None or file_offset + 8 > len(raw):
                continue

            # check pclntab magic
            magic = raw[file_offset:file_offset + 4]
            if magic in (b"\xfb\xff\xff\xff", b"\xfa\xff\xff\xff",
                         b"\xf1\xff\xff\xff", b"\xf0\xff\xff\xff"):
                # found moduledata — parse typelinks
                # moduledata layout varies by Go version but typelinks is
                # typically at offset 25*ptrSize (Go 1.18+)
                result = {"address": hex(va + offset), "pclntab": hex(ptr)}

                # try to find typelinks slice (pointer, length, cap)
                for type_offset in [25, 26, 27, 28, 29, 30]:
                    tl_offset = offset + type_offset * ptr_size
                    if tl_offset + ptr_size * 3 > len(data):
                        continue

                    tl_ptr = struct.unpack_from(fmt, data, tl_offset)[0]
                    tl_len = struct.unpack_from(fmt, data, tl_offset + ptr_size)[0]

                    if 0 < tl_len < 100000 and tl_ptr > image_base:
                        result["typelinks_ptr"] = hex(tl_ptr)
                        result["typelinks_count"] = tl_len
                        break

                return result

    return None


def extract_types(filepath: str) -> dict:
    """Extract Go type information from the binary."""
    raw = Path(filepath).read_bytes()
    pe = pefile.PE(data=raw)

    moduledata = find_moduledata(raw, pe)

    # also extract type strings from the binary
    type_strings = []
    type_markers = [b"*main.", b"*runtime.", b"*sync.", b"*fmt.",
                    b"*net/", b"*crypto/", b"*encoding/"]

    for marker in type_markers:
        offset = 0
        while True:
            idx = raw.find(marker, offset)
            if idx == -1:
                break
            # read the full type name
            end = raw.find(b"\x00", idx)
            if end > idx and end - idx < 200:
                name = raw[idx + 1:end].decode("ascii", errors="replace")
                type_strings.append(name)
            offset = idx + 1

    pe.close()

    return {
        "file": filepath,
        "moduledata": moduledata,
        "type_strings": sorted(set(type_strings)),
        "type_count": len(set(type_strings)),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage:", file=sys.stderr)
        print("  python go_resolver.py <binary> --json              # extract signatures", file=sys.stderr)
        print("  python go_resolver.py <binary> --compare <ref>     # match functions", file=sys.stderr)
        print("  python go_resolver.py <binary> --types             # extract type info", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    if "--types" in flags:
        result = extract_types(filepath)
        if as_json:
            print(json.dumps(result, indent=2))
        else:
            print(f"File: {result['file']}")
            if result["moduledata"]:
                md = result["moduledata"]
                print(f"moduledata at {md['address']}, pclntab at {md['pclntab']}")
                if "typelinks_count" in md:
                    print(f"typelinks: {md['typelinks_count']} types")
            print(f"\nType strings ({result['type_count']}):")
            for t in result["type_strings"][:30]:
                print(f"  {t}")
        return

    if "--compare" in flags:
        idx = flags.index("--compare")
        if idx + 1 >= len(flags):
            print("Usage: --compare <reference_binary>", file=sys.stderr)
            sys.exit(1)
        ref_path = flags[idx + 1]
        result = compare_binaries(filepath, ref_path)
        if as_json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Target: {result['target']} ({result['target_functions']} functions)")
            print(f"Reference: {result['reference']} ({result['reference_functions']} functions)")
            print(f"\nMatches: {result['total_matches']} "
                  f"(H:{result['high_confidence']} M:{result['medium_confidence']} L:{result['low_confidence']})")
            print(f"Unmatched: {result['unmatched']}")
            print(f"Names recovered: {result['named_recoveries']}")
            if result["recovered_names"]:
                print("\nRecovered function names:")
                for m in result["recovered_names"][:20]:
                    print(f"  {m['target_address']} -> {m['reference_name']} [{m['confidence']}]")
        return

    # default: extract signatures
    result = extract_signatures(filepath)
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']}")
        print(f"Functions: {result['function_count']}")
        for sig in result["signatures"][:20]:
            name = sig["name"] or f"sub_{sig['address'][2:]}"
            print(f"  {sig['address']}  {name:30s}  BB={sig['basic_blocks']:3d} "
                  f"E={sig['edges']:3d} I={sig['instructions']:4d} C={sig['calls']:2d}  {sig['sig_hash']}")


if __name__ == "__main__":
    main()
