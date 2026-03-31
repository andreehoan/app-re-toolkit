"""Go Garble string deobfuscation — recover encrypted strings statically.

Ported from GoStringUngarbler (Mandiant). Garble encrypts string literals
by replacing them with XOR/stack-based decryption routines. This module:
1. Finds garble string decryption patterns via capstone disassembly
2. Extracts encrypted bytes and XOR keys from the function
3. Decrypts statically without executing the binary

Works on x86-64 Go binaries with Garble obfuscation.

Usage:
    python go_degarble.py <binary>
    python go_degarble.py <binary> --json
    python go_degarble.py <binary> --patch output.exe   # write patched binary
"""

import sys
import json
import struct
from pathlib import Path

import pefile
import capstone


# Garble string decryption patterns:
# Garble replaces `"hello"` with a function that:
# 1. Pushes encrypted bytes onto the stack
# 2. XORs them with a key (also on stack or in a register)
# 3. Returns the decrypted string
#
# Assembly pattern (x64):
#   mov byte [rsp+N], 0xAB    ; encrypted bytes onto stack
#   mov byte [rsp+N+1], 0xCD
#   ...
#   xor byte [rsp+N], 0xKK    ; XOR decrypt
#   xor byte [rsp+N+1], 0xKK
#   ...
#
# Alternative pattern (bulk):
#   lea rax, [rip+offset]     ; pointer to encrypted data in .rodata
#   mov ecx, length
#   ; loop: xor byte [rax+i], key[i % key_len]


def find_encrypted_strings(pe: pefile.PE, raw: bytes) -> list[dict]:
    """Find garble-style string decryption routines in code sections."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    if not is_64:
        return []  # garble targets x64

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    results = []

    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue

        data = section.get_data()
        base_va = image_base + section.VirtualAddress

        # scan for garble patterns
        patterns = find_stack_xor_patterns(md, data, base_va)
        results.extend(patterns)

        bulk = find_bulk_xor_patterns(md, data, base_va, pe, raw, image_base)
        results.extend(bulk)

    # deduplicate by address
    seen = set()
    unique = []
    for r in results:
        if r["address"] not in seen:
            seen.add(r["address"])
            unique.append(r)

    return unique


def find_stack_xor_patterns(md, code: bytes, base_va: int) -> list[dict]:
    """Find stack-based XOR decryption: mov byte [rsp+N], imm8 ... xor byte [rsp+N], imm8."""
    results = []

    instructions = list(md.disasm(code, base_va))
    i = 0

    while i < len(instructions):
        insn = instructions[i]

        # look for sequence of mov byte [rsp+offset], immediate
        if insn.mnemonic == "mov" and len(insn.operands) == 2:
            op0, op1 = insn.operands
            if (op0.type == capstone.x86.X86_OP_MEM and
                    op1.type == capstone.x86.X86_OP_IMM and
                    op0.mem.base == capstone.x86.X86_REG_RSP and
                    op0.size == 1):

                # found first byte store — collect the sequence
                encrypted_bytes = {}
                base_offset = op0.mem.disp
                encrypted_bytes[0] = op1.imm & 0xFF
                func_start = insn.address

                j = i + 1
                while j < len(instructions) and j < i + 200:
                    next_insn = instructions[j]

                    # more byte stores to stack
                    if (next_insn.mnemonic == "mov" and len(next_insn.operands) == 2):
                        nop0, nop1 = next_insn.operands
                        if (nop0.type == capstone.x86.X86_OP_MEM and
                                nop1.type == capstone.x86.X86_OP_IMM and
                                nop0.mem.base == capstone.x86.X86_REG_RSP and
                                nop0.size == 1):
                            idx = nop0.mem.disp - base_offset
                            if 0 <= idx < 256:
                                encrypted_bytes[idx] = nop1.imm & 0xFF
                                j += 1
                                continue

                    # XOR sequence — decryption
                    if next_insn.mnemonic == "xor" and len(next_insn.operands) == 2:
                        nop0, nop1 = next_insn.operands
                        if (nop0.type == capstone.x86.X86_OP_MEM and
                                nop1.type == capstone.x86.X86_OP_IMM and
                                nop0.mem.base == capstone.x86.X86_REG_RSP and
                                nop0.size == 1):
                            idx = nop0.mem.disp - base_offset
                            if idx in encrypted_bytes:
                                encrypted_bytes[idx] ^= (nop1.imm & 0xFF)
                            j += 1
                            continue

                    break
                    j += 1

                # need at least 4 bytes to be interesting
                if len(encrypted_bytes) >= 4:
                    max_idx = max(encrypted_bytes.keys())
                    decrypted = bytearray(max_idx + 1)
                    for idx, val in encrypted_bytes.items():
                        decrypted[idx] = val

                    # check if result is printable
                    try:
                        text = bytes(decrypted).decode("utf-8", errors="strict")
                        if text.isprintable() or any(c.isalpha() for c in text):
                            results.append({
                                "address": hex(func_start),
                                "type": "stack_xor",
                                "length": len(encrypted_bytes),
                                "decrypted": text,
                                "raw_bytes": bytes(decrypted).hex(),
                            })
                    except Exception:
                        # not valid UTF-8, might still be useful
                        text = bytes(decrypted).decode("ascii", errors="replace")
                        printable = sum(1 for c in text if c.isprintable())
                        if printable > len(text) * 0.6:
                            results.append({
                                "address": hex(func_start),
                                "type": "stack_xor",
                                "length": len(encrypted_bytes),
                                "decrypted": text,
                                "raw_bytes": bytes(decrypted).hex(),
                            })

                i = j
                continue

        i += 1

    return results


def find_bulk_xor_patterns(md, code: bytes, base_va: int,
                           pe: pefile.PE, raw: bytes, image_base: int) -> list[dict]:
    """Find bulk XOR patterns: lea rax, [rip+data]; xor loop."""
    results = []
    instructions = list(md.disasm(code, base_va))

    for i, insn in enumerate(instructions):
        # lea reg, [rip+displacement] — pointer to encrypted data
        if insn.mnemonic != "lea" or len(insn.operands) != 2:
            continue

        op0, op1 = insn.operands
        if op1.type != capstone.x86.X86_OP_MEM or op1.mem.base != capstone.x86.X86_REG_RIP:
            continue

        data_addr = insn.address + insn.size + op1.mem.disp

        # look for XOR in the next few instructions
        xor_key = None
        data_length = None

        for j in range(i + 1, min(i + 20, len(instructions))):
            next_insn = instructions[j]

            # mov ecx/edx, immediate — could be length
            if next_insn.mnemonic == "mov" and len(next_insn.operands) == 2:
                nop0, nop1 = next_insn.operands
                if (nop0.type == capstone.x86.X86_OP_REG and
                        nop1.type == capstone.x86.X86_OP_IMM):
                    val = nop1.imm
                    if 1 < val < 1024:
                        data_length = val

            # xor with immediate — single-byte key
            if next_insn.mnemonic == "xor" and len(next_insn.operands) == 2:
                nop0, nop1 = next_insn.operands
                if nop1.type == capstone.x86.X86_OP_IMM:
                    xor_key = nop1.imm & 0xFF
                    break

        if xor_key is None or data_length is None:
            continue
        if xor_key == 0:
            continue

        # resolve data_addr to file offset
        rva = data_addr - image_base
        try:
            file_offset = pe.get_offset_from_rva(rva)
        except Exception:
            continue

        if file_offset is None or file_offset + data_length > len(raw):
            continue

        encrypted = raw[file_offset:file_offset + data_length]
        decrypted = bytes(b ^ xor_key for b in encrypted)

        try:
            text = decrypted.decode("utf-8", errors="strict")
            if text.isprintable() or any(c.isalpha() for c in text):
                results.append({
                    "address": hex(insn.address),
                    "data_address": hex(data_addr),
                    "type": "bulk_xor",
                    "xor_key": hex(xor_key),
                    "length": data_length,
                    "decrypted": text,
                    "raw_bytes": decrypted.hex(),
                })
        except Exception:
            pass

    return results


def analyze(filepath: str) -> dict:
    raw = Path(filepath).read_bytes()
    pe = pefile.PE(data=raw)

    # verify it's a Go binary
    is_go = b"runtime.main" in raw or b"go.buildid" in raw
    if not is_go:
        pe.close()
        return {"file": filepath, "is_go": False, "error": "Not a Go binary"}

    # check for garble
    has_garble_signs = False
    # garble removes most readable function names — if gopclntab has mostly
    # short/random names, it's likely garbled
    if b"go.buildid" in raw and b"main.main" not in raw:
        has_garble_signs = True

    strings = find_encrypted_strings(pe, raw)
    pe.close()

    # categorize strings
    urls = [s for s in strings if "http" in s["decrypted"].lower() or "://" in s["decrypted"]]
    paths = [s for s in strings if "/" in s["decrypted"] or "\\" in s["decrypted"]]
    interesting = [s for s in strings if any(kw in s["decrypted"].lower()
                   for kw in ["api", "token", "key", "secret", "password", "auth",
                              "proxy", "captcha", "webhook", "endpoint"])]

    return {
        "file": filepath,
        "is_go": True,
        "garble_detected": has_garble_signs,
        "total_decrypted": len(strings),
        "urls": urls,
        "interesting": interesting,
        "paths": paths,
        "strings": strings,
    }


def patch_binary(filepath: str, output_path: str, strings: list[dict]) -> dict:
    """Write a patched binary with decrypted strings in-place."""
    raw = bytearray(Path(filepath).read_bytes())
    pe = pefile.PE(data=bytes(raw))
    image_base = pe.OPTIONAL_HEADER.ImageBase
    patched = 0

    for s in strings:
        if s["type"] == "bulk_xor" and "data_address" in s:
            data_addr = int(s["data_address"], 16)
            rva = data_addr - image_base
            try:
                file_offset = pe.get_offset_from_rva(rva)
                if file_offset and file_offset + s["length"] <= len(raw):
                    decrypted = bytes.fromhex(s["raw_bytes"])
                    raw[file_offset:file_offset + len(decrypted)] = decrypted
                    patched += 1
            except Exception:
                pass

    pe.close()
    Path(output_path).write_bytes(bytes(raw))
    return {"patched_strings": patched, "output": output_path}


def main():
    if len(sys.argv) < 2:
        print("Usage: python go_degarble.py <binary> [--json] [--patch output.exe]",
              file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    result = analyze(filepath)

    if not result.get("is_go"):
        print(f"Not a Go binary: {filepath}", file=sys.stderr)
        sys.exit(1)

    # patch mode
    if "--patch" in flags:
        idx = flags.index("--patch")
        if idx + 1 < len(flags):
            output_path = flags[idx + 1]
            patch_result = patch_binary(filepath, output_path, result["strings"])
            result["patch"] = patch_result

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']}")
        print(f"Garble detected: {result['garble_detected']}")
        print(f"Decrypted strings: {result['total_decrypted']}")

        if result["urls"]:
            print(f"\nURLs ({len(result['urls'])}):")
            for s in result["urls"]:
                print(f"  {s['address']}: {s['decrypted']}")

        if result["interesting"]:
            print(f"\nInteresting ({len(result['interesting'])}):")
            for s in result["interesting"]:
                print(f"  {s['address']}: {s['decrypted']}")

        if result["strings"]:
            remaining = [s for s in result["strings"]
                         if s not in result["urls"] and s not in result["interesting"]]
            if remaining:
                print(f"\nOther ({len(remaining)}):")
                for s in remaining[:30]:
                    print(f"  {s['address']}: {s['decrypted'][:80]}")
                if len(remaining) > 30:
                    print(f"  ... and {len(remaining) - 30} more")

        if "patch" in result:
            print(f"\nPatched: {result['patch']['patched_strings']} strings -> {result['patch']['output']}")


if __name__ == "__main__":
    main()
