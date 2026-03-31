"""Entropy analysis — detect packed/encrypted sections in PE binaries.

Implements Shannon entropy per-section, same algorithm as Rizin's rz-hash.
Sections >7.0 are likely packed/encrypted. Normal .text is 5.5-6.5.

Usage:
    python entropy.py <binary>
    python entropy.py <binary> --json
"""

import math
import sys
import json
from collections import Counter
from pathlib import Path

import pefile


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def classify(entropy: float) -> str:
    if entropy > 7.5:
        return "packed/encrypted"
    if entropy > 7.0:
        return "suspicious"
    if entropy > 6.5:
        return "high (compiled code)"
    if entropy > 4.0:
        return "normal"
    if entropy > 1.0:
        return "low (sparse data)"
    return "near-empty"


def analyze(filepath: str) -> dict:
    pe = pefile.PE(filepath, fast_load=True)
    pe.parse_data_directories()

    overall_entropy = shannon_entropy(Path(filepath).read_bytes())
    sections = []

    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        data = section.get_data()
        ent = shannon_entropy(data)
        sections.append({
            "name": name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "entropy": round(ent, 3),
            "classification": classify(ent),
            "executable": bool(section.Characteristics & 0x20000000),
            "writable": bool(section.Characteristics & 0x80000000),
        })

    packed_indicators = []
    if overall_entropy > 7.0:
        packed_indicators.append("overall entropy >7.0")
    if len(pe.sections) <= 2 and any(s["entropy"] > 7.0 for s in sections):
        packed_indicators.append("few sections with high entropy")
    text_sections = [s for s in sections if s["executable"]]
    if text_sections and all(s["entropy"] > 7.0 for s in text_sections):
        packed_indicators.append("all executable sections have entropy >7.0")

    pe.close()
    return {
        "file": filepath,
        "overall_entropy": round(overall_entropy, 3),
        "overall_classification": classify(overall_entropy),
        "packed_indicators": packed_indicators,
        "likely_packed": len(packed_indicators) > 0,
        "sections": sections,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python entropy.py <binary> [--json]", file=sys.stderr)
        sys.exit(1)

    result = analyze(sys.argv[1])
    as_json = "--json" in sys.argv

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']}")
        print(f"Overall: {result['overall_entropy']} ({result['overall_classification']})")
        if result["likely_packed"]:
            print(f"PACKED: {', '.join(result['packed_indicators'])}")
        print()
        for s in result["sections"]:
            flag = " <<<" if s["entropy"] > 7.0 else ""
            perms = ("X" if s["executable"] else "-") + ("W" if s["writable"] else "-")
            print(f"  {s['name']:12s} {perms}  entropy={s['entropy']:.3f}  "
                  f"size={s['raw_size']:>10,}  {s['classification']}{flag}")


if __name__ == "__main__":
    main()
