"""Call graph extractor — build function call graph from binary.

Implements Rizin's call graph algorithm:
1. Find functions (via call targets + exports + prologues)
2. For each function, find all CALL instructions
3. Record caller -> callee edges
4. Output as JSON adjacency list

Usage:
    python call_graph.py <binary>
    python call_graph.py <binary> --json
    python call_graph.py <binary> --root 0x140001000
    python call_graph.py <binary> --depth 3
"""

import sys
import json

import pefile
import capstone


def find_functions(pe: pefile.PE) -> dict[int, str]:
    """Quick function discovery via exports + call targets."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = True

    functions = {}

    # exports
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                addr = image_base + exp.address
                name = exp.name.decode("utf-8", errors="replace") if exp.name else f"ordinal_{exp.ordinal}"
                functions[addr] = name

    # entry point
    entry = image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if entry not in functions:
        functions[entry] = "_entry"

    # call targets from disassembly
    for section in pe.sections:
        if not (section.Characteristics & 0x20000000):
            continue
        data = section.get_data()
        va = image_base + section.VirtualAddress
        for insn in md.disasm(data, va):
            if insn.mnemonic == "call" and insn.operands:
                op = insn.operands[0]
                if op.type == capstone.x86.X86_OP_IMM:
                    target = op.imm
                    if target not in functions:
                        functions[target] = None

    return functions


def build_call_graph(pe: pefile.PE, functions: dict[int, str]) -> dict:
    """For each function, find its outgoing CALL edges."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = True

    # sort function addresses for boundary detection
    sorted_addrs = sorted(functions.keys())
    func_boundaries = {}
    for i, addr in enumerate(sorted_addrs):
        next_addr = sorted_addrs[i + 1] if i + 1 < len(sorted_addrs) else addr + 0x10000
        func_boundaries[addr] = (addr, min(next_addr, addr + 0x10000))

    # import thunks for labeling
    import_names = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace")
            for imp in entry.imports:
                if imp.address:
                    name = imp.name.decode("utf-8", errors="replace") if imp.name else f"ordinal_{imp.ordinal}"
                    import_names[imp.address] = f"{dll}!{name}"

    # build section data map
    section_data = {}
    for section in pe.sections:
        if section.Characteristics & 0x20000000:
            va = image_base + section.VirtualAddress
            section_data[va] = (section.get_data(), section.SizeOfRawData)

    graph = {}  # {func_addr: {"name": str, "calls": [{target, name, count}], "called_by": []}}
    edge_count = 0

    for func_addr in sorted_addrs:
        start, end = func_boundaries[func_addr]
        name = functions.get(func_addr) or import_names.get(func_addr) or f"sub_{func_addr:x}"

        # find which section contains this function
        func_data = None
        func_offset = 0
        for sec_va, (sec_data, sec_size) in section_data.items():
            if sec_va <= start < sec_va + sec_size:
                offset = start - sec_va
                length = min(end - start, sec_size - offset)
                if length > 0:
                    func_data = sec_data[offset:offset + length]
                    func_offset = start
                break

        if func_data is None:
            graph[func_addr] = {"name": name, "address": hex(func_addr), "calls": [], "indirect_calls": 0}
            continue

        calls = {}
        indirect_count = 0

        for insn in md.disasm(func_data, func_offset):
            if insn.mnemonic == "call" and insn.operands:
                op = insn.operands[0]
                if op.type == capstone.x86.X86_OP_IMM:
                    target = op.imm
                    if target in calls:
                        calls[target] += 1
                    else:
                        calls[target] = 1
                    edge_count += 1
                else:
                    indirect_count += 1

            # stop at return
            if insn.mnemonic in ("ret", "retn"):
                break

        call_list = []
        for target, count in sorted(calls.items()):
            target_name = (functions.get(target) or import_names.get(target)
                           or f"sub_{target:x}")
            call_list.append({
                "target": hex(target),
                "name": target_name,
                "count": count,
            })

        graph[func_addr] = {
            "name": name,
            "address": hex(func_addr),
            "calls": call_list,
            "indirect_calls": indirect_count,
        }

    # build called_by (reverse edges)
    for func_addr, info in graph.items():
        for call in info["calls"]:
            target_addr = int(call["target"], 16)
            if target_addr in graph:
                if "called_by" not in graph[target_addr]:
                    graph[target_addr]["called_by"] = []
                graph[target_addr]["called_by"].append({
                    "from": hex(func_addr),
                    "name": info["name"],
                })

    return graph, edge_count


def get_subgraph(graph: dict, root: int, depth: int) -> dict:
    """Extract a subgraph starting from root, up to depth levels."""
    visited = set()
    queue = [(root, 0)]
    subgraph = {}

    while queue:
        addr, d = queue.pop(0)
        if addr in visited or d > depth:
            continue
        visited.add(addr)

        if addr in graph:
            subgraph[addr] = graph[addr]
            for call in graph[addr]["calls"]:
                target = int(call["target"], 16)
                if target not in visited:
                    queue.append((target, d + 1))

    return subgraph


def analyze(filepath: str, root: int | None = None, depth: int = 0) -> dict:
    pe = pefile.PE(filepath)
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B

    functions = find_functions(pe)
    graph, edge_count = build_call_graph(pe, functions)

    if root is not None and root in graph:
        graph = get_subgraph(graph, root, depth or 3)

    # find hot functions (most called)
    call_counts = {}
    for addr, info in graph.items():
        for call in info.get("calls", []):
            target = call["target"]
            call_counts[target] = call_counts.get(target, 0) + call["count"]

    hottest = sorted(call_counts.items(), key=lambda x: x[1], reverse=True)[:20]

    # find leaf functions (no outgoing calls)
    leaves = [hex(a) for a, info in graph.items()
              if not info.get("calls") and not info["name"].startswith("sub_")]

    # find root functions (no incoming calls)
    called_addrs = set()
    for info in graph.values():
        for call in info.get("calls", []):
            called_addrs.add(int(call["target"], 16))
    roots = [hex(a) for a in graph.keys() if a not in called_addrs and graph[a].get("calls")]

    pe.close()

    # convert graph keys to hex strings for JSON
    output_graph = {}
    for addr, info in graph.items():
        output_graph[hex(addr)] = info

    return {
        "file": filepath,
        "architecture": "x86_64" if is_64 else "x86",
        "function_count": len(graph),
        "edge_count": edge_count,
        "hottest_targets": [{"address": addr, "call_count": count,
                             "name": graph[int(addr, 16)]["name"] if int(addr, 16) in graph else addr}
                            for addr, count in hottest],
        "leaf_functions": leaves[:20],
        "root_functions": roots[:20],
        "graph": output_graph,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: python call_graph.py <binary> [--json] [--root 0xADDR] [--depth N]",
              file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]
    flags = sys.argv[2:]
    as_json = "--json" in flags

    root = None
    if "--root" in flags:
        idx = flags.index("--root")
        if idx + 1 < len(flags):
            root = int(flags[idx + 1], 16)

    depth = 0
    if "--depth" in flags:
        idx = flags.index("--depth")
        if idx + 1 < len(flags):
            depth = int(flags[idx + 1])

    result = analyze(filepath, root=root, depth=depth)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"File: {result['file']} ({result['architecture']})")
        print(f"Functions: {result['function_count']}  Edges: {result['edge_count']}")

        if result["hottest_targets"]:
            print(f"\nMost called functions:")
            for h in result["hottest_targets"][:15]:
                print(f"  {h['address']}  {h['name']:40s}  called {h['call_count']}x")

        if result["root_functions"]:
            print(f"\nRoot functions (not called by others): {len(result['root_functions'])}")
            for r in result["root_functions"][:10]:
                name = result["graph"][r]["name"] if r in result["graph"] else r
                print(f"  {r}  {name}")

        if result["leaf_functions"]:
            print(f"\nLeaf functions (call nothing): {len(result['leaf_functions'])}")
            for l in result["leaf_functions"][:10]:
                name = result["graph"][l]["name"] if l in result["graph"] else l
                print(f"  {l}  {name}")


if __name__ == "__main__":
    main()
