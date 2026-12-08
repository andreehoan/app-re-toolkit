"""Binary RE Toolkit — unified CLI, designed to be driven by LLM agents such as Claude Code.

Algorithms extracted from Rizin (xref engine, entropy, call graph) and
Ghidra (function boundary detection, P-code concepts). Rewritten as
lightweight Python modules with JSON output for LLM consumption.

Usage:
    python analyze.py <command> <target> [options]

Commands:
    pe          Parse PE headers, sections, imports, exports
    entropy     Detect packed/encrypted sections via Shannon entropy
    functions   Find function boundaries (call targets + prologue patterns)
    xref        Find string cross-references (WHERE strings are used in code)
    callgraph   Build function call graph (caller -> callee edges)
    go          Go binary analysis (gopclntab, Garble detection)
    wasm        WASM module analysis (sections, functions, imports, exports)
    upx         Detect and unpack UPX-compressed binaries (pure Python)
    pyarmor     Detect and unpack PyArmor 8-9.x protected .pyc files
    degarble    Deobfuscate Garble-encrypted strings in Go binaries
    goresolve   CFG-based function signature matching for Go binaries
    dotnet      .NET obfuscation detection + string decryption
    java        Java obfuscation detection + string decryption
    diff        Compare two versions of same binary (strings, imports, exports)
    full        Run all applicable analyses on a binary (auto-unpacks UPX)

Options:
    --json              Output as JSON (default for LLM consumption)
    --filter PATTERN    Filter strings by regex pattern (xref command)
    --min-length N      Minimum string length (xref command, default 6)
    --root 0xADDR       Start call graph from specific function
    --depth N           Call graph traversal depth
    --limit N           Limit output entries
    --imports-only      Show only imports (pe command)
    --exports-only      Show only exports (pe command)
    --strings           Show strings only (wasm/go commands)

Examples:
    python analyze.py pe app.exe --json
    python analyze.py entropy app.exe
    python analyze.py xref app.exe --filter "password|token|api" --json
    python analyze.py functions app.exe --json
    python analyze.py callgraph app.exe --root 0x140001000 --depth 3
    python analyze.py go bot.exe --json
    python analyze.py wasm module.wasm --json
    python analyze.py full app.exe --json
"""

import sys
import json
import time


def run_pe(args):
    from pe_analyze import analyze
    filepath = args[0]
    return analyze(filepath)


def run_entropy(args):
    from entropy import analyze
    return analyze(args[0])


def run_functions(args):
    from func_finder import analyze
    limit = 0
    if "--limit" in args:
        idx = args.index("--limit")
        limit = int(args[idx + 1])
    return analyze(args[0], limit=limit)


def run_xref(args):
    from string_xref import analyze
    filepath = args[0]
    filter_pattern = None
    min_length = 6
    if "--filter" in args:
        idx = args.index("--filter")
        filter_pattern = args[idx + 1]
    if "--min-length" in args:
        idx = args.index("--min-length")
        min_length = int(args[idx + 1])
    return analyze(filepath, min_length=min_length, filter_pattern=filter_pattern)


def run_callgraph(args):
    from call_graph import analyze
    filepath = args[0]
    root = None
    depth = 0
    if "--root" in args:
        idx = args.index("--root")
        root = int(args[idx + 1], 16)
    if "--depth" in args:
        idx = args.index("--depth")
        depth = int(args[idx + 1])
    return analyze(filepath, root=root, depth=depth)


def run_go(args):
    from go_analyze import analyze
    return analyze(args[0])


def run_wasm(args):
    from wasm_analyze import analyze
    return analyze(args[0])


def run_pyarmor(args):
    from pyarmor_unpack import detect_pyarmor, unpack_directory, decrypt_pyc
    from pathlib import Path
    target = args[0]
    if "--detect" in args:
        return detect_pyarmor(target)
    if Path(target).is_file():
        return decrypt_pyc(target)
    return unpack_directory(target)


def run_degarble(args):
    from go_degarble import analyze
    return analyze(args[0])


def run_goresolve(args):
    if "--compare" in args:
        from go_resolver import compare_binaries
        idx = args.index("--compare")
        return compare_binaries(args[0], args[idx + 1])
    if "--types" in args:
        from go_resolver import extract_types
        return extract_types(args[0])
    from go_resolver import extract_signatures
    return extract_signatures(args[0])


def run_dotnet(args):
    from dotnet_deob import analyze
    return analyze(args[0],
                   detect_only="--detect" in args,
                   strings_only="--strings" in args)


def run_java(args):
    from java_deob import analyze
    return analyze(args[0],
                   detect_only="--detect" in args,
                   strings_only="--strings" in args)


def run_diff(args):
    from binary_diff import analyze
    if len(args) < 2:
        return {"error": "Usage: diff <current> <previous>"}
    return analyze(args[0], args[1])


def run_upx(args):
    filepath = args[0]
    from upx_unpack import detect_upx, unpack
    from pathlib import Path
    raw = Path(filepath).read_bytes()
    info = detect_upx(raw)
    if "--check" in args:
        return info
    if not info["is_upx"]:
        return {"success": False, "error": "Not UPX-packed", "file": filepath}
    output_path = None
    for arg in args[1:]:
        if not arg.startswith("--"):
            output_path = arg
            break
    return unpack(filepath, output_path)


def run_full(args):
    """Run all applicable analyses and merge results."""
    filepath = args[0]
    results = {"file": filepath, "analyses": {}}

    # detect file type
    with open(filepath, "rb") as f:
        magic = f.read(8)

    is_wasm = magic[:4] == b"\x00asm"
    is_pe = magic[:2] == b"MZ"

    if is_wasm:
        from wasm_analyze import analyze as wasm_analyze
        t = time.time()
        results["analyses"]["wasm"] = wasm_analyze(filepath)
        results["analyses"]["wasm"]["_duration_ms"] = int((time.time() - t) * 1000)
        return results

    if not is_pe:
        return {"file": filepath, "error": "Unknown file format (not PE or WASM)"}

    # UPX check — auto-unpack before analysis
    from pathlib import Path
    from upx_unpack import detect_upx, unpack
    upx_info = detect_upx(Path(filepath).read_bytes())
    if upx_info["is_upx"]:
        upx_result = unpack(filepath)
        results["analyses"]["upx"] = upx_result
        if upx_result["success"]:
            filepath = upx_result["output"]  # analyze unpacked version
            results["_note"] = f"Auto-unpacked UPX. Analyzing: {filepath}"

    # PE analyses
    from entropy import analyze as entropy_analyze
    from pe_analyze import analyze as pe_analyze

    t = time.time()
    pe_result = pe_analyze(filepath)
    results["analyses"]["pe"] = pe_result
    results["analyses"]["pe"]["_duration_ms"] = int((time.time() - t) * 1000)

    t = time.time()
    results["analyses"]["entropy"] = entropy_analyze(filepath)
    results["analyses"]["entropy"]["_duration_ms"] = int((time.time() - t) * 1000)

    # check if Go
    if pe_result["framework"]["go"]:
        from go_analyze import analyze as go_analyze
        t = time.time()
        results["analyses"]["go"] = go_analyze(filepath)
        results["analyses"]["go"]["_duration_ms"] = int((time.time() - t) * 1000)

    # function detection
    from func_finder import analyze as func_analyze
    t = time.time()
    results["analyses"]["functions"] = func_analyze(filepath)
    results["analyses"]["functions"]["_duration_ms"] = int((time.time() - t) * 1000)

    # string xrefs (filtered for interesting patterns by default in full mode)
    from string_xref import analyze as xref_analyze
    t = time.time()
    results["analyses"]["xref"] = xref_analyze(
        filepath, min_length=8,
        filter_pattern="http|https|api|token|key|password|secret|auth|proxy|captcha|webhook|endpoint|socket"
    )
    results["analyses"]["xref"]["_duration_ms"] = int((time.time() - t) * 1000)

    # call graph (summary only in full mode)
    from call_graph import analyze as cg_analyze
    t = time.time()
    cg = cg_analyze(filepath)
    # strip full graph from full mode (too large), keep summary
    results["analyses"]["callgraph"] = {
        "function_count": cg["function_count"],
        "edge_count": cg["edge_count"],
        "hottest_targets": cg["hottest_targets"],
        "root_functions": cg["root_functions"],
        "leaf_functions": cg["leaf_functions"],
        "_duration_ms": int((time.time() - t) * 1000),
    }

    return results


COMMANDS = {
    "pe": run_pe,
    "entropy": run_entropy,
    "functions": run_functions,
    "xref": run_xref,
    "callgraph": run_callgraph,
    "go": run_go,
    "wasm": run_wasm,
    "upx": run_upx,
    "pyarmor": run_pyarmor,
    "degarble": run_degarble,
    "goresolve": run_goresolve,
    "dotnet": run_dotnet,
    "java": run_java,
    "diff": run_diff,
    "full": run_full,
}


def main():
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(1)

    command = sys.argv[1]
    if command not in COMMANDS:
        print(f"Unknown command: {command}", file=sys.stderr)
        print(f"Available: {', '.join(COMMANDS.keys())}", file=sys.stderr)
        sys.exit(1)

    args = sys.argv[2:]
    as_json = "--json" in args

    # add script directory to path so module imports work
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

    try:
        result = COMMANDS[command](args)
    except FileNotFoundError:
        print(f"File not found: {args[0]}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        if as_json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        # delegate to module's own pretty-printer by running it directly
        # for analyze.py, default to JSON since it's the unified entry
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
