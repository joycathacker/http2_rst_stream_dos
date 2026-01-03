# ATLANTIS Bug Hunter - Claude Agent SDK Implementation Plan

## Philosophy: Carmack-Style Simplicity

- No class hierarchies. Functions that do one thing.
- Global state is fine when it's the right tool. A dict beats a Manager class.
- Flat is better than nested. No AbstractFactoryFactory nonsense.
- Data flows through pipelines, not message buses.
- If you can do it in 50 lines, don't write 500.

---

## Target: WebKit (Source Available) + Safari (Binary-Only)

**WebKit is open source.** This gives us huge advantages:
- Build with ASAN/MSAN/UBSAN for bug detection
- Compile with coverage instrumentation (libFuzzer, AFL)
- Use source-level static analysis (CodeQL)
- Full debug symbols for crash analysis
- Direct harness integration

For Safari-specific testing (App Store binary), we fall back to binary-only techniques.

### Build Strategy

```bash
# Build WebKit with fuzzing support
Tools/Scripts/build-webkit --release --asan

# Or for libFuzzer integration
cmake -DENABLE_FUZZER=ON -DASAN=ON ...
```

---

## Architecture Overview

```
atlantis/
├── main.py              # Entry point, argument parsing, main loop
├── config.py            # Simple dict-based configuration
├── core.py              # Core loop: schedule → run → collect → decide
├── tools/
│   ├── fuzzer.py        # libFuzzer/AFL integration with coverage
│   ├── webkit.py        # WebKit build, harness management
│   ├── concolic.py      # Symbolic execution (source-aware when possible)
│   ├── grammar.py       # JS/HTML grammar generation
│   ├── static.py        # CodeQL on WebKit source
│   ├── binary.py        # Fallback: Ghidra/Frida for Safari binary
│   └── common.py        # Shared utilities (file ops, process mgmt)
├── agents/
│   ├── analyzer.md      # LLM agent: crash triage with source context
│   └── coordinator.md   # LLM agent: resource allocation decisions
├── harnesses/           # WebKit fuzzing harnesses
│   ├── jsc_harness.cpp  # JavaScriptCore fuzzer
│   ├── dom_harness.cpp  # DOM/HTML parser fuzzer
│   └── css_harness.cpp  # CSS parser fuzzer
└── state.py             # Simple state: dict + JSON persistence
```

---

## Implementation Phases

### Phase 1: Foundation (Core Loop + State)

**File: `main.py`**
```python
#!/usr/bin/env python3
"""ATLANTIS entry point. No magic, just a loop."""

import anyio
from claude_agent_sdk import ClaudeSDKClient
import argparse
from core import run_hunt
from config import load_config

def main():
    parser = argparse.ArgumentParser(description="ATLANTIS Bug Hunter")
    parser.add_argument("target", help="Path to target binary or app bundle")
    parser.add_argument("--config", default="config.json", help="Config file")
    parser.add_argument("--timeout", type=int, default=3600, help="Hunt timeout in seconds")
    parser.add_argument("--corpus", help="Initial input corpus directory")
    parser.add_argument("--resume", help="Resume from saved state file")
    args = parser.parse_args()

    config = load_config(args.config)
    anyio.run(run_hunt, args.target, config, args.timeout, args.corpus, args.resume)

if __name__ == "__main__":
    main()
```

**File: `config.py`**
```python
"""Configuration is just a dict. That's it."""

import json
from pathlib import Path

DEFAULT_CONFIG = {
    "model": "claude-sonnet-4-20250514",
    "fuzzer": {
        "timeout_per_run": 60,
        "max_corpus_size": 10000,
        "use_frida": True,           # Frida for coverage on closed binaries
        "use_qemu": False,           # QEMU mode for AFL (Linux only)
    },
    "concolic": {
        "solver_timeout": 30,
        "max_path_depth": 50,
        "engine": "angr",            # angr works on binaries
    },
    "binary": {
        "disassembler": "ghidra",    # ghidra or ida
        "auto_analyze": True,
    },
    "resource_weights": {
        "fuzzer": 0.5,
        "concolic": 0.2,
        "grammar": 0.15,
        "binary": 0.1,
        "llm": 0.05,
    },
}

def load_config(path: str) -> dict:
    if Path(path).exists():
        with open(path) as f:
            user_config = json.load(f)
        return {**DEFAULT_CONFIG, **user_config}
    return DEFAULT_CONFIG
```

**File: `state.py`**
```python
"""State is a dict. Persistence is JSON. Done."""

import json
from pathlib import Path
from typing import Optional

def new_state(target: str) -> dict:
    return {
        "target": target,
        "crashes": [],              # {input_hash, crash_addr, stack, signal, timestamp}
        "coverage": {},             # {block_addr: hit_count}
        "corpus": [],               # List of input hashes in corpus
        "sinkpoints": [],           # Dangerous functions/gadgets found in binary
        "vulns": [],                # Confirmed vulnerabilities
        "stats": {
            "fuzzer_execs": 0,
            "paths_explored": 0,
            "unique_crashes": 0,
            "time_elapsed": 0,
        }
    }

def save_state(state: dict, path: str = "state.json"):
    with open(path, "w") as f:
        json.dump(state, f, indent=2)

def load_state(path: str) -> Optional[dict]:
    if Path(path).exists():
        with open(path) as f:
            return json.load(f)
    return None
```

**File: `core.py`**
```python
"""The main hunt loop. Simple round-robin with dynamic weighting."""

import asyncio
from claude_agent_sdk import ClaudeSDKClient
from state import new_state, save_state, load_state
from tools.fuzzer import run_fuzzer
from tools.concolic import run_concolic
from tools.grammar import infer_grammar, generate_inputs
from tools.binary import analyze_binary, find_sinkpoints

async def run_hunt(target: str, config: dict, timeout: int, corpus_path: str = None, resume_path: str = None):
    # Resume or start fresh
    if resume_path:
        state = load_state(resume_path) or new_state(target)
    else:
        state = new_state(target)

    client = ClaudeSDKClient(
        model=config["model"],
        tools=[run_fuzzer, run_concolic, analyze_binary,
               infer_grammar, generate_inputs, analyze_crash],
    )

    start_time = asyncio.get_event_loop().time()

    # Initial binary analysis to find sinkpoints
    print("[*] Analyzing binary for sinkpoints...")
    state["sinkpoints"] = await find_sinkpoints(target, config["binary"])
    print(f"[*] Found {len(state['sinkpoints'])} potential sinkpoints")

    # Load initial corpus if provided
    if corpus_path:
        load_corpus(corpus_path, state)

    # Main hunt loop
    while (asyncio.get_event_loop().time() - start_time) < timeout:
        strategy = pick_strategy(state, config)
        print(f"[*] Running strategy: {strategy}")

        if strategy == "fuzzer":
            new_crashes = await run_fuzzer(target, state, config["fuzzer"])
            for crash in new_crashes:
                if not is_dupe_crash(crash, state["crashes"]):
                    state["crashes"].append(crash)
                    state["stats"]["unique_crashes"] += 1

        elif strategy == "concolic":
            new_inputs = await run_concolic(target, state, config["concolic"])
            state["corpus"].extend(new_inputs)

        elif strategy == "grammar":
            if not state.get("grammar"):
                # Infer grammar from corpus samples + binary strings
                state["grammar"] = await infer_grammar(target, state, client)
            new_inputs = generate_inputs(state["grammar"], 50)
            add_to_corpus(new_inputs, state)

        elif strategy == "llm":
            # Analyze unprocessed crashes
            for crash in state["crashes"]:
                if not crash.get("analyzed"):
                    result = await analyze_crash_with_llm(crash, target, client, config)
                    crash["analyzed"] = True
                    crash["analysis"] = result
                    if result.get("exploitable"):
                        state["vulns"].append({**crash, **result})

        save_state(state)
        state["stats"]["time_elapsed"] = asyncio.get_event_loop().time() - start_time

    print(f"\n[+] Hunt complete.")
    print(f"    Unique crashes: {state['stats']['unique_crashes']}")
    print(f"    Confirmed vulns: {len(state['vulns'])}")
    return state

def pick_strategy(state: dict, config: dict) -> str:
    """Weighted random, adjusted by progress."""
    import random
    weights = config["resource_weights"].copy()

    # Boost fuzzer if finding new coverage
    if len(state["coverage"]) > 0 and state["stats"]["fuzzer_execs"] < 50000:
        weights["fuzzer"] *= 1.3

    # Boost concolic if fuzzer coverage stalled
    recent_coverage_growth = estimate_coverage_growth(state)
    if recent_coverage_growth < 0.01:
        weights["concolic"] *= 2.0

    # Boost LLM if unanalyzed crashes piling up
    unanalyzed = sum(1 for c in state["crashes"] if not c.get("analyzed"))
    if unanalyzed > 3:
        weights["llm"] *= 2.0

    total = sum(weights.values())
    r = random.random() * total
    cumulative = 0
    for strategy, weight in weights.items():
        cumulative += weight
        if r <= cumulative:
            return strategy
    return "fuzzer"

def is_dupe_crash(new_crash: dict, existing: list) -> bool:
    """Dedupe by crash address + top 3 stack frames."""
    key = (new_crash["crash_addr"], tuple(new_crash.get("stack", [])[:3]))
    for c in existing:
        existing_key = (c["crash_addr"], tuple(c.get("stack", [])[:3]))
        if key == existing_key:
            return True
    return False

def estimate_coverage_growth(state: dict) -> float:
    """Rough heuristic for coverage growth rate."""
    # Would track coverage over time windows in real impl
    return 0.05  # placeholder

def load_corpus(path: str, state: dict):
    """Load initial corpus from directory."""
    from pathlib import Path
    for f in Path(path).glob("*"):
        if f.is_file():
            state["corpus"].append(f.read_bytes().hex())

def add_to_corpus(inputs: list, state: dict):
    for inp in inputs:
        h = hash_input(inp)
        if h not in state["corpus"]:
            state["corpus"].append(h)

def hash_input(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()[:16]
```

---

### Phase 2: WebKit Source Tools

**File: `tools/webkit.py`**
```python
"""WebKit build and harness management."""

import subprocess
from pathlib import Path

WEBKIT_ROOT = None  # Set via config or auto-detect

def find_webkit_root() -> Path:
    """Find WebKit source directory."""
    candidates = [
        Path.home() / "WebKit",
        Path("/src/WebKit"),
        Path.cwd() / "WebKit",
    ]
    for p in candidates:
        if (p / "Source/JavaScriptCore").exists():
            return p
    return None

def build_webkit(config: dict) -> dict:
    """Build WebKit with fuzzing instrumentation."""
    root = find_webkit_root()
    if not root:
        return {"error": "WebKit source not found"}

    build_type = config.get("build_type", "release")
    sanitizers = config.get("sanitizers", ["asan"])

    # Build command
    cmd = [str(root / "Tools/Scripts/build-webkit")]

    if build_type == "release":
        cmd.append("--release")
    else:
        cmd.append("--debug")

    for san in sanitizers:
        if san == "asan":
            cmd.append("--asan")
        elif san == "msan":
            cmd.append("--msan")
        elif san == "ubsan":
            cmd.append("--ubsan")

    result = subprocess.run(cmd, cwd=root, capture_output=True)

    return {
        "success": result.returncode == 0,
        "build_dir": str(root / f"WebKitBuild/{build_type.title()}"),
        "stderr": result.stderr.decode()[:2000],
    }

def get_jsc_binary(config: dict) -> str:
    """Get path to built JSC binary."""
    root = find_webkit_root()
    if not root:
        return None

    build_type = config.get("build_type", "release")
    jsc = root / f"WebKitBuild/{build_type.title()}/bin/jsc"

    if jsc.exists():
        return str(jsc)
    return None

def create_libfuzzer_harness(target: str, output_dir: Path) -> str:
    """Generate libFuzzer harness for WebKit component."""

    if target == "jsc":
        harness = '''
#include <JavaScriptCore/JavaScript.h>
#include <stdint.h>
#include <stddef.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Create null-terminated string
    char* code = (char*)malloc(size + 1);
    memcpy(code, data, size);
    code[size] = '\\0';

    JSGlobalContextRef ctx = JSGlobalContextCreate(NULL);
    JSStringRef script = JSStringCreateWithUTF8CString(code);

    JSValueRef exception = NULL;
    JSEvaluateScript(ctx, script, NULL, NULL, 0, &exception);

    JSStringRelease(script);
    JSGlobalContextRelease(ctx);
    free(code);

    return 0;
}
'''
    elif target == "html":
        harness = '''
// HTML/DOM parser harness
#include <WebCore/HTMLParser.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    String html = String::fromUTF8(data, size);
    // Parse HTML...
    return 0;
}
'''
    elif target == "css":
        harness = '''
// CSS parser harness
#include <WebCore/CSSParser.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    String css = String::fromUTF8(data, size);
    CSSParser parser;
    parser.parseSheet(css);
    return 0;
}
'''
    else:
        return None

    harness_path = output_dir / f"{target}_harness.cpp"
    harness_path.write_text(harness)
    return str(harness_path)

def compile_harness(harness_path: str, webkit_build: str, output: str) -> bool:
    """Compile a libFuzzer harness against WebKit."""
    cmd = [
        "clang++",
        "-fsanitize=fuzzer,address",
        "-I", f"{webkit_build}/include",
        "-L", f"{webkit_build}/lib",
        "-lJavaScriptCore",
        harness_path,
        "-o", output
    ]
    result = subprocess.run(cmd, capture_output=True)
    return result.returncode == 0
```

**File: `tools/static.py`**
```python
"""Static analysis on WebKit source with CodeQL."""

import subprocess
import json
from pathlib import Path

async def run_codeql_analysis(webkit_root: str, config: dict) -> list:
    """Run CodeQL on WebKit source to find vulnerabilities."""
    findings = []
    db_path = Path(webkit_root) / ".codeql-db"

    # Create database if needed
    if not db_path.exists():
        print("[*] Creating CodeQL database (this takes a while)...")
        subprocess.run([
            "codeql", "database", "create", str(db_path),
            "--language=cpp",
            "--source-root", webkit_root,
            "--overwrite"
        ], check=True, timeout=3600)

    # Security queries to run
    queries = [
        # Memory safety
        ("cpp/ql/src/Security/CWE/CWE-119", "buffer-access"),
        ("cpp/ql/src/Security/CWE/CWE-416", "use-after-free"),
        ("cpp/ql/src/Security/CWE/CWE-787", "out-of-bounds-write"),
        ("cpp/ql/src/Security/CWE/CWE-125", "out-of-bounds-read"),
        # Type confusion (common in JS engines)
        ("cpp/ql/src/Security/CWE/CWE-843", "type-confusion"),
        # Integer issues
        ("cpp/ql/src/Security/CWE/CWE-190", "integer-overflow"),
        ("cpp/ql/src/Security/CWE/CWE-191", "integer-underflow"),
    ]

    for query_path, vuln_type in queries:
        result_file = f"/tmp/codeql_{vuln_type}.sarif"

        result = subprocess.run([
            "codeql", "database", "analyze", str(db_path),
            query_path,
            "--format=sarif-latest",
            "--output", result_file
        ], capture_output=True)

        if Path(result_file).exists():
            sarif = json.loads(Path(result_file).read_text())
            for run in sarif.get("runs", []):
                for finding in run.get("results", []):
                    loc = finding.get("locations", [{}])[0]
                    phys = loc.get("physicalLocation", {})
                    findings.append({
                        "type": vuln_type,
                        "file": phys.get("artifactLocation", {}).get("uri", ""),
                        "line": phys.get("region", {}).get("startLine", 0),
                        "message": finding.get("message", {}).get("text", ""),
                        "severity": finding.get("level", "warning"),
                    })

    return findings

def find_dangerous_patterns(webkit_root: str) -> list:
    """Quick grep-based search for dangerous patterns."""
    patterns = [
        # Type confusion indicators
        (r"static_cast<.*>\(.*->cell\(\)", "potential-type-confusion"),
        (r"jsDynamicCast<", "dynamic-cast-check-needed"),
        # Memory issues
        (r"memcpy\(.*,.*,.*size", "unchecked-memcpy"),
        (r"realloc\(", "realloc-use"),
        # JIT-specific
        (r"emitGetVirtualRegister", "jit-register-access"),
        (r"speculateCell", "jit-speculation"),
    ]

    findings = []
    source_dirs = ["Source/JavaScriptCore", "Source/WebCore", "Source/WTF"]

    for pattern, vuln_type in patterns:
        for src_dir in source_dirs:
            full_path = Path(webkit_root) / src_dir
            if not full_path.exists():
                continue

            result = subprocess.run(
                ["grep", "-rn", "-E", pattern, str(full_path)],
                capture_output=True
            )

            for line in result.stdout.decode().splitlines()[:50]:  # Limit
                if ":" in line:
                    parts = line.split(":", 2)
                    if len(parts) >= 2:
                        findings.append({
                            "type": vuln_type,
                            "file": parts[0],
                            "line": int(parts[1]) if parts[1].isdigit() else 0,
                            "match": parts[2] if len(parts) > 2 else "",
                        })

    return findings
```

**File: `tools/fuzzer.py`** (Updated for source-based fuzzing)
```python
"""Fuzzing with libFuzzer/AFL on instrumented WebKit builds."""

import subprocess
import tempfile
from pathlib import Path
from tools.webkit import get_jsc_binary

async def run_fuzzer(target: str, state: dict, config: dict) -> list:
    """Run fuzzing iteration on WebKit component."""
    crashes = []

    # Prefer source-instrumented binary if available
    jsc = get_jsc_binary(config)
    if jsc and config.get("use_source_build", True):
        crashes = await fuzz_with_libfuzzer(jsc, state, config)
    else:
        # Fall back to binary-only
        crashes = await fuzz_binary_only(target, state, config)

    return crashes

async def fuzz_with_libfuzzer(binary: str, state: dict, config: dict) -> list:
    """Run libFuzzer on ASAN-instrumented binary."""
    crashes = []

    with tempfile.TemporaryDirectory() as workdir:
        workdir = Path(workdir)
        corpus_dir = workdir / "corpus"
        crash_dir = workdir / "crashes"
        corpus_dir.mkdir()
        crash_dir.mkdir()

        # Seed corpus
        seed_corpus(corpus_dir, state)

        # libFuzzer command
        cmd = [
            binary,
            str(corpus_dir),
            f"-artifact_prefix={crash_dir}/",
            f"-max_total_time={config.get('timeout_per_run', 60)}",
            "-print_final_stats=1",
            "-detect_leaks=0",  # Often too noisy
        ]

        # Add dictionary if we have one
        if state.get("grammar", {}).get("tokens"):
            dict_path = workdir / "dict.txt"
            with open(dict_path, "w") as f:
                for token in state["grammar"]["tokens"][:100]:
                    f.write(f'"{token}"\n')
            cmd.append(f"-dict={dict_path}")

        env = {
            "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0",
            "UBSAN_OPTIONS": "print_stacktrace=1",
        }

        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**subprocess.os.environ, **env}
        )

        try:
            stdout, stderr = proc.communicate(timeout=config.get("timeout_per_run", 60) + 10)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()

        # Parse fuzzer output
        stats = parse_libfuzzer_stats(stderr.decode())
        state["stats"]["fuzzer_execs"] += stats.get("execs", 0)

        # Collect crashes (libFuzzer saves to artifact_prefix)
        for crash_file in crash_dir.glob("*"):
            crash_input = crash_file.read_bytes()
            crash_info = analyze_crash(binary, crash_input, stderr.decode())
            crashes.append(crash_info)

        # Update corpus with new coverage
        for new_input in corpus_dir.glob("*"):
            h = hash_input(new_input.read_bytes())
            if h not in state.get("corpus", []):
                state["corpus"].append(h)

    return crashes

def analyze_crash(binary: str, input_bytes: bytes, fuzzer_output: str) -> dict:
    """Analyze a crash with ASAN output."""
    import hashlib
    import re

    crash_info = {
        "input_hash": hashlib.sha256(input_bytes).hexdigest()[:16],
        "input": input_bytes.hex()[:2000],  # Truncate large inputs
    }

    # Parse ASAN output
    asan_match = re.search(
        r'==\d+==ERROR: AddressSanitizer: (\S+)',
        fuzzer_output
    )
    if asan_match:
        crash_info["bug_type"] = asan_match.group(1)

    # Extract crash location
    loc_match = re.search(
        r'#0 0x[0-9a-f]+ in (\S+) (\S+:\d+)',
        fuzzer_output
    )
    if loc_match:
        crash_info["function"] = loc_match.group(1)
        crash_info["location"] = loc_match.group(2)

    # Extract full stack
    stack = []
    for m in re.finditer(r'#(\d+) 0x[0-9a-f]+ in (\S+)', fuzzer_output):
        stack.append({"frame": int(m.group(1)), "function": m.group(2)})
    crash_info["stack"] = stack[:20]

    crash_info["asan_output"] = fuzzer_output[:3000]

    return crash_info

def parse_libfuzzer_stats(output: str) -> dict:
    """Parse libFuzzer statistics."""
    import re
    stats = {}

    execs_match = re.search(r'stat::number_of_executed_units:\s*(\d+)', output)
    if execs_match:
        stats["execs"] = int(execs_match.group(1))

    cov_match = re.search(r'cov:\s*(\d+)', output)
    if cov_match:
        stats["coverage"] = int(cov_match.group(1))

    return stats

def seed_corpus(corpus_dir: Path, state: dict):
    """Seed corpus with existing inputs and JS samples."""
    # From state
    for i, h in enumerate(state.get("corpus", [])[:100]):
        try:
            (corpus_dir / f"seed_{i}").write_bytes(bytes.fromhex(h))
        except:
            pass

    # Default JS seeds if empty
    if not any(corpus_dir.iterdir()):
        js_seeds = [
            b"1+1",
            b"function f() { return 42; }",
            b"var x = [1,2,3]; x[0]",
            b"new Array(100)",
            b"'test'.length",
            b"({a:1, b:2})",
            b"for(var i=0;i<10;i++){}",
        ]
        for i, seed in enumerate(js_seeds):
            (corpus_dir / f"js_seed_{i}").write_bytes(seed)

def hash_input(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()[:16]

# Keep binary-only fallback
async def fuzz_binary_only(target: str, state: dict, config: dict) -> list:
    """Fallback to binary fuzzing (Frida/QEMU)."""
    # ... (previous implementation)
    return []
```

---

### Phase 2b: Binary-Only Tools (Fallback)

**File: `tools/binary.py`**
```python
"""Binary analysis. Ghidra/IDA for disassembly, find dangerous sinks."""

import subprocess
import json
from pathlib import Path

# Dangerous functions to look for in imports/calls
DANGEROUS_SINKS = [
    "memcpy", "memmove", "strcpy", "strncpy", "strcat", "sprintf", "vsprintf",
    "gets", "scanf", "fscanf", "sscanf",
    "malloc", "realloc", "free",  # heap operations
    "system", "popen", "execve", "execl",
    "objc_msgSend",  # ObjC dispatch - many vulns here
]

async def find_sinkpoints(target: str, config: dict) -> list:
    """Find dangerous function calls in binary."""
    sinkpoints = []

    if config.get("disassembler") == "ghidra":
        sinkpoints = await analyze_with_ghidra(target)
    elif config.get("disassembler") == "ida":
        sinkpoints = await analyze_with_ida(target)
    else:
        # Fallback: just parse imports with objdump/nm
        sinkpoints = parse_imports(target)

    return sinkpoints

async def analyze_with_ghidra(target: str) -> list:
    """Run Ghidra headless analysis."""
    sinkpoints = []

    # Ghidra headless script to find xrefs to dangerous functions
    script = """
# Ghidra script: find_sinks.py
from ghidra.program.model.symbol import SymbolType
from ghidra.program.model.listing import Function

dangerous = ["memcpy", "strcpy", "sprintf", "malloc", "free", "objc_msgSend"]
results = []

fm = currentProgram.getFunctionManager()
for func_name in dangerous:
    syms = getSymbols(func_name, None)
    for sym in syms:
        refs = getReferencesTo(sym.getAddress())
        for ref in refs:
            caller = fm.getFunctionContaining(ref.getFromAddress())
            if caller:
                results.append({
                    "sink": func_name,
                    "caller": caller.getName(),
                    "addr": str(ref.getFromAddress()),
                })

import json
print("SINKPOINTS:" + json.dumps(results))
"""

    script_path = Path("/tmp/find_sinks.py")
    script_path.write_text(script)

    result = subprocess.run([
        "analyzeHeadless", "/tmp/ghidra_project", "analysis",
        "-import", target,
        "-postScript", str(script_path),
        "-scriptlog", "/tmp/ghidra_log.txt"
    ], capture_output=True, timeout=300)

    # Parse output
    for line in result.stdout.decode().splitlines():
        if line.startswith("SINKPOINTS:"):
            data = json.loads(line.split(":", 1)[1])
            for sp in data:
                sinkpoints.append({
                    "type": sp["sink"],
                    "caller": sp["caller"],
                    "address": sp["addr"],
                })

    return sinkpoints

async def analyze_with_ida(target: str) -> list:
    """Run IDA in batch mode."""
    # Similar approach with IDA Python script
    return []

def parse_imports(target: str) -> list:
    """Fallback: parse imports with nm/objdump."""
    sinkpoints = []

    result = subprocess.run(["nm", "-u", target], capture_output=True)
    imports = result.stdout.decode().splitlines()

    for line in imports:
        for sink in DANGEROUS_SINKS:
            if sink in line:
                sinkpoints.append({
                    "type": sink,
                    "address": "unknown",
                    "source": "import",
                })

    return sinkpoints

def get_disassembly_context(target: str, address: int, lines: int = 20) -> str:
    """Get disassembly around an address for LLM analysis."""

    # Use objdump or r2 for quick disassembly
    result = subprocess.run([
        "objdump", "-d",
        f"--start-address={address - 0x40}",
        f"--stop-address={address + 0x40}",
        target
    ], capture_output=True)

    return result.stdout.decode()
```

**File: `tools/fuzzer.py`**
```python
"""Binary fuzzing with coverage. Frida-based for closed-source targets."""

import subprocess
import tempfile
import json
from pathlib import Path

async def run_fuzzer(target: str, state: dict, config: dict) -> list:
    """Run one fuzzing iteration. Returns new crashes."""
    crashes = []

    if config.get("use_frida"):
        crashes = await fuzz_with_frida(target, state, config)
    elif config.get("use_qemu"):
        crashes = await fuzz_with_afl_qemu(target, state, config)
    else:
        crashes = await fuzz_basic(target, state, config)

    return crashes

async def fuzz_with_frida(target: str, state: dict, config: dict) -> list:
    """Use Frida for coverage-guided fuzzing on binary."""
    crashes = []

    # Frida script for basic block coverage
    frida_script = """
'use strict';

const coverage = new Set();
const moduleName = Process.enumerateModules()[0].name;

Stalker.follow(Process.getCurrentThreadId(), {
    events: { compile: true },
    onReceive: function(events) {
        const dominated = Stalker.parse(events, { stringify: false, annotate: false });
        for (const [type, from, to] of dominated) {
            if (type === 'block') {
                coverage.add(from.toString(16));
            }
        }
    }
});

rpc.exports = {
    getCoverage: function() {
        return Array.from(coverage);
    }
};
"""

    with tempfile.TemporaryDirectory() as workdir:
        workdir = Path(workdir)
        script_path = workdir / "coverage.js"
        script_path.write_text(frida_script)

        # Get corpus inputs
        corpus = get_corpus_inputs(state)

        for inp in corpus[:100]:  # Limit per iteration
            # Mutate input
            mutated = mutate_input(inp)
            input_path = workdir / "input"
            input_path.write_bytes(mutated)

            # Run target with Frida
            try:
                result = subprocess.run([
                    "frida", "-l", str(script_path),
                    "-f", target, "--",
                    str(input_path)
                ], capture_output=True, timeout=config["timeout_per_run"])

                # Check for crash
                if result.returncode < 0:  # Negative = signal
                    crash = parse_crash(result, mutated, target)
                    crashes.append(crash)

                # Update coverage
                # (Would parse Frida output for coverage data)

            except subprocess.TimeoutExpired:
                pass  # Input caused hang, might be interesting

            state["stats"]["fuzzer_execs"] += 1

    return crashes

async def fuzz_with_afl_qemu(target: str, state: dict, config: dict) -> list:
    """AFL++ in QEMU mode for binary-only fuzzing."""
    crashes = []

    with tempfile.TemporaryDirectory() as workdir:
        workdir = Path(workdir)
        corpus_dir = workdir / "corpus"
        output_dir = workdir / "output"
        corpus_dir.mkdir()
        output_dir.mkdir()

        # Seed corpus
        seed_corpus(corpus_dir, state)

        # Run AFL++ with QEMU
        cmd = [
            "afl-fuzz",
            "-Q",  # QEMU mode
            "-i", str(corpus_dir),
            "-o", str(output_dir),
            "-t", str(config["timeout_per_run"] * 1000),
            "--", target, "@@"
        ]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            proc.wait(timeout=config["timeout_per_run"] * 2)
        except subprocess.TimeoutExpired:
            proc.kill()

        # Collect crashes
        crash_dir = output_dir / "default" / "crashes"
        if crash_dir.exists():
            for crash_file in crash_dir.glob("id*"):
                crash_input = crash_file.read_bytes()
                crash_info = get_crash_info(target, crash_input)
                crashes.append(crash_info)

        state["stats"]["fuzzer_execs"] += get_afl_execs(output_dir)

    return crashes

async def fuzz_basic(target: str, state: dict, config: dict) -> list:
    """Basic mutation fuzzing without coverage (fallback)."""
    crashes = []
    corpus = get_corpus_inputs(state)

    for inp in corpus[:50]:
        for _ in range(20):  # Mutations per input
            mutated = mutate_input(inp)
            crash = try_input(target, mutated, config["timeout_per_run"])
            if crash:
                crashes.append(crash)
            state["stats"]["fuzzer_execs"] += 1

    return crashes

def mutate_input(data: bytes) -> bytes:
    """Simple mutation strategies."""
    import random

    if len(data) == 0:
        return bytes([random.randint(0, 255) for _ in range(random.randint(1, 100))])

    data = bytearray(data)
    strategy = random.choice(["flip", "insert", "delete", "havoc"])

    if strategy == "flip":
        # Flip random bits
        for _ in range(random.randint(1, 5)):
            pos = random.randint(0, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))

    elif strategy == "insert":
        pos = random.randint(0, len(data))
        data.insert(pos, random.randint(0, 255))

    elif strategy == "delete" and len(data) > 1:
        pos = random.randint(0, len(data) - 1)
        del data[pos]

    elif strategy == "havoc":
        # Multiple random operations
        for _ in range(random.randint(1, 10)):
            op = random.choice(["flip", "insert", "delete", "overwrite"])
            if op == "overwrite" and len(data) > 0:
                pos = random.randint(0, len(data) - 1)
                data[pos] = random.randint(0, 255)

    return bytes(data)

def get_corpus_inputs(state: dict) -> list:
    """Get input bytes from corpus."""
    inputs = []
    for h in state.get("corpus", [])[:200]:
        try:
            inputs.append(bytes.fromhex(h))
        except:
            pass
    if not inputs:
        # Default seed
        inputs = [b"", b"\x00", b"A" * 100, b"\xff" * 50]
    return inputs

def seed_corpus(corpus_dir: Path, state: dict):
    for i, h in enumerate(state.get("corpus", [])[:100]):
        try:
            (corpus_dir / f"seed_{i}").write_bytes(bytes.fromhex(h))
        except:
            pass
    if not any(corpus_dir.iterdir()):
        (corpus_dir / "default").write_bytes(b"seed")

def try_input(target: str, data: bytes, timeout: int) -> dict | None:
    """Run target with input, return crash info if crashed."""
    try:
        result = subprocess.run(
            [target], input=data, capture_output=True, timeout=timeout
        )
        if result.returncode < 0:  # Killed by signal
            return parse_crash(result, data, target)
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        pass
    return None

def parse_crash(result, input_bytes: bytes, target: str) -> dict:
    """Parse crash information from a run."""
    import signal
    import hashlib

    sig = -result.returncode
    sig_name = signal.Signals(sig).name if sig in signal._value2member_map_ else f"SIG{sig}"

    # Try to get crash address from stderr (ASAN, crash reporter, etc)
    stderr = result.stderr.decode(errors="replace")
    crash_addr = extract_crash_addr(stderr)
    stack = extract_stack(stderr)

    return {
        "input_hash": hashlib.sha256(input_bytes).hexdigest()[:16],
        "input": input_bytes.hex(),
        "signal": sig_name,
        "crash_addr": crash_addr,
        "stack": stack,
        "stderr": stderr[:2000],  # Truncate
    }

def extract_crash_addr(stderr: str) -> str:
    """Extract crash address from stderr."""
    import re
    # ASAN format
    m = re.search(r'pc\s+0x([0-9a-fA-F]+)', stderr)
    if m:
        return m.group(1)
    # macOS crash format
    m = re.search(r'Thread \d+ Crashed:.*?0x([0-9a-fA-F]+)', stderr, re.DOTALL)
    if m:
        return m.group(1)
    return "unknown"

def extract_stack(stderr: str) -> list:
    """Extract stack frames from stderr."""
    import re
    frames = []
    # Generic frame pattern
    for m in re.finditer(r'#\d+\s+0x([0-9a-fA-F]+)', stderr):
        frames.append(m.group(1))
    # macOS crash format
    if not frames:
        for m in re.finditer(r'\d+\s+\S+\s+0x([0-9a-fA-F]+)', stderr):
            frames.append(m.group(1))
    return frames[:20]

def get_crash_info(target: str, input_bytes: bytes) -> dict:
    """Re-run to get crash details."""
    result = subprocess.run([target], input=input_bytes, capture_output=True, timeout=10)
    return parse_crash(result, input_bytes, target)

def get_afl_execs(output_dir: Path) -> int:
    stats = output_dir / "default" / "fuzzer_stats"
    if stats.exists():
        for line in stats.read_text().splitlines():
            if line.startswith("execs_done"):
                return int(line.split(":")[1].strip())
    return 0
```

**File: `tools/concolic.py`**
```python
"""Concolic execution on binaries using angr."""

import subprocess
from pathlib import Path

async def run_concolic(target: str, state: dict, config: dict) -> list:
    """Run concolic/symbolic execution to find new paths."""
    new_inputs = []

    try:
        import angr
        import claripy
    except ImportError:
        print("[!] angr not installed, skipping concolic")
        return []

    # Get interesting seeds (crashes, high-coverage inputs)
    seeds = get_seeds(state)

    for seed in seeds[:5]:  # Limit per iteration
        try:
            inputs = explore_from_seed(target, seed, config)
            new_inputs.extend(inputs)
            state["stats"]["paths_explored"] += len(inputs)
        except Exception as e:
            print(f"[!] Concolic error: {e}")

    return new_inputs

def explore_from_seed(target: str, seed: bytes, config: dict) -> list:
    """Use angr to explore paths from a seed input."""
    import angr
    import claripy

    new_inputs = []

    # Create angr project
    proj = angr.Project(target, auto_load_libs=False)

    # Create symbolic input
    input_len = max(len(seed), 100)
    sym_input = claripy.BVS("input", input_len * 8)

    # Initial state with symbolic stdin
    state = proj.factory.entry_state(
        stdin=angr.SimFileStream(name='stdin', content=sym_input)
    )

    # Exploration with timeout
    simgr = proj.factory.simulation_manager(state)

    try:
        # Explore for limited steps
        simgr.run(n=config.get("max_path_depth", 50))

        # Extract concrete inputs from found states
        for found_state in simgr.deadended[:10]:
            try:
                concrete = found_state.solver.eval(sym_input, cast_to=bytes)
                new_inputs.append(concrete.hex())
            except:
                pass

    except Exception as e:
        print(f"[!] angr exploration failed: {e}")

    return new_inputs

def get_seeds(state: dict) -> list:
    """Get good starting points for symbolic execution."""
    seeds = []

    # Crashes are interesting starting points
    for crash in state.get("crashes", [])[:3]:
        try:
            seeds.append(bytes.fromhex(crash["input"]))
        except:
            pass

    # Also use corpus inputs
    for h in state.get("corpus", [])[:5]:
        try:
            seeds.append(bytes.fromhex(h))
        except:
            pass

    if not seeds:
        seeds = [b"seed"]

    return seeds
```

**File: `tools/grammar.py`**
```python
"""Grammar inference for structured inputs (no source code)."""

from claude_agent_sdk import ClaudeSDKClient
import random

async def infer_grammar(target: str, state: dict, client: ClaudeSDKClient) -> dict:
    """Infer input grammar from samples and binary strings."""

    # Collect evidence: sample inputs, strings from binary
    samples = get_sample_inputs(state)
    strings = extract_binary_strings(target)

    prompt = f"""Analyze these inputs and binary strings to infer the input format.

Sample inputs (hex):
{format_samples(samples)}

Interesting strings from binary:
{strings[:2000]}

Based on this evidence, what is the likely input format?
Return a JSON grammar with:
- "type": "binary" | "text" | "structured"
- "format": description of format (e.g., "length-prefixed records", "JSON", "PNG")
- "tokens": list of important byte sequences or strings
- "rules": grammar production rules if structured
- "constraints": size limits, magic bytes, etc.

Return ONLY valid JSON."""

    response = await client.send_message(prompt)

    import json
    try:
        return json.loads(extract_json(response))
    except:
        return default_grammar()

def generate_inputs(grammar: dict, count: int = 50) -> list:
    """Generate inputs based on inferred grammar."""
    inputs = []

    fmt_type = grammar.get("type", "binary")

    if fmt_type == "binary":
        inputs = generate_binary_inputs(grammar, count)
    elif fmt_type == "text":
        inputs = generate_text_inputs(grammar, count)
    elif fmt_type == "structured":
        inputs = generate_structured_inputs(grammar, count)

    return [inp.hex() if isinstance(inp, bytes) else inp.encode().hex() for inp in inputs]

def generate_binary_inputs(grammar: dict, count: int) -> list:
    """Generate binary format inputs."""
    inputs = []

    constraints = grammar.get("constraints", {})
    min_size = constraints.get("min_size", 1)
    max_size = constraints.get("max_size", 1000)
    magic = bytes.fromhex(constraints.get("magic", "")) if constraints.get("magic") else b""

    for _ in range(count):
        size = random.randint(min_size, max_size)
        data = magic + bytes(random.randint(0, 255) for _ in range(size - len(magic)))
        inputs.append(data)

    return inputs

def generate_text_inputs(grammar: dict, count: int) -> list:
    """Generate text format inputs."""
    inputs = []
    tokens = grammar.get("tokens", ["test", "foo", "bar", "123"])

    for _ in range(count):
        parts = [random.choice(tokens) for _ in range(random.randint(1, 10))]
        sep = random.choice([" ", "\n", ",", ";", ""])
        inputs.append(sep.join(parts))

    return inputs

def generate_structured_inputs(grammar: dict, count: int) -> list:
    """Generate from grammar rules."""
    inputs = []
    rules = grammar.get("rules", {})
    start = grammar.get("start", "S")

    for _ in range(count):
        try:
            inp = expand_rule(rules, start, depth=0)
            inputs.append(inp)
        except:
            inputs.append("fallback")

    return inputs

def expand_rule(rules: dict, symbol: str, depth: int) -> str:
    if depth > 20:
        return ""
    if symbol not in rules:
        return symbol

    production = random.choice(rules[symbol])
    result = ""
    for item in production:
        if item.startswith("<") and item.endswith(">"):
            result += expand_rule(rules, item[1:-1], depth + 1)
        else:
            result += item
    return result

def get_sample_inputs(state: dict) -> list:
    """Get sample inputs from corpus."""
    samples = []
    for h in state.get("corpus", [])[:10]:
        try:
            samples.append(bytes.fromhex(h))
        except:
            pass
    return samples

def extract_binary_strings(target: str) -> str:
    """Extract strings from binary."""
    import subprocess
    result = subprocess.run(["strings", "-n", "6", target], capture_output=True)
    return result.stdout.decode(errors="replace")

def format_samples(samples: list) -> str:
    lines = []
    for i, s in enumerate(samples[:5]):
        lines.append(f"{i+1}. {s[:100].hex()}{'...' if len(s) > 100 else ''}")
    return "\n".join(lines)

def extract_json(text: str) -> str:
    import re
    match = re.search(r'```json?\s*(.*?)\s*```', text, re.DOTALL)
    if match:
        return match.group(1)
    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        return text[start:end+1]
    return "{}"

def default_grammar() -> dict:
    return {
        "type": "binary",
        "constraints": {"min_size": 1, "max_size": 500},
        "tokens": [],
    }
```

---

### Phase 3: LLM Agents (Markdown)

**File: `.claude/agents/analyzer.md`**
```markdown
---
name: crash-analyzer
description: Analyzes binary crashes to determine root cause and exploitability
model: claude-sonnet-4-20250514
---

You are a binary vulnerability analyst. You work WITHOUT source code.

Given:
- Crash input (hex bytes)
- Signal that killed the process
- Crash address
- Stack trace (addresses)
- Disassembly around crash point
- stderr output (may include ASAN info)

Your job:
1. Determine bug type (buffer overflow, UAF, null deref, type confusion, etc.)
2. Assess exploitability based on crash characteristics
3. Identify if this is a unique bug or variant of known issue
4. Note any interesting artifacts for further investigation

Key indicators:
- SIGSEGV at 0x41414141 = controlled crash, likely exploitable
- SIGSEGV near heap addresses = heap corruption
- SIGABRT from allocator = heap metadata corruption
- Crash in memcpy/memmove = likely buffer overflow
- Crash in objc_msgSend = ObjC type confusion or UAF

Output JSON:
```json
{
  "bug_type": "buffer-overflow|heap-overflow|uaf|type-confusion|null-deref|other",
  "exploitable": true|false,
  "confidence": "high|medium|low",
  "crash_analysis": "what happened at the crash point",
  "root_cause_guess": "likely cause without source",
  "interesting_details": ["any notable observations"],
  "next_steps": ["suggested investigation steps"]
}
```
```

**File: `.claude/agents/coordinator.md`**
```markdown
---
name: hunt-coordinator
description: Decides resource allocation between hunting strategies
model: claude-sonnet-4-20250514
---

You coordinate a binary-only bug hunting campaign.

Given current state:
- Crashes found (count and types)
- Coverage growth rate
- Sinkpoints identified in binary
- Time spent on each strategy

Decide resource allocation:
- fuzzer: mutation-based coverage fuzzing (Frida/QEMU)
- concolic: symbolic execution with angr
- grammar: structured input generation
- binary: static analysis of binary
- llm: crash analysis and triage

Consider:
- If coverage growing, keep fuzzing
- If coverage stalled, try concolic
- If many crashes, prioritize LLM analysis
- If crashes cluster at same location, deprioritize fuzzer

Output JSON:
```json
{
  "weights": {
    "fuzzer": 0.5,
    "concolic": 0.2,
    "grammar": 0.15,
    "binary": 0.1,
    "llm": 0.05
  },
  "reasoning": "brief explanation"
}
```
```

---

### Phase 4: LLM Integration

**File: `tools/llm.py`**
```python
"""LLM-powered crash analysis for binary targets."""

from claude_agent_sdk import ClaudeSDKClient
from tools.binary import get_disassembly_context

async def analyze_crash_with_llm(crash: dict, target: str, client: ClaudeSDKClient, config: dict) -> dict:
    """Use LLM to analyze a binary crash."""

    # Get disassembly around crash
    try:
        crash_addr = int(crash.get("crash_addr", "0"), 16)
        disasm = get_disassembly_context(target, crash_addr)
    except:
        disasm = "Could not get disassembly"

    prompt = f"""Analyze this binary crash:

Input (hex, first 200 bytes): {crash.get('input', '')[:400]}
Signal: {crash.get('signal', 'unknown')}
Crash address: 0x{crash.get('crash_addr', 'unknown')}
Stack trace: {crash.get('stack', [])}

stderr:
{crash.get('stderr', '')[:1500]}

Disassembly around crash:
{disasm[:2000]}

Determine:
1. Bug type (overflow, UAF, null deref, type confusion, etc.)
2. Exploitability assessment
3. Any interesting patterns in the crash

Return JSON only with: bug_type, exploitable (bool), confidence, crash_analysis, root_cause_guess"""

    response = await client.send_message(prompt)
    return parse_analysis(response)

def parse_analysis(text: str) -> dict:
    import json
    import re

    match = re.search(r'```json?\s*(.*?)\s*```', text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except:
            pass

    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end+1])
        except:
            pass

    return {
        "bug_type": "unknown",
        "exploitable": False,
        "confidence": "low",
        "crash_analysis": "Could not parse LLM response",
    }
```

---

### Phase 5: LLM Integration (Source-Aware)

**File: `tools/llm.py`**
```python
"""LLM-powered crash analysis with source context."""

from claude_agent_sdk import ClaudeSDKClient
from tools.webkit import find_webkit_root
from pathlib import Path

async def analyze_crash_with_llm(crash: dict, target: str, client: ClaudeSDKClient, config: dict) -> dict:
    """Analyze crash with full source context when available."""

    # Get source context if we have WebKit
    source_context = ""
    webkit_root = find_webkit_root()

    if webkit_root and crash.get("location"):
        source_context = get_source_context(webkit_root, crash["location"])

    prompt = f"""Analyze this WebKit/JSC crash:

**Crash Info:**
Bug type: {crash.get('bug_type', 'unknown')}
Function: {crash.get('function', 'unknown')}
Location: {crash.get('location', 'unknown')}

**Stack trace:**
{format_stack(crash.get('stack', []))}

**ASAN output:**
{crash.get('asan_output', '')[:2000]}

**Source context:**
{source_context[:3000] if source_context else 'Source not available'}

**Input (first 100 bytes hex):**
{crash.get('input', '')[:200]}

Analyze:
1. Root cause - what triggered this bug?
2. Bug class - buffer overflow, UAF, type confusion, etc.
3. Exploitability - can this be weaponized?
4. Similar bugs - does this resemble known vulnerability patterns in WebKit?

Return JSON: {{
  "bug_type": "...",
  "root_cause": "...",
  "exploitable": true/false,
  "confidence": "high/medium/low",
  "similar_vulns": ["CVE-XXXX-XXXX if similar"],
  "next_steps": ["investigation suggestions"]
}}"""

    response = await client.send_message(prompt)
    return parse_analysis(response)

def get_source_context(webkit_root: Path, location: str, context: int = 30) -> str:
    """Get source code around a crash location."""
    if ":" not in location:
        return ""

    # Parse file:line format
    file_path, line_str = location.rsplit(":", 1)
    try:
        line = int(line_str)
    except:
        return ""

    # Find the file in WebKit
    full_path = webkit_root / file_path
    if not full_path.exists():
        # Try searching
        matches = list(webkit_root.glob(f"**/{Path(file_path).name}"))
        if matches:
            full_path = matches[0]
        else:
            return f"Could not find {file_path}"

    try:
        lines = full_path.read_text().splitlines()
        start = max(0, line - context)
        end = min(len(lines), line + context)

        result = []
        for i in range(start, end):
            marker = ">>> " if i == line - 1 else "    "
            result.append(f"{marker}{i+1:4d}: {lines[i]}")
        return "\n".join(result)
    except:
        return ""

def format_stack(stack: list) -> str:
    lines = []
    for frame in stack[:15]:
        lines.append(f"  #{frame.get('frame', '?')} {frame.get('function', 'unknown')}")
    return "\n".join(lines)

def parse_analysis(text: str) -> dict:
    import json
    import re

    match = re.search(r'```json?\s*(.*?)\s*```', text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except:
            pass

    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end+1])
        except:
            pass

    return {
        "bug_type": "unknown",
        "exploitable": False,
        "confidence": "low",
        "root_cause": "Could not parse response",
    }
```

---

## Key Design Decisions

### Source-First, Binary Fallback

1. **Use WebKit source** - Build with ASAN/coverage, use CodeQL for static analysis, get full symbols.

2. **Binary fallback** - For Safari App Store binary testing, fall back to Frida/Ghidra.

3. **Crash analysis with context** - LLM sees actual source code at crash site, not just disassembly.

4. **Grammar for JS** - JavaScript grammar for JSC fuzzing, can be extended for HTML/CSS.

### WebKit Focus Areas

1. **JavaScriptCore (JSC)** - The JS engine, historically rich with JIT bugs:
   - DFG/FTL compiler bugs
   - Type confusion in runtime
   - Garbage collector issues

2. **WebCore** - DOM, CSS, layout:
   - Parser bugs (HTML, CSS, SVG)
   - Use-after-free in DOM
   - Memory corruption in layout

3. **WTF** - Low-level utilities, less frequent but possible

---

## Implementation Order

1. [ ] Set up project structure, requirements.txt
2. [ ] Implement config.py and state.py
3. [ ] Implement tools/webkit.py (build management, harness generation)
4. [ ] Implement tools/static.py (CodeQL on WebKit source)
5. [ ] Implement tools/fuzzer.py (libFuzzer with ASAN)
6. [ ] Implement tools/grammar.py (JavaScript grammar)
7. [ ] Implement core.py main loop
8. [ ] Create agent markdown files
9. [ ] Implement tools/llm.py (source-aware crash analysis)
10. [ ] Implement tools/concolic.py (angr as backup)
11. [ ] Implement tools/binary.py (Ghidra/Frida fallback)
12. [ ] Build WebKit with ASAN, test with JSC

---

## Dependencies

```
# requirements.txt
claude-agent-sdk>=0.1.0
anyio>=4.0.0
```

For concolic/binary fallback (optional):
```
angr>=9.2.0
frida>=16.0.0
```

External tools:
- **WebKit source** - `git clone https://github.com/WebKit/WebKit.git`
- **CodeQL CLI** - for static analysis
- **clang/clang++** - with sanitizer support
- Ghidra (optional, for binary fallback)

---

## Usage

```bash
# Clone WebKit first
git clone https://github.com/WebKit/WebKit.git ~/WebKit

# Build WebKit with ASAN
cd ~/WebKit && Tools/Scripts/build-webkit --release --asan

# Run ATLANTIS on JSC
python atlantis/main.py jsc --timeout 7200

# With custom JS corpus
python atlantis/main.py jsc --corpus ./js_corpus --timeout 3600

# Target HTML parser instead
python atlantis/main.py html --webkit-root ~/WebKit

# Resume from saved state
python atlantis/main.py jsc --resume state.json
```

---

## Quick Start Example

```python
# Minimal example: fuzz JSC for 1 hour
import anyio
from atlantis.core import run_hunt
from atlantis.config import load_config

async def main():
    config = load_config("config.json")
    config["fuzzer"]["timeout_per_run"] = 60

    state = await run_hunt(
        target="jsc",
        config=config,
        timeout=3600,
    )

    print(f"Found {len(state['crashes'])} crashes")
    print(f"Confirmed vulns: {len(state['vulns'])}")

anyio.run(main)
```
