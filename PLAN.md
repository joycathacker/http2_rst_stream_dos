# ATLANTIS Bug Hunter - Claude Agent SDK Implementation Plan

## Philosophy: Carmack-Style Simplicity

- No class hierarchies. Functions that do one thing.
- Global state is fine when it's the right tool. A dict beats a Manager class.
- Flat is better than nested. No AbstractFactoryFactory nonsense.
- Data flows through pipelines, not message buses.
- If you can do it in 50 lines, don't write 500.

---

## Architecture Overview

```
atlantis/
├── main.py              # Entry point, argument parsing, main loop
├── config.py            # Simple dict-based configuration
├── core.py              # Core loop: schedule → run → collect → decide
├── tools/
│   ├── fuzzer.py        # AFL/libFuzzer wrapper tool
│   ├── concolic.py      # Symbolic execution + Z3 constraint solving
│   ├── grammar.py       # Grammar inference and generation
│   ├── static.py        # CodeQL/Joern/SVF integration
│   └── common.py        # Shared utilities (file ops, process mgmt)
├── agents/
│   ├── analyzer.md      # LLM agent: taint analysis, vuln detection
│   ├── patcher.md       # LLM agent: generate patches
│   └── coordinator.md   # LLM agent: resource allocation decisions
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
    parser.add_argument("target", help="Path to target binary/source")
    parser.add_argument("--config", default="config.json", help="Config file")
    parser.add_argument("--timeout", type=int, default=3600, help="Hunt timeout in seconds")
    args = parser.parse_args()

    config = load_config(args.config)
    anyio.run(run_hunt, args.target, config, args.timeout)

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
    },
    "concolic": {
        "solver_timeout": 30,
        "max_path_depth": 50,
    },
    "static": {
        "tools": ["codeql", "joern"],  # which static analyzers to use
    },
    "resource_weights": {
        "fuzzer": 0.4,
        "concolic": 0.2,
        "grammar": 0.15,
        "static": 0.15,
        "llm": 0.1,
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
from dataclasses import dataclass, asdict
from typing import Optional

# State is just a dict with known keys
def new_state(target: str) -> dict:
    return {
        "target": target,
        "crashes": [],           # List of {input, crash_loc, stack_trace}
        "coverage": set(),       # Set of (file, line) tuples
        "constraints": [],       # Collected path constraints
        "grammar": None,         # Inferred input grammar
        "vulns": [],             # Confirmed vulnerabilities
        "patches": [],           # Generated patches
        "stats": {
            "fuzzer_execs": 0,
            "paths_explored": 0,
            "time_elapsed": 0,
        }
    }

def save_state(state: dict, path: str = "state.json"):
    # Convert sets to lists for JSON
    s = state.copy()
    s["coverage"] = list(s["coverage"])
    with open(path, "w") as f:
        json.dump(s, f, indent=2)

def load_state(path: str = "state.json") -> Optional[dict]:
    if Path(path).exists():
        with open(path) as f:
            s = json.load(f)
        s["coverage"] = set(tuple(x) for x in s["coverage"])
        return s
    return None
```

**File: `core.py`**
```python
"""The main hunt loop. Simple round-robin with dynamic weighting."""

import asyncio
from claude_agent_sdk import ClaudeSDKClient
from state import new_state, save_state
from tools.fuzzer import run_fuzzer
from tools.concolic import run_concolic
from tools.grammar import infer_grammar, generate_inputs
from tools.static import run_static_analysis

async def run_hunt(target: str, config: dict, timeout: int):
    state = new_state(target)
    client = ClaudeSDKClient(
        model=config["model"],
        tools=[run_fuzzer, run_concolic, run_static_analysis,
               infer_grammar, generate_inputs, analyze_crash, generate_patch],
    )

    start_time = asyncio.get_event_loop().time()

    # Initial static analysis to find sinkpoints
    print("[*] Running initial static analysis...")
    sinkpoints = await run_static_pass(target, config, state)
    state["sinkpoints"] = sinkpoints

    # Main hunt loop
    while (asyncio.get_event_loop().time() - start_time) < timeout:
        # Pick strategy based on weights (adjusted by progress)
        strategy = pick_strategy(state, config)
        print(f"[*] Running strategy: {strategy}")

        if strategy == "fuzzer":
            new_crashes = await run_fuzzer(target, state, config["fuzzer"])
            state["crashes"].extend(new_crashes)

        elif strategy == "concolic":
            new_paths = await run_concolic(target, state, config["concolic"])
            state["constraints"].extend(new_paths)

        elif strategy == "grammar":
            if state["grammar"] is None:
                state["grammar"] = await infer_grammar(target, client)
            inputs = generate_inputs(state["grammar"])
            # Feed to fuzzer corpus

        elif strategy == "llm":
            # Use Claude to analyze crashes and generate PoCs
            for crash in state["crashes"]:
                if not crash.get("analyzed"):
                    result = await analyze_with_llm(crash, client)
                    crash["analyzed"] = True
                    if result.get("confirmed"):
                        state["vulns"].append(result)

        # Periodic save
        save_state(state)
        state["stats"]["time_elapsed"] = asyncio.get_event_loop().time() - start_time

    # Final report
    print(f"\n[+] Hunt complete. Found {len(state['vulns'])} vulnerabilities.")
    return state

def pick_strategy(state: dict, config: dict) -> str:
    """Simple weighted random selection, adjusted by progress."""
    import random

    weights = config["resource_weights"].copy()

    # Boost fuzzer if finding crashes
    if len(state["crashes"]) > 0 and state["stats"]["fuzzer_execs"] < 10000:
        weights["fuzzer"] *= 1.5

    # Boost concolic if fuzzer stalled
    if state["stats"]["fuzzer_execs"] > 5000 and len(state["crashes"]) == 0:
        weights["concolic"] *= 2.0

    # Boost LLM if we have unanalyzed crashes
    unanalyzed = sum(1 for c in state["crashes"] if not c.get("analyzed"))
    if unanalyzed > 5:
        weights["llm"] *= 2.0

    total = sum(weights.values())
    r = random.random() * total
    cumulative = 0
    for strategy, weight in weights.items():
        cumulative += weight
        if r <= cumulative:
            return strategy
    return "fuzzer"  # default
```

---

### Phase 2: Tool Implementations

**File: `tools/fuzzer.py`**
```python
"""Fuzzer integration. Wraps AFL/libFuzzer, collects crashes."""

import subprocess
import tempfile
from pathlib import Path

async def run_fuzzer(target: str, state: dict, config: dict) -> list:
    """Run one fuzzing iteration. Returns list of new crashes."""
    crashes = []

    with tempfile.TemporaryDirectory() as workdir:
        corpus_dir = Path(workdir) / "corpus"
        crash_dir = Path(workdir) / "crashes"
        corpus_dir.mkdir()
        crash_dir.mkdir()

        # Seed corpus from previous inputs + grammar-generated
        seed_corpus(corpus_dir, state)

        # Run AFL (or libFuzzer based on target type)
        cmd = [
            "afl-fuzz",
            "-i", str(corpus_dir),
            "-o", str(workdir),
            "-t", str(config["timeout_per_run"] * 1000),
            "--", target, "@@"
        ]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            proc.wait(timeout=config["timeout_per_run"])
        except subprocess.TimeoutExpired:
            proc.kill()

        # Collect crashes
        for crash_file in crash_dir.glob("*"):
            crash_input = crash_file.read_bytes()
            stack = get_crash_stack(target, crash_input)
            crashes.append({
                "input": crash_input.hex(),
                "crash_loc": extract_crash_location(stack),
                "stack_trace": stack,
            })

        state["stats"]["fuzzer_execs"] += get_exec_count(workdir)

    return crashes

def seed_corpus(corpus_dir: Path, state: dict):
    """Put interesting inputs in corpus."""
    # From grammar-generated inputs
    if state.get("grammar_inputs"):
        for i, inp in enumerate(state["grammar_inputs"][:100]):
            (corpus_dir / f"grammar_{i}").write_bytes(inp)

def get_crash_stack(target: str, input_bytes: bytes) -> str:
    """Run target with input, capture stack trace."""
    proc = subprocess.run(
        [target], input=input_bytes, capture_output=True, timeout=5
    )
    return proc.stderr.decode(errors="replace")

def extract_crash_location(stack: str) -> str:
    """Parse stack trace to get crash location."""
    # Simple heuristic: first line with file:line
    import re
    match = re.search(r'(\S+\.(c|cpp|cc|h)):(\d+)', stack)
    if match:
        return f"{match.group(1)}:{match.group(3)}"
    return "unknown"

def get_exec_count(workdir: Path) -> int:
    """Read AFL stats for exec count."""
    stats_file = Path(workdir) / "fuzzer_stats"
    if stats_file.exists():
        for line in stats_file.read_text().splitlines():
            if line.startswith("execs_done"):
                return int(line.split(":")[1].strip())
    return 0
```

**File: `tools/concolic.py`**
```python
"""Concolic execution. Concrete + symbolic, solve with Z3."""

import subprocess
from z3 import Solver, sat, BitVec, BitVecVal

async def run_concolic(target: str, state: dict, config: dict) -> list:
    """Run concolic execution pass. Returns new path constraints."""
    new_paths = []

    # Use existing inputs as starting points
    seeds = get_seeds_for_concolic(state)

    for seed in seeds[:10]:  # Limit per iteration
        # Run with symbolic tracing (via KLEE, angr, or custom tracer)
        constraints = trace_execution(target, seed, config)

        # Negate each branch constraint to find new paths
        for i, constraint in enumerate(constraints):
            negated = negate_constraint(constraints[:i] + [("not", constraint)])
            solution = solve_constraints(negated, config["solver_timeout"])

            if solution:
                new_paths.append({
                    "input": solution,
                    "path_id": hash(tuple(constraints[:i+1])),
                })
                state["stats"]["paths_explored"] += 1

    return new_paths

def trace_execution(target: str, input_bytes: bytes, config: dict) -> list:
    """Trace execution and collect path constraints."""
    # This would integrate with KLEE/angr/Triton
    # Simplified: use PIN or DynamoRIO for tracing

    # For now, return mock constraints (real impl uses symbolic executor)
    return []

def negate_constraint(constraints: list) -> list:
    """Negate the last constraint in path."""
    if not constraints:
        return []
    *prefix, last = constraints
    if isinstance(last, tuple) and last[0] == "not":
        return prefix + [last[1]]
    return prefix + [("not", last)]

def solve_constraints(constraints: list, timeout: int) -> bytes | None:
    """Use Z3 to solve constraints, return concrete input."""
    solver = Solver()
    solver.set("timeout", timeout * 1000)

    # Build Z3 expression from constraints
    # (Real impl would translate IR constraints to Z3)

    if solver.check() == sat:
        model = solver.model()
        # Extract input bytes from model
        return bytes()  # Placeholder
    return None

def get_seeds_for_concolic(state: dict) -> list:
    """Get interesting seeds: crashes, high-coverage inputs."""
    seeds = []
    for crash in state["crashes"]:
        seeds.append(bytes.fromhex(crash["input"]))
    return seeds
```

**File: `tools/grammar.py`**
```python
"""Grammar inference and structured input generation."""

from claude_agent_sdk import ClaudeSDKClient
import random

async def infer_grammar(target: str, client: ClaudeSDKClient) -> dict:
    """Use LLM to infer input grammar from harness/source."""

    # Read harness code if available
    harness_code = read_harness(target)

    # Ask Claude to infer grammar
    prompt = f"""Analyze this test harness and infer the input format grammar.
Return a JSON grammar specification with:
- tokens: list of terminal symbols
- rules: production rules
- constraints: semantic constraints

Harness code:
```
{harness_code}
```

Return ONLY valid JSON, no explanation."""

    response = await client.send_message(prompt)

    # Parse grammar from response
    import json
    try:
        grammar = json.loads(extract_json(response))
        return grammar
    except:
        return default_grammar()

def generate_inputs(grammar: dict, count: int = 100) -> list:
    """Generate inputs from grammar. Simple recursive descent."""
    inputs = []
    for _ in range(count):
        inp = generate_from_rule(grammar, grammar.get("start", "S"))
        inputs.append(inp.encode() if isinstance(inp, str) else inp)
    return inputs

def generate_from_rule(grammar: dict, symbol: str) -> str:
    """Recursively generate from grammar rule."""
    if symbol in grammar.get("tokens", []):
        return symbol

    rules = grammar.get("rules", {}).get(symbol, [])
    if not rules:
        return ""

    rule = random.choice(rules)
    result = ""
    for item in rule:
        if item.startswith("<") and item.endswith(">"):
            result += generate_from_rule(grammar, item[1:-1])
        else:
            result += item
    return result

def read_harness(target: str) -> str:
    """Read harness source code."""
    from pathlib import Path
    harness_path = Path(target).with_suffix(".harness.c")
    if harness_path.exists():
        return harness_path.read_text()
    # Try to find LLVMFuzzerTestOneInput
    # ...
    return ""

def default_grammar() -> dict:
    """Fallback grammar for binary data."""
    return {
        "tokens": ["byte"],
        "rules": {"S": [["byte"] * i for i in range(1, 100)]},
        "start": "S"
    }

def extract_json(text: str) -> str:
    """Extract JSON from LLM response."""
    import re
    match = re.search(r'```json?\s*(.*?)\s*```', text, re.DOTALL)
    if match:
        return match.group(1)
    # Try raw JSON
    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        return text[start:end+1]
    return "{}"
```

**File: `tools/static.py`**
```python
"""Static analysis integration. CodeQL, Joern, SVF."""

import subprocess
import json
from pathlib import Path

async def run_static_analysis(target: str, state: dict, config: dict) -> list:
    """Run static analyzers to find sinkpoints."""
    sinkpoints = []

    for tool in config.get("tools", ["codeql"]):
        if tool == "codeql":
            sinkpoints.extend(run_codeql(target))
        elif tool == "joern":
            sinkpoints.extend(run_joern(target))
        elif tool == "svf":
            sinkpoints.extend(run_svf(target))

    return dedupe_sinkpoints(sinkpoints)

def run_codeql(target: str) -> list:
    """Run CodeQL queries for vulnerability patterns."""
    sinkpoints = []

    # Create CodeQL database
    db_path = Path(target).parent / "codeql-db"

    if not db_path.exists():
        subprocess.run([
            "codeql", "database", "create", str(db_path),
            "--language=cpp", "--source-root", str(Path(target).parent)
        ], check=True)

    # Run security queries
    queries = [
        "cpp/ql/src/Security/CWE/CWE-119",  # Buffer overflow
        "cpp/ql/src/Security/CWE/CWE-416",  # Use after free
        "cpp/ql/src/Security/CWE/CWE-787",  # Out of bounds write
    ]

    for query in queries:
        result = subprocess.run([
            "codeql", "query", "run",
            "--database", str(db_path),
            "--output", "/tmp/results.json",
            "--format", "json",
            query
        ], capture_output=True)

        if Path("/tmp/results.json").exists():
            data = json.loads(Path("/tmp/results.json").read_text())
            for finding in data.get("results", []):
                sinkpoints.append({
                    "location": finding["location"],
                    "type": finding["rule"],
                    "severity": finding.get("severity", "medium"),
                    "source": "codeql",
                })

    return sinkpoints

def run_joern(target: str) -> list:
    """Run Joern for code property graph analysis."""
    sinkpoints = []

    # Joern query for dangerous patterns
    query = """
    cpg.call.name("memcpy|strcpy|sprintf|gets")
       .argument.order(1)
       .reachableBy(cpg.method.parameter)
       .location.toJson
    """

    result = subprocess.run([
        "joern", "--script", "-",
        "--params", f"inputPath={target}"
    ], input=query.encode(), capture_output=True)

    if result.returncode == 0:
        for line in result.stdout.decode().splitlines():
            try:
                finding = json.loads(line)
                sinkpoints.append({
                    "location": f"{finding['filename']}:{finding['lineNumber']}",
                    "type": "dangerous_sink",
                    "source": "joern",
                })
            except:
                pass

    return sinkpoints

def run_svf(target: str) -> list:
    """Run SVF for pointer analysis."""
    # SVF provides value-flow and pointer analysis
    # Useful for finding UAF, double-free patterns
    return []

def dedupe_sinkpoints(sinkpoints: list) -> list:
    """Remove duplicate sinkpoints."""
    seen = set()
    result = []
    for sp in sinkpoints:
        key = (sp["location"], sp["type"])
        if key not in seen:
            seen.add(key)
            result.append(sp)
    return result
```

---

### Phase 3: LLM Agents (Markdown Definitions)

**File: `.claude/agents/analyzer.md`**
```markdown
---
name: crash-analyzer
description: Analyzes crashes to determine root cause and exploitability
model: claude-sonnet-4-20250514
---

You are a vulnerability analyst. Given a crash report with:
- Input that caused the crash
- Stack trace
- Crash location

Your job:
1. Determine the root cause (buffer overflow, UAF, null deref, etc.)
2. Trace back from crash location to the actual bug location
3. Assess exploitability (high/medium/low/none)
4. Generate a minimal proof-of-concept if exploitable

Remember: crash location ≠ bug location. Trace the data flow backward.

Output format:
```json
{
  "bug_type": "buffer-overflow|uaf|null-deref|integer-overflow|other",
  "bug_location": "file:line",
  "crash_location": "file:line",
  "exploitability": "high|medium|low|none",
  "root_cause": "description of the bug",
  "poc": "hex-encoded minimal input",
  "confirmed": true|false
}
```
```

**File: `.claude/agents/patcher.md`**
```markdown
---
name: patch-generator
description: Generates patches for confirmed vulnerabilities
model: claude-sonnet-4-20250514
---

You are a security patch engineer. Given:
- Vulnerability details (type, location, root cause)
- Relevant source code

Generate a minimal, correct patch that:
1. Fixes the vulnerability without breaking functionality
2. Adds bounds checking, null checks, or other mitigations as appropriate
3. Follows the existing code style

Output format:
```json
{
  "patch": "unified diff format",
  "explanation": "what the patch does",
  "testing_notes": "how to verify the fix"
}
```

Avoid over-engineering. The smallest correct fix is the best fix.
```

**File: `.claude/agents/coordinator.md`**
```markdown
---
name: hunt-coordinator
description: Decides resource allocation between hunting strategies
model: claude-sonnet-4-20250514
---

You coordinate the bug hunting effort. Given current state:
- Number of crashes found
- Coverage metrics
- Time spent on each strategy
- Sinkpoints not yet reached

Decide which strategy should get more resources:
- fuzzer: blind mutation testing
- concolic: constraint-guided path exploration
- grammar: structured input generation
- static: more static analysis passes
- llm: crash analysis and PoC generation

Output format:
```json
{
  "weights": {
    "fuzzer": 0.4,
    "concolic": 0.2,
    "grammar": 0.15,
    "static": 0.15,
    "llm": 0.1
  },
  "reasoning": "why these weights"
}
```
```

---

### Phase 4: LLM Integration Functions

**File: `tools/llm.py`**
```python
"""LLM-powered analysis functions."""

from claude_agent_sdk import ClaudeSDKClient

async def analyze_crash(crash: dict, source_context: str, client: ClaudeSDKClient) -> dict:
    """Use LLM to analyze a crash and determine exploitability."""

    prompt = f"""Analyze this crash:

Input (hex): {crash['input']}
Crash location: {crash['crash_loc']}
Stack trace:
{crash['stack_trace']}

Relevant source code:
{source_context}

Determine:
1. Root cause (what type of bug)
2. Actual bug location (may differ from crash location)
3. Exploitability assessment
4. Minimal PoC if exploitable

Return JSON only."""

    response = await client.send_message(prompt)
    return parse_analysis_response(response)

async def generate_patch(vuln: dict, source_code: str, client: ClaudeSDKClient) -> dict:
    """Generate a patch for a confirmed vulnerability."""

    prompt = f"""Generate a patch for this vulnerability:

Bug type: {vuln['bug_type']}
Location: {vuln['bug_location']}
Root cause: {vuln['root_cause']}

Source code:
{source_code}

Generate a minimal, correct patch in unified diff format.
Return JSON with 'patch' and 'explanation' fields."""

    response = await client.send_message(prompt)
    return parse_patch_response(response)

async def decide_strategy(state: dict, client: ClaudeSDKClient) -> dict:
    """Ask LLM to decide resource allocation."""

    stats_summary = f"""
Crashes found: {len(state['crashes'])}
Confirmed vulns: {len(state['vulns'])}
Paths explored: {state['stats']['paths_explored']}
Fuzzer execs: {state['stats']['fuzzer_execs']}
Time elapsed: {state['stats']['time_elapsed']:.0f}s
Unanalyzed crashes: {sum(1 for c in state['crashes'] if not c.get('analyzed'))}
"""

    prompt = f"""Given these bug hunting stats:
{stats_summary}

Decide how to allocate resources between strategies.
Return JSON with 'weights' dict (fuzzer, concolic, grammar, static, llm) summing to 1.0."""

    response = await client.send_message(prompt)
    return parse_weights_response(response)

def parse_analysis_response(text: str) -> dict:
    """Extract analysis JSON from LLM response."""
    import json
    import re

    # Try to find JSON block
    match = re.search(r'```json?\s*(.*?)\s*```', text, re.DOTALL)
    if match:
        return json.loads(match.group(1))

    # Try raw JSON
    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        return json.loads(text[start:end+1])

    return {"error": "could not parse response"}

def parse_patch_response(text: str) -> dict:
    return parse_analysis_response(text)

def parse_weights_response(text: str) -> dict:
    result = parse_analysis_response(text)
    if "weights" not in result:
        return {"weights": {"fuzzer": 0.4, "concolic": 0.2, "grammar": 0.15, "static": 0.15, "llm": 0.1}}
    return result
```

---

### Phase 5: Integration & Polish

**File: `tools/common.py`**
```python
"""Common utilities. Keep it simple."""

import subprocess
from pathlib import Path
import hashlib

def run_cmd(cmd: list, timeout: int = 60, input_bytes: bytes = None) -> tuple:
    """Run command, return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd, input=input_bytes, capture_output=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return b"", b"timeout", -1
    except Exception as e:
        return b"", str(e).encode(), -1

def hash_input(data: bytes) -> str:
    """Short hash for deduplication."""
    return hashlib.sha256(data).hexdigest()[:16]

def read_source_context(location: str, context_lines: int = 20) -> str:
    """Read source code around a location (file:line format)."""
    if ":" not in location:
        return ""

    file_path, line_str = location.rsplit(":", 1)
    try:
        line = int(line_str)
    except:
        return ""

    path = Path(file_path)
    if not path.exists():
        return ""

    lines = path.read_text().splitlines()
    start = max(0, line - context_lines)
    end = min(len(lines), line + context_lines)

    result = []
    for i in range(start, end):
        marker = ">>>" if i == line - 1 else "   "
        result.append(f"{marker} {i+1}: {lines[i]}")

    return "\n".join(result)

def ensure_dir(path: str) -> Path:
    """Create directory if it doesn't exist."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p
```

---

## Key Design Decisions

### Why No Classes?

1. **State is just a dict** - No `HuntSession` class with methods. A dict with known keys is simpler to serialize, debug, and modify.

2. **Tools are just functions** - No `BaseTool` inheritance hierarchy. Each tool is a standalone async function that takes what it needs and returns what it produces.

3. **Agents are markdown** - The Claude Agent SDK handles agent definition through markdown files. No need for Python agent classes.

4. **Configuration is just a dict** - No `Config` class with getters/setters. Load JSON, merge with defaults, pass around.

### Why This Architecture?

1. **Sinkpoint-centered** - Static analysis finds where bugs could be (sinkpoints). Fuzzing/concolic work backward to reach those points.

2. **Parallel strategies** - Don't bet everything on one technique. Run multiple in parallel, weight by success.

3. **LLM as analyst, not driver** - The LLM analyzes crashes and generates patches. It doesn't control the fuzzer directly.

4. **Crash ≠ Bug** - Every crash is analyzed to find the real bug location. This is where LLM analysis shines.

---

## Implementation Order

1. [ ] Set up project structure, requirements.txt
2. [ ] Implement config.py and state.py
3. [ ] Implement tools/common.py
4. [ ] Implement tools/fuzzer.py (start with libFuzzer, simpler than AFL)
5. [ ] Implement tools/static.py (CodeQL first)
6. [ ] Implement core.py main loop
7. [ ] Create agent markdown files
8. [ ] Implement tools/llm.py
9. [ ] Implement tools/concolic.py (hardest, may use angr)
10. [ ] Implement tools/grammar.py
11. [ ] Integration testing with a known-vulnerable target
12. [ ] Add CLI improvements, reporting

---

## Dependencies

```
# requirements.txt
claude-agent-sdk>=0.1.0
z3-solver>=4.12.0
anyio>=4.0.0
```

External tools (installed separately):
- AFL++ or libFuzzer
- CodeQL CLI
- Joern (optional)
- angr or KLEE for concolic (optional)

---

## Usage Example

```bash
# Hunt for bugs in a target binary
python atlantis/main.py ./vulnerable_binary --timeout 3600

# With custom config
python atlantis/main.py ./target --config my_config.json

# Resume from saved state
python atlantis/main.py ./target --resume state.json
```

---

## Notes on Carmack Style

Following Carmack's philosophy:
- Functions over classes when possible
- Global state when it makes sense (like the hunt state dict)
- No premature abstraction - write the specific code first
- Comments explain "why", not "what"
- Flat file structure - no deep nesting
- Each file does one thing
- No magic - explicit is better than implicit
