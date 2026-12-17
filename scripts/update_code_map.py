#!/usr/bin/env python3

import argparse
import ast
import copy
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CODE_MAP = REPO / "CODE_MAP.json"

WORKER_SOURCES = {
    "proxy-chain-subscription": "workers/proxy-chain-subscription/src/index.js",
    "proxy-egress-ip-check": "workers/proxy-egress-ip-check/src/index.js",
    "proxy-pipeline-heartbeat": "workers/proxy-pipeline-heartbeat/src/index.js",
}

LIMIT_NAMES = ("COUNTRY_CAP", "STALE_HEALTH_MAX_AGE_MS", "HEALTH_HARD_MAX_AGE_MS")


def rel_paths(pattern):
    return sorted(
        path.relative_to(REPO).as_posix()
        for path in REPO.glob(pattern)
        if path.is_file()
    )


def line_byte_counts(relative_path):
    data = (REPO / relative_path).read_bytes()
    lines = data.count(b"\n")
    if data and not data.endswith(b"\n"):
        lines += 1
    return lines, len(data)


def sized_label(relative_path, prefix):
    lines, size = line_byte_counts(relative_path)
    return f"{prefix} ({lines} lines, {size} bytes)"


def safe_arithmetic(expression):
    tree = ast.parse(expression, mode="eval")

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)
        ):
            left = evaluate(node.left)
            right = evaluate(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            return left / right
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -evaluate(node.operand)
        raise ValueError(f"unsupported limit expression: {expression!r}")

    value = evaluate(tree)
    return int(value) if float(value).is_integer() else value


def worker_limits():
    source = (REPO / WORKER_SOURCES["proxy-chain-subscription"]).read_text(
        encoding="utf-8"
    )
    limits = {}
    for name in LIMIT_NAMES:
        match = re.search(rf"^var {name} = ([0-9eE+\-*/. ]+);", source, re.MULTILINE)
        if not match:
            raise ValueError(f"{name} not found in subscription Worker source")
        limits[name] = safe_arithmetic(match.group(1).strip())
    return limits


def workflow_name(relative_path):
    for line in (REPO / relative_path).read_text(encoding="utf-8").splitlines():
        match = re.match(r"name:\s*(.+?)\s*$", line)
        if match:
            return match.group(1).strip("\"'")
    return Path(relative_path).stem


def update(mapping):
    mapping = copy.deepcopy(mapping)

    workers = mapping.setdefault("cf_workers", {})
    for worker, source_path in WORKER_SOURCES.items():
        entry = workers.setdefault(worker, {})
        entry["path"] = str(Path(source_path).parent.parent) + "/"
        if worker == "proxy-pipeline-heartbeat":
            entry["source"] = sized_label(source_path, source_path)
            entry.pop("file", None)
        else:
            entry["file"] = sized_label(source_path, "src/index.js")
            entry.pop("source", None)
    workers["proxy-chain-subscription"]["limits"] = worker_limits()

    workflow_files = rel_paths(".github/workflows/*.yml")
    workflows = mapping.setdefault("workflows", {})
    for key in list(workflows):
        if f".github/workflows/{key}" not in workflow_files:
            del workflows[key]
    for relative_path in workflow_files:
        key = Path(relative_path).name
        if key not in workflows:
            workflows[key] = {
                "name": workflow_name(relative_path),
                "trigger": "see workflow file",
            }

    python_source = mapping.setdefault("python_source", {})
    main_lines, main_bytes = line_byte_counts("main.py")
    main_entry = python_source.setdefault("main.py", {})
    if isinstance(main_entry, dict):
        main_entry["lines"] = main_lines
        main_entry["bytes"] = main_bytes

    tools = python_source.setdefault("tools/", {})
    tool_files = rel_paths("tools/*.py")
    for key in list(tools):
        if f"tools/{key}" not in tool_files:
            del tools[key]
    for relative_path in tool_files:
        key = Path(relative_path).name
        lines, size = line_byte_counts(relative_path)
        existing = tools.get(key, "")
        purpose = ""
        if isinstance(existing, str):
            purpose = re.sub(
                r"^\d+ bytes(?:, \d+ lines)?\s*-\s*", "", existing
            ).strip()
        tools[key] = f"{size} bytes, {lines} lines" + (
            f" - {purpose}" if purpose else ""
        )
    python_source["tracked_tools_python_files"] = tool_files

    tracked_python = sorted(
        set(
            rel_paths("*.py")
            + rel_paths("tools/*.py")
            + rel_paths("scripts/*.py")
            + rel_paths(".github/workflows/*.py")
        )
    )
    python_source["tracked_python_files"] = tracked_python

    tests = mapping.setdefault("tests", {})
    test_files = rel_paths("tests/test_*.py")
    tests["count"] = len(test_files)
    tests["files"] = test_files
    tests["worker_files"] = sorted(
        rel_paths("workers/*/test/*.test.mjs")
    )

    paths = mapping.setdefault("paths", {})
    paths.setdefault(
        "scripts/update_code_map.py",
        "Regenerates or verifies the mechanical fields of CODE_MAP.json "
        "(--check fails on drift).",
    )
    for key in list(paths):
        if key.endswith("/") or "*" in key:
            continue
        if not (REPO / key).exists():
            del paths[key]

    return mapping


def render(value, indent=0):
    pad = "  " * indent
    inner_pad = "  " * (indent + 1)
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [
            f"{inner_pad}{json.dumps(key, ensure_ascii=False)}: "
            f"{render(item, indent + 1)}"
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(items) + f"\n{pad}" + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if all(not isinstance(item, (dict, list)) for item in value):
            inline = json.dumps(value, ensure_ascii=False)
            if len(pad) + len(inline) <= 110:
                return inline
            chunks = []
            current = []
            for item in value:
                candidate = current + [item]
                if current and len(inner_pad) + len(
                    json.dumps(candidate, ensure_ascii=False)
                ) > 110:
                    chunks.append(current)
                    current = [item]
                else:
                    current = candidate
            if current:
                chunks.append(current)
            lines = [
                inner_pad + json.dumps(chunk, ensure_ascii=False)[1:-1]
                for chunk in chunks
            ]
            return "[\n" + ",\n".join(lines) + f"\n{pad}]"
        items = [
            f"{inner_pad}{render(item, indent + 1)}" for item in value
        ]
        return "[\n" + ",\n".join(items) + f"\n{pad}]"
    return json.dumps(value, ensure_ascii=False)


def drift_paths(old, new, prefix=""):
    found = []
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            path = f"{prefix}.{key}" if prefix else key
            if key not in old or key not in new:
                found.append(path)
            else:
                found.extend(drift_paths(old[key], new[key], path))
    elif old != new:
        found.append(prefix or "<root>")
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=(
        'Regenerate or verify the mechanical fields of CODE_MAP.json.\n'
        '\n'
        'Narrative fields are preserved. Mechanical fields are recomputed from the\n'
        'working tree: test file lists and count, tracked Python source files with\n'
        'line/byte counts, Worker source paths with line/byte counts, subscription\n'
        'Worker limits, and the workflow file set.\n'
        '\n'
        'Usage:\n'
        '    python3 scripts/update_code_map.py           rewrite CODE_MAP.json\n'
        '    python3 scripts/update_code_map.py --check   exit 1 if CODE_MAP.json drifts\n'
    ))
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero and list drifted fields instead of rewriting",
    )
    args = parser.parse_args(argv)

    current = json.loads(CODE_MAP.read_text(encoding="utf-8"))
    updated = update(current)
    if args.check:
        drift = drift_paths(current, updated)
        if drift:
            print("CODE_MAP.json mechanical drift in:")
            for path in drift:
                print(f"  {path}")
            print("Run: python3 scripts/update_code_map.py")
            return 1
        print("CODE_MAP.json mechanical fields are current.")
        return 0
    CODE_MAP.write_text(render(updated) + "\n", encoding="utf-8")
    print("CODE_MAP.json updated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
