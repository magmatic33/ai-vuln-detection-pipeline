from __future__ import annotations

import argparse
import json
from pathlib import Path

from utils import (
    build_output_payload,
    chunk_python_code,
    discover_python_files,
    load_python_ast,
    simulate_llm_analysis,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan Python files for potential vulnerabilities using AST chunking and simulated LLM analysis."
    )
    parser.add_argument(
        "target",
        help="Path to a Python file or a folder containing Python files.",
    )
    parser.add_argument(
        "--output",
        default="scan_results.json",
        help="Path to the JSON output file. Defaults to scan_results.json.",
    )
    return parser.parse_args()


def scan_file(file_path: Path) -> dict:
    source_code, tree = load_python_ast(file_path)
    chunks = chunk_python_code(source_code, tree)

    findings: list[dict] = []
    for chunk in chunks:
        chunk_findings = simulate_llm_analysis(chunk)
        for finding in chunk_findings:
            finding["file"] = str(file_path)
        findings.extend(chunk_findings)

    return {
        "file": str(file_path),
        "chunk_count": len(chunks),
        "findings": findings,
    }


def main() -> int:
    args = parse_args()
    target = Path(args.target)
    output_path = Path(args.output)

    try:
        files = discover_python_files(target)
        results = [scan_file(file_path) for file_path in files]
        payload = build_output_payload(target, results)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(
        f"Saved results to {output_path} "
        f"({payload['summary']['files_scanned']} files, {payload['summary']['total_findings']} findings)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
