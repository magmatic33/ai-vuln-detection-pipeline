from __future__ import annotations

import ast
from pathlib import Path
from typing import Any


def discover_python_files(target: Path) -> list[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    if target.is_file():
        if target.suffix != ".py":
            raise ValueError(f"Expected a .py file, got: {target}")
        return [target]

    files = sorted(
        path for path in target.rglob("*.py") if path.is_file() and "__pycache__" not in path.parts
    )
    if not files:
        raise ValueError(f"No Python files found in: {target}")
    return files


def load_python_ast(file_path: Path) -> tuple[str, ast.AST]:
    source_code = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source_code, filename=str(file_path))
    return source_code, tree


def chunk_python_code(source_code: str, tree: ast.AST) -> list[dict]:
    lines = source_code.splitlines()
    chunks: list[dict] = []

    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start_line = node.lineno
            end_line = getattr(node, "end_lineno", node.lineno)
            chunk_type = _node_type(node)
            chunks.append(
                {
                    "id": f"{chunk_type}:{node.name}:{start_line}",
                    "name": node.name,
                    "type": chunk_type,
                    "line_start": start_line,
                    "line_end": end_line,
                    "source": "\n".join(lines[start_line - 1 : end_line]),
                }
            )

    if not chunks and lines:
        chunks.append(
            {
                "id": "module:__main__:1",
                "name": "__main__",
                "type": "module",
                "line_start": 1,
                "line_end": len(lines),
                "source": source_code,
            }
        )

    return chunks


def simulate_llm_analysis(chunk: dict) -> list[dict]:
    """
    This simulates an LLM security review with a few simple heuristics.
    The goal is a working research prototype, not precise detection.
    """
    source = chunk["source"]
    findings: list[dict] = []

    def add_finding(severity: str, title: str, explanation: str) -> None:
        findings.append(
            {
                "chunk_id": chunk["id"],
                "chunk_name": chunk["name"],
                "chunk_type": chunk["type"],
                "line_start": chunk["line_start"],
                "line_end": chunk["line_end"],
                "severity": severity,
                "title": title,
                "explanation": explanation,
            }
        )

    if "eval(" in source or "exec(" in source:
        add_finding("high", "Dynamic code execution", "Use of eval or exec can execute untrusted input.")

    if "subprocess." in source and "shell=True" in source:
        add_finding("high", "Command injection risk", "shell=True may allow command injection with unsafe input.")

    if "pickle.loads(" in source or "yaml.load(" in source:
        add_finding("medium", "Unsafe deserialization", "Deserializing untrusted data can lead to code execution.")

    if "SELECT" in source and "f\"" in source:
        add_finding("high", "Possible SQL injection", "String-built SQL queries may include unsanitized user input.")

    if "open(" in source and ("\"/etc/" in source or "path" in source):
        add_finding("low", "File access review", "File reads using variable paths may need validation.")

    return _prepare_findings(findings)


def _node_type(node: ast.AST) -> str:
    if isinstance(node, ast.AsyncFunctionDef):
        return "async_function"
    if isinstance(node, ast.ClassDef):
        return "class"
    return "function"


def build_output_payload(target: Path, results: list[dict]) -> dict[str, Any]:
    total_findings = sum(len(result["findings"]) for result in results)
    severity_totals = {"high": 0, "medium": 0, "low": 0}

    for result in results:
        result["findings"] = _sort_findings(result["findings"])
        result["finding_count"] = len(result["findings"])
        for finding in result["findings"]:
            severity = finding["severity"]
            if severity in severity_totals:
                severity_totals[severity] += 1

    return {
        "target": str(target),
        "summary": {
            "files_scanned": len(results),
            "total_findings": total_findings,
            "by_severity": severity_totals,
        },
        "files": results,
    }


def _prepare_findings(findings: list[dict]) -> list[dict]:
    normalized = [_normalize_finding(finding) for finding in findings]
    actionable = [finding for finding in normalized if _is_actionable(finding)]
    return _sort_findings(_deduplicate_findings(actionable))


def _normalize_finding(finding: dict) -> dict:
    normalized = dict(finding)
    normalized["severity"] = _normalize_severity(str(normalized.get("severity", "")))
    normalized["title"] = _normalize_title(str(normalized.get("title", "")))
    normalized["explanation"] = _shorten_explanation(str(normalized.get("explanation", "")))
    return normalized


def _deduplicate_findings(findings: list[dict]) -> list[dict]:
    seen: set[tuple[str, int, int, str, str]] = set()
    deduplicated: list[dict] = []

    for finding in findings:
        key = (
            finding["title"].lower(),
            finding["line_start"],
            finding["line_end"],
            finding["chunk_name"].lower(),
            finding["severity"],
        )
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(finding)

    return deduplicated


def _sort_findings(findings: list[dict]) -> list[dict]:
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        findings,
        key=lambda finding: (
            severity_rank.get(finding["severity"], 3),
            finding["line_start"],
            finding["title"].lower(),
        ),
    )


def _normalize_severity(severity: str) -> str:
    value = severity.strip().lower()
    if value in {"high", "medium", "low"}:
        return value
    return "low"


def _normalize_title(title: str) -> str:
    cleaned = " ".join(title.split()).strip(" .:-")
    if not cleaned:
        return "Potential issue"
    words = cleaned.lower().split()
    acronyms = {"sql": "SQL", "api": "API", "yaml": "YAML", "json": "JSON", "llm": "LLM"}
    normalized_words = [acronyms.get(word, word) for word in words]
    normalized = " ".join(normalized_words)
    return normalized[:1].upper() + normalized[1:]


def _shorten_explanation(explanation: str) -> str:
    cleaned = " ".join(explanation.split()).strip()
    if not cleaned:
        return "Potentially unsafe pattern detected."
    sentence = cleaned.split(". ")[0].strip()
    if not sentence.endswith("."):
        sentence += "."
    if len(sentence) > 120:
        sentence = sentence[:117].rstrip(" ,;:") + "..."
    return sentence


def _is_actionable(finding: dict) -> bool:
    return not (
        finding["title"] == "Potential issue"
        and finding["explanation"] == "Potentially unsafe pattern detected."
    )
