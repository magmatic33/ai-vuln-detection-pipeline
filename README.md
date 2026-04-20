![AI Vuln Detection Pipeline banner](assets/banner.svg)

# ai-vuln-detection-pipeline

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.x-0A1B2A?style=for-the-badge&logo=python&logoColor=7AF7C2">
  <img alt="Prototype" src="https://img.shields.io/badge/status-research%20prototype-0A1B2A?style=for-the-badge&logo=github&logoColor=57E6C0">
  <img alt="Output" src="https://img.shields.io/badge/output-JSON-0A1B2A?style=for-the-badge&logo=json&logoColor=49D6FF">
</p>

`ai-vuln-detection-pipeline` is a minimal Python project that scans Python code and flags possible security issues with AST-based chunking and LLM-style reasoning.

## Why it looks useful fast

- Scans a Python file or folder
- Splits code into logical review chunks
- Produces short, readable findings
- Saves structured JSON output
- Stays simple enough to inspect in one sitting

## What it does

- Accepts a Python file or a folder
- Parses code with Python AST
- Splits code into top-level functions and classes
- Simulates an LLM-style vulnerability review for each chunk
- Writes findings to a JSON file

This is a research prototype intended for experimentation, not production security analysis.

## Quick start

```bash
python scan.py ./sample_code
```

```bash
python scan.py ./sample_code --output results.json
```

## Project files

- `scan.py` - main CLI script
- `utils.py` - AST parsing, chunking, and simple analysis helpers
- `requirements.txt` - no external dependencies
- `sample_code/` - small example input

## How to run

```bash
python scan.py ./sample_code
```

You can also scan a single file:

```bash
python scan.py ./sample_code/insecure_example.py
```

Results are saved to `scan_results.json` by default.

To choose a different output file:

```bash
python scan.py ./sample_code --output results.json
```

## Notes

- The analysis step is intentionally simple and heuristic-based.
- Findings may include false positives or miss real issues.
- The project is designed to stay easy to read and easy to run.
- `assets/social-preview.png` is included as a starter image for GitHub repo social preview settings.
