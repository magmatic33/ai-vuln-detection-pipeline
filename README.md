# ai-vuln-detection-pipeline

`ai-vuln-detection-pipeline` is a minimal Python project that scans Python code and flags possible security issues.

## What it does

- Accepts a Python file or a folder
- Parses code with Python AST
- Splits code into top-level functions and classes
- Simulates an LLM-style vulnerability review for each chunk
- Writes findings to a JSON file

This is a research prototype intended for experimentation, not production security analysis.

## Project files

- `scan.py` - main CLI script
- `utils.py` - AST parsing, chunking, and simple analysis helpers
- `requirements.txt` - no external dependencies
- `sample_code/` - small example input

## How to run

From the project folder:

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
