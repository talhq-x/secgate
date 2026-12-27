# SecGate

A lightweight Python DevSecOps security scanner for detecting leaked secrets, insecure defaults, vulnerable dependencies, and misconfigurations before code is pushed.

> **Status:** Active Development (`v0.5.0`)

## Current Features (v0.5.0)
- Recursive directory scanning (`os.walk`) with ignored system/dependency folders (`.git`, `.venv`, `node_modules`, `__pycache__`)
- Single-file or full-directory scanning from the command line
- Structured rule engine using Python dictionaries (`RULES`)
- Secret pattern detection (OpenAI, AWS, GitHub, Google / Gemini API keys)
- Insecure configuration checks (`DEBUG = True`, `verify=False`)
- Exact `file:line` reporting, scanned file count, and total findings summary
- Clean error handling for missing paths, permission errors, and binary files

## Roadmap
- [x] Single-file secret & debug check (`v0.1.0`)
- [x] Line numbers, findings counter & CLI file argument (`v0.2.0`)
- [x] Error handling for missing or unreadable files (`v0.2.1`)
- [x] Modular file scanning function (`v0.3.0`)
- [x] Structured rule engine (clean rules list) (`v0.4.0`)
- [x] Recursive directory scanning (`v0.5.0`)
- [ ] Regex & entropy-based secret detection
- [ ] Dockerfile security checks
- [ ] Dependency CVE scanning via OSV.dev API
- [ ] CLI interface (`argparse`) & GitHub Actions CI/CD gate

## Quick Start
Scan a single file:
```bash
python scanner.py samples/vulnerable_app.py
```

Scan an entire directory (including subfolders):
```bash
python scanner.py samples
```