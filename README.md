# SecGate

A lightweight Python DevSecOps security scanner for detecting leaked secrets, insecure defaults, vulnerable dependencies, and misconfigurations before code is pushed.

> **Status:** Active Development (`v0.8.0`)

## Current Features (v0.8.0)
- Regex-based detection engine (`re`) to reduce false positives on normal words
- Shannon entropy analysis (`math`) to catch unknown high-entropy secrets without known prefixes
- Secret pattern detection (OpenAI, AWS, GitHub, Google / Gemini API keys)
- Flexible insecure configuration checks (`DEBUG = True` / `DEBUG=True`, `verify=False` / `verify = False`)
- Dockerfile security checks (`:latest` base image tag, `USER root` / missing `USER`, `curl/wget | sh`)
- Recursive directory scanning (`os.walk`) with ignored system/dependency folders (`.git`, `.venv`, `node_modules`, `__pycache__`)
- Single-file or full-directory scanning from the command line
- Exact `file:line` reporting, scanned file count, and total findings summary
- Clean error handling for missing paths, permission errors, and binary files

## Roadmap
- [x] Single-file secret & debug check (`v0.1.0`)
- [x] Line numbers, findings counter & CLI file argument (`v0.2.0`)
- [x] Error handling for missing or unreadable files (`v0.2.1`)
- [x] Modular file scanning function (`v0.3.0`)
- [x] Structured rule engine (clean rules list) (`v0.4.0`)
- [x] Recursive directory scanning (`v0.5.0`)
- [x] Regex-based secret & configuration detection (`v0.6.0`)
- [x] Entropy-based unknown secret detection (`v0.7.0`)
- [x] Dockerfile security checks (`v0.8.0`)
- [ ] Dependency CVE scanning via OSV.dev API
- [ ] CLI interface (`argparse`) & GitHub Actions CI/CD gate

## Quick Start
Scan a single file:
```bash
python scanner.py samples/vulnerable_app.py
```

Scan a Dockerfile:
```bash
python scanner.py samples/Dockerfile
```

Scan an entire directory (including subfolders):
```bash
python scanner.py samples
```