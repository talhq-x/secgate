# SecGate

A lightweight, zero-dependency Python CLI security scanner for detecting hardcoded secrets, high-entropy strings, insecure code defaults, and Dockerfile misconfigurations.

> **Version:** `v1.0.0` (Stable Release)

## Features
- **Regex Secret Detection (`re`):** Detects OpenAI (`sk-`), AWS (`AKIA`), GitHub (`ghp_`), and Google/Gemini (`AIza`) API keys with low false positives.
- **Shannon Entropy Analysis (`math`):** Flags unknown high-entropy strings (`>= 4.5`) that look like custom secrets.
- **Insecure Code Checks:** Detects `DEBUG = True` and disabled SSL verification (`verify=False`).
- **Dockerfile Security Checks:** Flags `:latest` base image tags, `USER root` / missing `USER` instructions, and `curl/wget | sh` patterns.
- **Recursive Directory Scanning (`os.walk`):** Scans single files or entire project directories while ignoring `.git`, `.venv`, `node_modules`, and `__pycache__`.
- **Clean Error Handling:** Safely handles missing paths, permission errors, and binary files.

## Project Structure
```text
secgate/
├── scanner.py
├── samples/
│   ├── Dockerfile
│   ├── safe_app.py
│   ├── vulnerable_app.py
│   └── config/
│       └── app_settings.py
├── .gitignore
├── LICENSE
└── README.md
```

## Usage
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

## Example Output
```text
[SecGate v1.0.0] Scanning samples...
[MEDIUM] samples/Dockerfile:1 - Avoid using ':latest' tag in FROM instruction!
[HIGH] samples/Dockerfile:4 - Piping remote script directly into shell (curl/wget | sh)!
[HIGH] samples/Dockerfile:5 - Container explicitly runs as root user!
[HIGH] samples/vulnerable_app.py:4 - OpenAI API key leak detected!
...
Scan complete. Files scanned: 4 | Total findings: 11
```

## License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.