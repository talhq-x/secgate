import os
import re
import sys

TOOL_NAME = "SecGate"
VERSION = "0.6.0"

IGNORED_DIRS = [".git", "__pycache__", ".venv", "venv", "node_modules"]

RULES = [
    {
        "pattern": r"\bsk-[A-Za-z0-9_-]{12,}",
        "severity": "HIGH",
        "message": "OpenAI API key leak detected!",
    },
    {
        "pattern": r"\bAKIA[A-Z0-9_]{12,}",
        "severity": "HIGH",
        "message": "AWS Access Key leak detected!",
    },
    {
        "pattern": r"\bghp_[A-Za-z0-9_]{12,}",
        "severity": "HIGH",
        "message": "GitHub Token leak detected!",
    },
    {
        "pattern": r"\bAIza[A-Za-z0-9_-]{12,}",
        "severity": "HIGH",
        "message": "Google / Gemini API key leak detected!",
    },
    {
        "pattern": r"\bDEBUG\s*=\s*True\b",
        "severity": "MEDIUM",
        "message": "Debug mode is enabled!",
    },
    {
        "pattern": r"\bverify\s*=\s*False\b",
        "severity": "MEDIUM",
        "message": "SSL certificate verification disabled!",
    },
]


def scan_file(file_path):
    line_number = 0
    findings = 0

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                line_number = line_number + 1

                for rule in RULES:
                    if re.search(rule["pattern"], line):
                        print(f"[{rule['severity']}] {file_path}:{line_number} - {rule['message']}")
                        findings = findings + 1
    except PermissionError:
        print(f"[WARNING] Permission denied, skipping: {file_path}")
    except UnicodeDecodeError:
        pass

    return findings


def scan_directory(directory_path):
    total_findings = 0
    scanned_files = 0

    for root, dirs, files in os.walk(directory_path):
        for ignored_dir in IGNORED_DIRS:
            if ignored_dir in dirs:
                dirs.remove(ignored_dir)

        for file_name in files:
            full_path = os.path.join(root, file_name)
            total_findings = total_findings + scan_file(full_path)
            scanned_files = scanned_files + 1

    return total_findings, scanned_files


if len(sys.argv) < 2:
    print("Usage: python scanner.py <file_or_directory_path>")
    sys.exit(1)

target_path = sys.argv[1]

if not os.path.exists(target_path):
    print(f"[ERROR] Path not found: {target_path}")
    sys.exit(1)

print(f"[{TOOL_NAME} v{VERSION}] Scanning {target_path}...")

if os.path.isfile(target_path):
    total_findings = scan_file(target_path)
    print(f"Scan complete. Files scanned: 1 | Total findings: {total_findings}")
elif os.path.isdir(target_path):
    total_findings, scanned_files = scan_directory(target_path)
    print(f"Scan complete. Files scanned: {scanned_files} | Total findings: {total_findings}")