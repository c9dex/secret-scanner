import argparse
import re
import logging
from pathlib import Path

SECRET_PATTERNS = {
    "API Key": r'(?i)\bapi[_-]?key\s*[:=]\s*["\'][^"\']{8,}["\']',
    "Password": r'(?i)\bpassword\s*[:=]\s*["\'][^"\']{8,}["\']',
    "Token": r'(?i)\btoken\s*[:=]\s*["\'][^"\']{8,}["\']',
    "Private Key": r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
    "Client Secret": r'(?i)\bclient[_-]?secret\s*[:=]\s*["\'][^"\']{8,}["\']'
}

def scan_file(file_path):
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                for secret_type, pattern in SECRET_PATTERNS.items():
                    if re.search(pattern, line):
                        findings.append({
                            "file": str(file_path),
                            "line": line_number,
                            "type": secret_type,
                            "match": "[REDACTED]"
                        })

    except (OSError, UnicodeError) as error:
        logging.warning("Cannot read %s: %s", file_path, error)

    return findings

def scan_path(path):
    findings = []

    if path.is_file():
        findings.extend(scan_file(path))

    elif path.is_dir():
        for file in path.rglob("*"):
            if file.is_file() and file.suffix in {
                ".py", ".txt", ".json", ".env", ".yaml",
                ".yml", ".js", ".ini", ".cfg"
            }:
                findings.extend(scan_file(file))

    else:
        logging.error("Invalid file or directory: %s", path)

    return findings

def print_report(findings):
    print("\n===== SECRET SCANNER REPORT =====")

    if not findings:
        print("No potential secrets detected.")
        return

    for finding in findings:
        print(f"\nFile: {finding['file']}")
        print(f"Line: {finding['line']}")
        print(f"Type: {finding['type']}")
        print(f"Match: {finding['match']}")
        print("-" * 40)

    print(f"\nTotal findings: {len(findings)}")

def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s"
    )

    parser = argparse.ArgumentParser(
        description="Scan local project files for potential hardcoded secrets."
    )

    parser.add_argument(
        "path",
        type=Path,
        help="Path to a file or directory to scan"
    )

    args = parser.parse_args()

    if not args.path.exists():
        parser.error("The specified path does not exist.")

    logging.info("Starting scan: %s", args.path)

    findings = scan_path(args.path)
    print_report(findings)

    logging.info("Scan completed.")


if __name__ == "__main__":
    main()
    