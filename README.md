# Secret Scanner

Developed by Sabi Kelley

## Overview

Secret Scanner is a Python command-line security tool
that identifies potential hardcoded secrets in local
files and directories.

## Features

- File and directory scanning
- Five regex-based detection patterns
- Filename and line number reporting
- Redaction of sensitive values
- Logging and error handling

## Detection Logic

The scanner uses regular expressions to identify:

- API keys
- Passwords
- Tokens
- Private key headers
- Client secrets

Each file is scanned line by line. Potential matches
are reported with their location and secret type.
Sensitive values are redacted to prevent exposure.

## Requirements

- Python 3
- No external dependencies

## Usage

Scan an individual file:

    python scanner.py sample.txt

Scan a directory:

    python scanner.py .

Display help:

    python scanner.py --help

## Testing

The sample.txt file contains five fictional secrets.
Testing confirmed that all five patterns were detected,
directory scanning worked, and invalid paths were handled.

## Limitations

- Regex patterns may produce false positives or negatives.
- Encoded or encrypted secrets may not be detected.
- Directory scanning supports selected file extensions.
- Matched values are intentionally redacted for security.

## Security

Only scan files you own or have authorization to inspect.
Never upload real credentials to GitHub.