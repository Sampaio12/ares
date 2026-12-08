"""Security Scanner — static analysis of Python code (stdlib only).

Pattern-based rules adapted from the nox-shield rule set, with
severity classification. This is a first-pass scanner, not a full
SAST engine: it flags classic patterns for human review.
No code is executed during scanning.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

RULES = [
    ("SEC001", "critical", r"(?i)(password|secret|api[_-]?key|token)\s*=\s*['\"][^'\"]{4,}['\"]",
     "Hardcoded secret / password / API key", "Move the secret to an environment variable or a vault."),
    ("SEC002", "critical", r"\beval\s*\(", "Dynamic code execution (eval)", "Do not use eval on untrusted input."),
    ("SEC003", "critical", r"\bexec\s*\(", "Dynamic code execution (exec)", "Do not use exec on untrusted input."),
    ("SEC004", "critical", r"pickle\.(loads|load)\s*\(", "Unsafe deserialisation (pickle)", "Never unpickle untrusted data."),
    ("SEC005", "high", r"os\.system\s*\(", "Command injection (os.system)", "Use subprocess with a list of arguments and shell=False."),
    ("SEC006", "high", r"subprocess\.[A-Za-z]+\([^)]*shell\s*=\s*True", "Command injection (shell=True)", "Remove shell=True and pass arguments as a list."),
    ("SEC007", "high", r"(?i)select\s+.*\+\s*|f['\"]select\s", "Possible SQL injection (string-built query)", "Use parameterised queries."),
    ("SEC008", "high", r"hashlib\.(md5|sha1)\s*\(", "Weak hash (MD5/SHA1)", "Use SHA-256 or stronger for security purposes."),
    ("SEC009", "high", r"random\.(random|randint|choice)\s*\(", "Weak randomness (random module)", "Use the secrets module for security purposes."),
    ("SEC010", "medium", r"requests\.(get|post)\([^)]*verify\s*=\s*False", "TLS verification disabled", "Do not disable TLS verification."),
    ("SEC011", "medium", r"debug\s*=\s*True", "Debug mode enabled", "Never run debug mode in production."),
    ("SEC012", "medium", r"yaml\.load\s*\(", "Unsafe YAML loading", "Use yaml.safe_load."),
    ("SEC013", "medium", r"(?i)verify\s*=\s*False", "TLS verification disabled", "Do not disable TLS verification."),
    ("SEC014", "low", r"http://", "Plain HTTP URL", "Prefer HTTPS."),
    ("SEC015", "low", r"#\s*TODO.*(password|secret|fix)", "TODO mentioning a secret", "Remove secrets and TODOs about them before committing."),
]


def _has_external_http_url(line: str) -> bool:
    """Return true only for explicit non-loopback HTTP URLs."""
    for raw_url in re.findall(r"""(?i)http://[^\\s'"<>]+""", line):
        try:
            parsed = urlsplit(raw_url.rstrip(".,);]"))
            host = parsed.hostname
        except ValueError:
            continue
        if parsed.scheme.lower() != "http" or not host:
            continue
        host = host.lower().rstrip(".")
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
            continue
        try:
            if ipaddress.ip_address(host).is_loopback:
                continue
        except ValueError:
            pass
        return True
    return False

def scan_text(source: str, filename: str = "<input>") -> list[dict]:
    findings = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for rule_id, severity, pattern, message, fix in RULES:
            if rule_id == "SEC014":
                if "# nosec SEC014" in line or not _has_external_http_url(line):
                    continue
            if re.search(pattern, line):
                findings.append({
                    "rule_id": rule_id, "severity": severity,
                    "file": filename, "line": lineno,
                    "message": message, "fix": fix,
                    "code": line.strip()[:120],
                })
    return findings


def scan_file(path: str) -> list[dict]:
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return scan_text(fh.read(), filename=path)
