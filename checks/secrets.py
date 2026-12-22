from collections import Counter
import math
import os
from pathlib import Path
import re
import subprocess

from ignore import has_inline_ignore, is_ignored, iter_project_files
from models import Finding

SECRET_RULES = [
    (
        "SEC001",
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "critical",
        "Revoke the key in IAM, rotate credentials, and use IAM roles or AWS Secrets Manager.",
    ),
    (
        "SEC002",
        "GitHub Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        "critical",
        "Revoke the token in GitHub Settings and replace with a short-lived secret or CI variable.",
    ),
    (
        "SEC003",
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b"),
        "high",
        "Revoke the Slack token and store replacements in a secrets manager or CI secret store.",
    ),
    (
        "SEC004",
        "Stripe Live Secret Key",
        re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"),
        "critical",
        "Roll the Stripe API key immediately and inject it via environment variables at runtime.",
    ),
    (
        "SEC005",
        "Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "high",
        "Rotate the API key, restrict it by referrer/API scope, and avoid committing it to source.",
    ),
    (
        "SEC006",
        "Private Key Material",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        "critical",
        "Remove the private key from version control, rotate the keypair, and purge git history.",
    ),
    (
        "SEC007",
        "Hardcoded Database Credentials",
        re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s/'\"]+@[^\s'\"]+)", re.IGNORECASE),
        "high",
        "Move database credentials to environment variables or a secret manager and rotate the password.",
    ),
    (
        "SEC008",
        "Hardcoded AWS Secret Assignment",
        re.compile(r"""(?i)\baws_secret_access_key\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"""),
        "critical",
        "Rotate the AWS secret access key and migrate to IAM roles or AWS Secrets Manager.",
    ),
    (
        "SEC009",
        "Generic Secret / API Key Assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\b\s*[:=]\s*['"]([A-Za-z0-9_\-+/=.$!@#%^&*]{12,})['"]"""
        ),
        "medium",
        "Avoid hardcoding credentials in source; load them from environment variables or a vault.",
    ),
]

GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:[a-z_][a-z0-9_]*(?:key|token|secret|password|cred|auth|bearer)[a-z0-9_]*)\b\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{20,})['"]"""
)

PLACEHOLDER_PATTERNS = (
    re.compile(r"(?i)^(your|my|sample|example|dummy|test|fake|changeme|placeholder|replace|insert|redacted|todo|none|null|undefined)"),
    re.compile(r"(?i)(example|placeholder|changeme|your[_-]|xxx+|000000+|\*\*\*+)"),
    re.compile(r"^<.*>$"),
    re.compile(r"^\$\{.*\}$"),
    re.compile(r"^\{\{.*\}\}$"),
    re.compile(r"^env\(", re.IGNORECASE),
    re.compile(r"^os\.(?:environ|getenv)", re.IGNORECASE),
    re.compile(r"^https?://", re.IGNORECASE),
    re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE),
)

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(value: str) -> str:
    if not value:
        return "****"
    if value.startswith("-----BEGIN "):
        return "-----BEGIN ... PRIVATE KEY-----"
    if "://" in value and "@" in value:
        scheme, rest = value.split("://", 1)
        creds, host = rest.rsplit("@", 1)
        user = creds.split(":", 1)[0]
        return f"{scheme}://{user}:****@{host}"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if len(set(stripped)) <= 2:
        return True
    if any(pat.search(stripped) for pat in PLACEHOLDER_PATTERNS):
        return True
    return False


def _is_high_entropy_secret(value: str) -> tuple[bool, float]:
    entropy = shannon_entropy(value)
    if HEX_RE.match(value):
        return entropy >= 3.3 and len(value) >= 32, entropy
    return entropy >= 4.5 and len(value) >= 20, entropy


def scan_line(
    line: str,
    rel_path: str,
    line_no: int | None = None,
    commit: str | None = None,
    enable_entropy: bool = True,
) -> list[Finding]:
    if has_inline_ignore(line):
        return []

    findings: list[Finding] = []
    matched_values: set[str] = set()

    for rule_id, title, regex, severity, remediation in SECRET_RULES:
        for match in regex.finditer(line):
            secret_val = match.group(1) if match.groups() else match.group(0)
            if rule_id != "SEC006" and is_placeholder(secret_val):
                continue
            matched_values.add(secret_val)
            findings.append(Finding(
                category="secret",
                rule_id=rule_id,
                title=title,
                file=rel_path,
                line=line_no,
                commit=commit,
                severity=severity,
                evidence=f"Matched {title} pattern: {redact_secret(secret_val)}",
                remediation=remediation,
            ))

    if enable_entropy:
        for match in GENERIC_ASSIGNMENT_RE.finditer(line):
            candidate = match.group(1)
            if candidate in matched_values or is_placeholder(candidate):
                continue
            # Skip file-path-like values
            if candidate.count("/") >= 2 and not candidate.endswith("="):
                continue
            is_risky, entropy = _is_high_entropy_secret(candidate)
            if is_risky:
                matched_values.add(candidate)
                findings.append(Finding(
                    category="secret",
                    rule_id="SEC010",
                    title="High-Entropy Assigned Secret",
                    file=rel_path,
                    line=line_no,
                    commit=commit,
                    severity="medium",
                    evidence=f"High-entropy value (entropy={entropy:.2f}): {redact_secret(candidate)}",
                    remediation="Verify whether this is a real credential; if so, rotate it and use a secrets manager.",
                    metadata={"entropy": round(entropy, 2)},
                ))

    return findings


def scan_text(
    text: str,
    rel_path: str,
    enable_entropy: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        findings.extend(scan_line(line, rel_path, line_no=idx, enable_entropy=enable_entropy))
    return findings


def scan_directory(
    root: Path,
    ignore_patterns: list[str] | None = None,
    enable_entropy: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    for full_path, rel_path in iter_project_files(
        root,
        ignore_patterns=ignore_patterns,
        skip_lockfiles=True,
    ):
        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(content, rel_path, enable_entropy=enable_entropy))
    return findings


def parse_git_log_patch(patch_text: str, ignore_patterns: list[str] | None = None, enable_entropy: bool = True) -> list[Finding]:
    """Scan added lines from `git log -p --no-color -U0 --pretty=format:__COMMIT__%h`."""
    patterns = ignore_patterns or []
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    current_commit: str | None = None
    current_file: str | None = None

    for raw in patch_text.splitlines():
        if raw.startswith("__COMMIT__"):
            current_commit = raw[len("__COMMIT__"):].strip()
            current_file = None
        elif raw.startswith("+++ b/"):
            current_file = raw[6:].strip()
        elif raw.startswith("+++ /dev/null"):
            current_file = None
        elif raw.startswith("+") and not raw.startswith("+++") and current_file:
            if is_ignored(current_file, patterns):
                continue
            added_line = raw[1:]
            for f in scan_line(added_line, current_file, commit=current_commit, enable_entropy=enable_entropy):
                dedup = (f.rule_id, f.file, f.evidence)
                if dedup not in seen_keys:
                    seen_keys.add(dedup)
                    findings.append(f)

    return findings


def scan_git_history(
    root: Path,
    max_commits: int = 50,
    ignore_patterns: list[str] | None = None,
    enable_entropy: bool = True,
) -> list[Finding]:
    if not (root / ".git").exists():
        return []
    cmd = [
        "git",
        "-C",
        str(root),
        "log",
        f"-n{int(max_commits)}",
        "-p",
        "--no-color",
        "-U0",
        "--pretty=format:__COMMIT__%h",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=30,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    return parse_git_log_patch(proc.stdout, ignore_patterns=ignore_patterns, enable_entropy=enable_entropy)
