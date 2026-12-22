from pathlib import Path
import re

from ignore import has_inline_ignore, iter_project_files
from models import Finding

SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist")
SENSITIVE_ENV_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)")
REMOTE_URL_RE = re.compile(r"https?://", re.IGNORECASE)
PIPE_TO_SHELL_RE = re.compile(r"\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash|zsh)\b", re.IGNORECASE)
SENSITIVE_PORTS_RE = re.compile(r"""['"]?0\.0\.0\.0:(3306|5432|6379|27017|9200|2375)\b""")


def _check_env_file(rel_path: str) -> list[Finding]:
    name = Path(rel_path).name.lower()
    if name == ".env" or (name.startswith(".env.") and not name.endswith(SAFE_ENV_SUFFIXES)):
        return [Finding(
            category="config",
            rule_id="CFG001",
            title="Environment File Present",
            file=rel_path,
            severity="medium",
            evidence=f"Found '{name}' in repository; verify it is listed in .gitignore and not committed.",
            remediation="Add .env* to .gitignore and provide a sanitized .env.example template instead.",
        )]
    return []


def check_dockerfile_text(content: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    has_user = False
    last_user = None
    has_from = False

    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or has_inline_ignore(stripped):
            continue

        upper = stripped.upper()
        if upper.startswith("FROM "):
            has_from = True
            parts = stripped.split()
            if len(parts) >= 2:
                image = parts[1]
                # Skip stage references like "scratch" or digest-pinned images
                if image.lower() != "scratch" and "@sha256:" not in image.lower():
                    if image.lower().endswith(":latest") or ":" not in image.split("/")[-1]:
                        findings.append(Finding(
                            category="config",
                            rule_id="CFG002",
                            title="Unpinned Container Base Image",
                            file=rel_path,
                            line=idx,
                            severity="medium",
                            evidence=f"Base image '{image}' uses :latest or has no explicit tag/digest.",
                            remediation="Pin the base image to an immutable version tag or SHA-256 digest.",
                        ))

        elif upper.startswith("USER "):
            has_user = True
            last_user = stripped.split(None, 1)[1].strip()

        elif upper.startswith(("ENV ", "ARG ")):
            key_part = stripped.split(None, 1)[1].split("=", 1)[0].split()[0]
            if SENSITIVE_ENV_KEY_RE.search(key_part):
                findings.append(Finding(
                    category="config",
                    rule_id="CFG003",
                    title="Potential Secret in Dockerfile ARG/ENV",
                    file=rel_path,
                    line=idx,
                    severity="high",
                    evidence=f"Instruction defines potentially sensitive variable '{key_part}'.",
                    remediation="Inject secrets at runtime via orchestrator secrets or BuildKit --mount=type=secret.",
                ))

        elif upper.startswith("ADD "):
            parts = stripped.split()
            if len(parts) >= 2 and REMOTE_URL_RE.match(parts[1]):
                findings.append(Finding(
                    category="config",
                    rule_id="CFG004",
                    title="Dockerfile ADD Fetches Remote URL",
                    file=rel_path,
                    line=idx,
                    severity="low",
                    evidence=f"ADD downloads remote content directly: '{parts[1]}'.",
                    remediation="Use curl/wget in a RUN layer with checksum verification instead of ADD.",
                ))

        if PIPE_TO_SHELL_RE.search(stripped):
            findings.append(Finding(
                category="config",
                rule_id="CFG005",
                title="Pipe-to-Shell Execution",
                file=rel_path,
                line=idx,
                severity="medium",
                evidence="Downloads a remote script and pipes it directly into a shell.",
                remediation="Download the script, verify its checksum/signature, then execute it.",
            ))

    if has_from and (not has_user or (last_user and last_user.lower() in ("root", "0"))):
        findings.append(Finding(
            category="config",
            rule_id="CFG006",
            title="Container Runs as Root",
            file=rel_path,
            severity="medium",
            evidence="Dockerfile does not switch to a non-root USER." if not has_user else f"Final USER is '{last_user}'.",
            remediation="Create and switch to a dedicated non-root user via the USER instruction.",
        ))

    return findings


def check_compose_yaml_text(content: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or has_inline_ignore(stripped):
            continue
        lower = stripped.lower()

        if re.match(r"^privileged\s*:\s*true\b", lower):
            findings.append(Finding(
                category="config",
                rule_id="CFG007",
                title="Privileged Container Enabled",
                file=rel_path,
                line=idx,
                severity="high",
                evidence="Container configuration sets 'privileged: true'.",
                remediation="Remove privileged mode and grant only the minimal Linux capabilities required.",
            ))

        if re.match(r"^network_mode\s*:\s*['\"]?host['\"]?\b", lower):
            findings.append(Finding(
                category="config",
                rule_id="CFG008",
                title="Host Network Mode Enabled",
                file=rel_path,
                line=idx,
                severity="medium",
                evidence="Container shares the host network namespace ('network_mode: host').",
                remediation="Use an isolated Docker bridge network and publish only required ports.",
            ))

        if "/var/run/docker.sock" in lower:
            findings.append(Finding(
                category="config",
                rule_id="CFG009",
                title="Docker Socket Mounted",
                file=rel_path,
                line=idx,
                severity="high",
                evidence="Mounts '/var/run/docker.sock', granting host-equivalent container control.",
                remediation="Avoid mounting the Docker socket; use a restricted proxy if Docker API access is needed.",
            ))

        port_match = SENSITIVE_PORTS_RE.search(stripped)
        if port_match:
            findings.append(Finding(
                category="config",
                rule_id="CFG010",
                title="Database/Internal Port Exposed on All Interfaces",
                file=rel_path,
                line=idx,
                severity="medium",
                evidence=f"Service port {port_match.group(1)} is bound to 0.0.0.0.",
                remediation="Bind to 127.0.0.1 or remove host port publishing and use internal networks.",
            ))

    return findings


def scan_directory(root: Path, ignore_patterns: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for full_path, rel_path in iter_project_files(
        root,
        ignore_patterns=ignore_patterns,
        skip_lockfiles=True,
    ):
        name_lower = full_path.name.lower()
        env_findings = _check_env_file(rel_path)
        if env_findings:
            findings.extend(env_findings)

        is_dockerfile = name_lower == "dockerfile" or name_lower.startswith("dockerfile.") or name_lower.endswith(".dockerfile")
        is_compose = (
            ("compose" in name_lower)
            and name_lower.endswith((".yml", ".yaml"))
        )
        if not (is_dockerfile or is_compose):
            continue

        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if is_dockerfile:
            findings.extend(check_dockerfile_text(content, rel_path))
        if is_compose:
            findings.extend(check_compose_yaml_text(content, rel_path))

    return findings
