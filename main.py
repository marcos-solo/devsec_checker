import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from checks import config, dependencies, osv, secrets
from ignore import load_ignore_patterns
from models import Finding, SEVERITY_ORDER
from report import build_report_data, summarize_categories, summarize_severities, write_report
from sbom import build_cyclonedx_sbom, write_sbom

AVAILABLE_CHECKS = ("secrets", "config", "deps")
GIT_URL_PREFIXES = ("https://", "http://", "ssh://", "git://", "git@")


def is_git_url(target: str) -> bool:
    s = target.strip()
    if not s or s.startswith("-"):
        return False
    return s.lower().startswith(GIT_URL_PREFIXES)


def repo_name_from_target(target: str) -> str:
    cleaned = target.strip().rstrip("/\\")
    if is_git_url(cleaned):
        last = cleaned.replace("\\", "/").rsplit("/", 1)[-1]
        if ":" in last and last.startswith("git@"):
            last = last.rsplit(":", 1)[-1]
        name = last[:-4] if last.lower().endswith(".git") else last
    else:
        name = Path(cleaned).resolve().name
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")
    return safe or "repo"


def _remove_readonly(func, path, _exc_info) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


@contextmanager
def prepare_target(target: str, git_history: bool = False, max_commits: int = 50):
    """Yield (local_path, display_target). Clones remote Git repos into a temp dir and cleans up."""
    if not is_git_url(target):
        local = Path(target).resolve()
        if not local.exists() or not local.is_dir():
            raise FileNotFoundError(f"Target directory not found: {local}")
        yield local, str(local)
        return

    tmp_dir = tempfile.mkdtemp(prefix="devsec_scan_")
    clone_dest = Path(tmp_dir) / repo_name_from_target(target)
    cmd = ["git", "clone"]
    if git_history:
        cmd.extend(["--depth", str(max(1, int(max_commits)))])
    else:
        cmd.extend(["--depth", "1"])
    cmd.extend(["--", target.strip(), str(clone_dest)])

    print(f"[*] Cloning repository: {target.strip()} ...")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=180,
            shell=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "git clone failed").strip()
            raise RuntimeError(f"Failed to clone repository: {detail}")
        yield clone_dest, target.strip()
    finally:
        shutil.rmtree(tmp_dir, onexc=_remove_readonly)


def resolve_checks(raw: str) -> list[str]:
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    if "all" in tokens:
        return list(AVAILABLE_CHECKS)
    return tokens


def should_fail(findings: list[Finding], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on.lower()]
    return any(SEVERITY_ORDER.get(f.severity.lower(), 0) >= threshold for f in findings)


def print_finding(f: Finding) -> None:
    loc = f.file
    if f.line:
        loc += f":{f.line}"
    if f.commit:
        loc += f" (commit {f.commit})"
    print(f"  [{f.severity.upper()}] {f.rule_id} ({f.category}) - {f.title}")
    print(f"         location    : {loc}")
    print(f"         evidence    : {f.evidence}")
    if f.remediation:
        print(f"         remediation : {f.remediation}")


def run_scan(
    target_path: Path,
    checks: list[str],
    enable_entropy: bool = True,
    git_history: bool = False,
    max_commits: int = 50,
    offline: bool = False,
    sbom_path: str | None = None,
) -> tuple[list[Finding], int]:
    ignore_patterns = load_ignore_patterns(target_path)
    findings: list[Finding] = []
    package_count = 0

    for check_name in checks:
        if check_name not in AVAILABLE_CHECKS:
            print(f"[!] Unknown check: {check_name}")
            continue

        if check_name == "secrets":
            print("[*] Scanning files for hardcoded secrets...")
            found = secrets.scan_directory(
                target_path,
                ignore_patterns=ignore_patterns,
                enable_entropy=enable_entropy,
            )
            if git_history:
                print(f"[*] Scanning last {max_commits} git commits for leaked secrets...")
                found.extend(secrets.scan_git_history(
                    target_path,
                    max_commits=max_commits,
                    ignore_patterns=ignore_patterns,
                    enable_entropy=enable_entropy,
                ))
            findings.extend(found)
            print(f"    -> {len(found)} secret finding(s)")

        elif check_name == "config":
            print("[*] Checking .env, Dockerfile, and Compose configurations...")
            found = config.scan_directory(target_path, ignore_patterns=ignore_patterns)
            findings.extend(found)
            print(f"    -> {len(found)} config finding(s)")

        elif check_name == "deps":
            print("[*] Parsing dependency manifests and lockfiles...")
            packages = dependencies.collect_packages(target_path, ignore_patterns=ignore_patterns)
            package_count = len(packages)
            print(f"    -> {package_count} unique package(s) inventoried")

            if sbom_path:
                sbom = build_cyclonedx_sbom(target_path.name, packages)
                saved = write_sbom(sbom, sbom_path)
                print(f"    -> CycloneDX 1.5 SBOM saved to {saved}")

            if offline:
                print("    -> Skipping OSV vulnerability lookup (--offline)")
            elif packages:
                print("[*] Querying OSV API for known vulnerabilities...")
                vuln_findings, skipped, err = osv.query_osv_vulnerabilities(packages)
                if skipped:
                    print(f"    -> Skipped {skipped} package(s) without an exact/parsed version")
                if err:
                    print(f"[!] OSV API warning: {err}")
                findings.extend(vuln_findings)
                print(f"    -> {len(vuln_findings)} dependency vulnerability finding(s)")

    return findings, package_count


def print_summary(
    display_target: str,
    checks: list[str],
    findings: list[Finding],
    package_count: int,
    duration: float,
    output_path: str | None = None,
    fmt: str | None = None,
) -> None:
    if findings:
        print("\n=== Findings ===")
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity.lower(), 0), reverse=True):
            print_finding(f)

    sev_summary = summarize_severities(findings)
    cat_summary = summarize_categories(findings)
    print(f"\n[*] Total: {len(findings)} finding(s) across {package_count} package(s) in {duration:.2f}s")
    print(
        f"    severity : critical={sev_summary['critical']} high={sev_summary['high']} "
        f"medium={sev_summary['medium']} low={sev_summary['low']} info={sev_summary['info']}"
    )
    print(
        f"    category : secret={cat_summary['secret']} config={cat_summary['config']} "
        f"dependency={cat_summary['dependency']}"
    )

    if output_path:
        report = build_report_data(display_target, checks, findings, package_count, duration)
        saved = write_report(report, output_path, fmt=fmt)
        print(f"[*] Report saved to {saved}")


def run_interactive() -> int:
    print("\n=== DevSec Repository Scanner ===")
    while True:
        target = input("Enter Git repository URL or local folder path (0 to exit): ").strip()
        if target == "0":
            print("[*] Bye.")
            return 0
        if not target:
            print("[!] Please enter a Git URL (e.g. https://github.com/user/repo.git) or local path.")
            continue
        if target.startswith("-"):
            print("[!] Invalid repository path or URL.")
            continue
        break

    history_ans = input("Scan recent git commit history for leaked secrets? [Y/n]: ").strip().lower()
    git_history = history_ans not in ("n", "no")

    repo_name = repo_name_from_target(target)
    default_report = f"{repo_name}_report.html"
    report_input = input(f"Report output file (default {default_report}): ").strip()
    output_path = report_input or default_report

    sbom_input = input("Save CycloneDX SBOM file? (e.g. sbom.json, Enter to skip): ").strip()
    sbom_path = sbom_input or None

    checks = list(AVAILABLE_CHECKS)
    start = time.monotonic()
    try:
        with prepare_target(target, git_history=git_history, max_commits=50) as (local_path, display_target):
            print(f"[*] Target: {display_target}")
            findings, package_count = run_scan(
                target_path=local_path,
                checks=checks,
                enable_entropy=True,
                git_history=git_history,
                max_commits=50,
                offline=False,
                sbom_path=sbom_path,
            )
    except (FileNotFoundError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"[!] {exc}")
        return 1

    duration = time.monotonic() - start
    print_summary(display_target, checks, findings, package_count, duration, output_path=output_path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AppSec / DevSecOps checker: secrets, container configs, CycloneDX SBOM, and OSV vulnerability audit."
    )
    parser.add_argument("path", help="Git repository URL or local project directory to scan")
    parser.add_argument(
        "--checks",
        default="all",
        help="Comma-separated checks or 'all' (available: secrets, config, deps)",
    )
    parser.add_argument("--no-entropy", action="store_true", help="Disable Shannon entropy secret detection")
    parser.add_argument("--git-history", action="store_true", help="Also scan recent git commit diffs for secrets")
    parser.add_argument("--max-commits", type=int, default=50, help="Max git commits to scan with --git-history")
    parser.add_argument("--offline", action="store_true", help="Skip online OSV API vulnerability lookup")
    parser.add_argument("--sbom", help="Write CycloneDX 1.5 JSON SBOM to file path")
    parser.add_argument("--output", help="Write scan report to file path")
    parser.add_argument("--format", choices=["json", "md", "html"], help="Report format (inferred from --output)")
    parser.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        help="Exit with status 1 if any finding meets or exceeds this severity",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        if len(sys.argv) <= 1:
            return run_interactive()
        argv = sys.argv[1:]

    parser = build_parser()
    args = parser.parse_args(argv)

    checks = resolve_checks(args.checks)
    start = time.monotonic()
    try:
        with prepare_target(args.path, git_history=args.git_history, max_commits=args.max_commits) as (local_path, display_target):
            print(f"[*] Target: {display_target}")
            findings, package_count = run_scan(
                target_path=local_path,
                checks=checks,
                enable_entropy=not args.no_entropy,
                git_history=args.git_history,
                max_commits=args.max_commits,
                offline=args.offline,
                sbom_path=args.sbom,
            )
    except FileNotFoundError as exc:
        print(f"[!] {exc}")
        return 2
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"[!] {exc}")
        return 1

    duration = time.monotonic() - start
    print_summary(display_target, checks, findings, package_count, duration, output_path=args.output, fmt=args.format)

    if should_fail(findings, args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
