# DevSec Checker (Secrets, Config, SBOM & Dependency Audit)

An AppSec / DevSecOps CLI tool that combines:

1. **Secrets Leak Detector** — Regex rules + Shannon entropy analysis across source files and optional git commit history, with automatic redaction, placeholder filtering, inline `# nosecret` allowlists, and `.devsecignore` support.
2. **Container & Environment Config Checks** — Flags committed `.env` files and common `Dockerfile` / `docker-compose.yml` misconfigurations (root user, unpinned images, secrets in `ARG`/`ENV`, pipe-to-shell, `privileged: true`, `network_mode: host`, Docker socket mounts, exposed database ports).
3. **Dependency & CycloneDX SBOM Risk Checker** — Parses `requirements.txt`, `pyproject.toml`, `package.json`, and `package-lock.json` (v1/v2/v3), exports a **CycloneDX 1.5 JSON SBOM**, and queries the public **OSV API** (`api.osv.dev`) for known CVEs with `--offline` support.
4. **CI-Friendly Reporting** — Outputs JSON, Markdown, or HTML reports and returns exit code `1` when findings meet `--fail-on`.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Interactive Mode

Run without arguments to be prompted for a Git repository URL (or local folder path), optional git history scanning, report output file (defaults to `<repo>_report.html`), and optional CycloneDX SBOM export:

```bash
python main.py
```

Remote Git repositories are cloned into a temporary directory and automatically cleaned up after scanning.

### CLI Mode

```bash
# Scan a remote Git repository directly
python main.py https://github.com/user/repo.git --git-history --output report.html

# Scan a local project, export CycloneDX SBOM + HTML report, fail CI on high/critical
python main.py ../scanner --sbom sbom.json --output report.html --fail-on high

# Offline mode (skip OSV network calls)
python main.py . --offline --sbom sbom.json

# Include recent git history in secret scanning
python main.py . --checks secrets --git-history --max-commits 50

# Disable entropy check if reviewing noisy generated files
python main.py . --checks secrets --no-entropy
```

## Suppressing False Positives

- **Inline:** Add `# nosecret` (or `// nosecret`, `devsec:ignore`, `pragma: allowlist secret`) on the line.
- **File/path ignore:** Add glob patterns to a `.devsecignore` file at the project root.

## Running Tests

```bash
python -m unittest discover -s tests -v
```
