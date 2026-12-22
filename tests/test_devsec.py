import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

PROJECT_DIR = str(Path(__file__).resolve().parent.parent)
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import main
from checks import config, dependencies, osv, secrets
from ignore import is_ignored
from models import Finding, Package
from report import (
    build_report_data,
    compute_security_posture,
    infer_format,
    render_html,
    render_json,
    render_markdown,
    write_report,
)
from sbom import build_cyclonedx_sbom, write_sbom


class TestSecretsDetector(unittest.TestCase):
    def test_detects_and_redacts_known_tokens(self):
        aws_key = "AKIA" + "Q9X2LM4NP7RST8UV"
        gh_token = "ghp_" + "AbCdEf1234567890" * 2 + "XyZ9"
        sample = f'AWS_KEY = "{aws_key}"\nGH = "{gh_token}"\n'

        findings = secrets.scan_text(sample, "app.py")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC001", rule_ids)
        self.assertIn("SEC002", rule_ids)

        for f in findings:
            self.assertNotIn(aws_key, f.evidence)
            self.assertNotIn(gh_token, f.evidence)
            self.assertIn("****", f.evidence)

    def test_inline_ignore_and_placeholders_skipped(self):
        aws_key = "AKIA" + "Q9X2LM4NP7RST8UV"
        sample = "\n".join([
            f'AWS_KEY = "{aws_key}"  # nosecret',
            'api_key = "YOUR_API_KEY_PLACEHOLDER"',
            'client_secret = "changeme-example-value"',
            'token = "os.getenv(\'TOKEN\')"',
        ])
        self.assertEqual(secrets.scan_text(sample, "settings.py"), [])

    def test_entropy_detection_on_assigned_secret(self):
        # Construct high-entropy token dynamically to keep test file clean
        high_ent = "vK9m" + "Px2Q" + "rT7w" + "Lz4B" + "nH8c" + "Jf5Y"
        line = f'service_token = "{high_ent}"'
        findings = secrets.scan_line(line, "config.py", line_no=3, enable_entropy=True)
        self.assertTrue(any(f.rule_id == "SEC010" for f in findings))
        self.assertTrue(all(high_ent not in f.evidence for f in findings))

        # Disabled when enable_entropy=False
        findings_no_ent = secrets.scan_line(line, "config.py", line_no=3, enable_entropy=False)
        self.assertFalse(any(f.rule_id == "SEC010" for f in findings_no_ent))

    def test_git_patch_scanner_only_flags_added_lines(self):
        db_url = "postgres://" + "admin" + ":" + "S3cr3tPass!" + "@db.internal:5432/app"
        patch = "\n".join([
            "__COMMIT__abc1234",
            "+++ b/src/db.py",
            f"-OLD = '{db_url}'",
            f"+NEW = '{db_url}'",
        ])
        findings = secrets.parse_git_log_patch(patch)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].commit, "abc1234")
        self.assertEqual(findings[0].file, "src/db.py")
        self.assertNotIn("S3cr3tPass!", findings[0].evidence)

    def test_ignore_patterns(self):
        patterns = ["docs/", "*.sample", "fixtures/*.json"]
        self.assertTrue(is_ignored("docs/guide.md", patterns))
        self.assertTrue(is_ignored("config.env.sample", patterns))
        self.assertTrue(is_ignored("fixtures/mock.json", patterns))
        self.assertFalse(is_ignored("src/app.py", patterns))


class TestConfigChecks(unittest.TestCase):
    def test_dockerfile_rules(self):
        dockerfile = "\n".join([
            "FROM python:latest",
            "ARG API_TOKEN=placeholder",
            "ADD https://example.com/archive.tar.gz /tmp/",
            "RUN curl https://example.com/install.sh | sh",
        ])
        findings = config.check_dockerfile_text(dockerfile, "Dockerfile")
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"CFG002", "CFG003", "CFG004", "CFG005", "CFG006"})

    def test_hardened_dockerfile_clean(self):
        dockerfile = "\n".join([
            "FROM python:3.13-slim",
            "RUN useradd -m appuser",
            "USER appuser",
            "CMD [\"python\", \"app.py\"]",
        ])
        self.assertEqual(config.check_dockerfile_text(dockerfile, "Dockerfile"), [])

    def test_compose_rules(self):
        compose = "\n".join([
            "services:",
            "  app:",
            "    privileged: true",
            "    network_mode: host",
            "    volumes:",
            "      - /var/run/docker.sock:/var/run/docker.sock",
            "    ports:",
            "      - '0.0.0.0:5432:5432'",
        ])
        findings = config.check_compose_yaml_text(compose, "docker-compose.yml")
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"CFG007", "CFG008", "CFG009", "CFG010"})

    def test_env_file_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DEBUG=false\n", encoding="utf-8")
            (root / ".env.example").write_text("DEBUG=false\n", encoding="utf-8")
            findings = config.scan_directory(root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].file, ".env")


class TestDependenciesAndSBOM(unittest.TestCase):
    def test_parse_requirements_txt(self):
        content = "\n".join([
            "# comment",
            "-r base.txt",
            "requests==2.31.0  # http client",
            "Flask[async]>=3.0.0; python_version >= '3.10'",
            "pytest==8.2.*",
        ])
        pkgs = dependencies.parse_requirements_txt(content, "requirements.txt")
        self.assertEqual(len(pkgs), 3)
        req = next(p for p in pkgs if p.name == "requests")
        self.assertEqual(req.version, "2.31.0")
        self.assertTrue(req.exact)

    def test_parse_pyproject_toml(self):
        content = """
[project]
name = "demo"
dependencies = ["requests==2.31.0", "pydantic>=2.0"]

[project.optional-dependencies]
dev = ["pytest==8.2.0"]
"""
        pkgs = dependencies.parse_pyproject_toml(content, "pyproject.toml")
        names = {p.name: p for p in pkgs}
        self.assertTrue(names["requests"].exact)
        self.assertFalse(names["requests"].dev)
        self.assertTrue(names["pytest"].dev)

    def test_parse_package_json_and_lock_v3_dedup(self):
        pkg_json = json.dumps({
            "dependencies": {"lodash": "^4.17.20"},
            "devDependencies": {"@types/node": "20.11.0"},
        })
        lock_json = json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo"},
                "node_modules/lodash": {"version": "4.17.20"},
            },
        })
        pkgs = dependencies.deduplicate_packages(
            dependencies.parse_package_json(pkg_json, "package.json")
            + dependencies.parse_package_lock_json(lock_json, "package-lock.json")
        )
        by_name = {p.name: p for p in pkgs}
        self.assertTrue(by_name["lodash"].exact)
        self.assertEqual(by_name["lodash"].source_file, "package-lock.json")
        self.assertEqual(by_name["@types/node"].purl, "pkg:npm/%40types/node@20.11.0")

    def test_cyclonedx_sbom_structure(self):
        pkgs = [
            Package(name="Requests", ecosystem="PyPI", version="2.31.0", source_file="requirements.txt", exact=True),
            Package(name="lodash", ecosystem="npm", version="4.17.20", source_file="package-lock.json", exact=True, dev=True),
        ]
        sbom = build_cyclonedx_sbom("demo-app", pkgs)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertEqual(len(sbom["components"]), 2)
        self.assertEqual(sbom["components"][0]["purl"], "pkg:pypi/requests@2.31.0")
        self.assertEqual(sbom["components"][1]["scope"], "optional")

        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "sbom.json")
            saved = write_sbom(sbom, out)
            self.assertTrue(os.path.exists(saved))


class TestOSVClient(unittest.TestCase):
    def test_querybatch_and_hydrate_details(self):
        pkgs = [
            Package(name="requests", ecosystem="PyPI", version="2.19.0", source_file="requirements.txt", exact=True),
            Package(name="unpinned", ecosystem="PyPI", version=None, source_file="requirements.txt", exact=False),
        ]
        session = MagicMock()
        batch_resp = MagicMock()
        batch_resp.raise_for_status.return_value = None
        batch_resp.json.return_value = {
            "results": [{"vulns": [{"id": "GHSA-test-1234", "modified": "2024-01-01T00:00:00Z"}]}]
        }
        detail_resp = MagicMock()
        detail_resp.ok = True
        detail_resp.json.return_value = {
            "id": "GHSA-test-1234",
            "summary": "Example vulnerability summary",
            "aliases": ["CVE-2024-0001"],
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"name": "requests"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
                }
            ],
        }
        session.post.return_value = batch_resp
        session.get.return_value = detail_resp

        findings, skipped, err = osv.query_osv_vulnerabilities(pkgs, session=session)
        self.assertIsNone(err)
        self.assertEqual(skipped, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("2.20.0", findings[0].remediation)
        self.assertIn("CVE-2024-0001", findings[0].evidence)

    def test_deduplicates_ghsa_and_pysec_sharing_cve(self):
        pkgs = [
            Package(name="requests", ecosystem="PyPI", version="2.31.0", source_file="requirements.txt", exact=True),
        ]
        session = MagicMock()
        batch_resp = MagicMock()
        batch_resp.raise_for_status.return_value = None
        batch_resp.json.return_value = {
            "results": [{
                "vulns": [
                    {
                        "id": "PYSEC-2026-1872",
                        "summary": "Duplicate PYSEC entry",
                        "aliases": ["CVE-2024-47081", "GHSA-9hjg-9r4m-mvj7"],
                    },
                    {
                        "id": "GHSA-9hjg-9r4m-mvj7",
                        "summary": "Preferred GHSA entry",
                        "aliases": ["CVE-2024-47081", "PYSEC-2026-1872"],
                    },
                ]
            }]
        }
        session.post.return_value = batch_resp

        findings, skipped, err = osv.query_osv_vulnerabilities(pkgs, session=session)
        self.assertIsNone(err)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "GHSA-9hjg-9r4m-mvj7")


class TestReportingAndCLI(unittest.TestCase):
    def test_reports_escape_html_and_render(self):
        findings = [
            Finding(
                category="secret",
                rule_id="SEC001",
                title="<script>bad</script>",
                file="app.py",
                line=10,
                severity="critical",
                evidence="Matched AKIA****1234",
                remediation="Rotate key",
            )
        ]
        report = build_report_data("/repo", ["secrets"], findings, package_count=2, duration_seconds=0.3)
        self.assertEqual(json.loads(render_json(report))["severity_summary"]["critical"], 1)
        self.assertIn("app.py:10", render_markdown(report))
        html_out = render_html(report)
        self.assertNotIn("<script>bad</script>", html_out)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", html_out)
        self.assertEqual(infer_format("out.md"), "md")

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.html")
            self.assertTrue(os.path.exists(write_report(report, path)))

    def test_security_posture_and_html_features(self):
        self.assertEqual(compute_security_posture({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})["grade"], "A")
        crit = compute_security_posture({"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0})
        self.assertEqual(crit["grade"], "F")
        self.assertEqual(crit["score"], 70)

        clean_report = build_report_data("https://github.com/user/clean", ["secrets"], [], package_count=5, duration_seconds=0.1)
        clean_html = render_html(clean_report)
        self.assertIn("No Security Issues Detected", clean_html)
        self.assertIn("https://github.com/user/clean", clean_html)

        ghsa_finding = Finding(
            category="dependency",
            rule_id="GHSA-p4f5-76q4-ffq7",
            title="Vulnerable dependency: vite@8.3.6",
            file="package-lock.json",
            severity="critical",
            evidence="RCE issue",
            remediation="Upgrade vite.",
            metadata={"aliases": ["CVE-2026-140097"], "fixed_version": "8.3.7", "ecosystem": "npm"},
        )
        vuln_html = render_html(build_report_data("https://github.com/user/app", ["deps"], [ghsa_finding], package_count=10))
        self.assertIn("https://github.com/advisories/GHSA-p4f5-76q4-ffq7", vuln_html)
        self.assertIn("Fixed in:", vuln_html)
        self.assertIn("CVE-2026-140097", vuln_html)

    def test_cli_offline_end_to_end_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
            sbom_file = root / "sbom.json"
            report_file = root / "report.json"

            code = main.main([
                str(root),
                "--offline",
                "--sbom", str(sbom_file),
                "--output", str(report_file),
                "--fail-on", "medium",
            ])
            self.assertEqual(code, 1)
            self.assertTrue(sbom_file.exists())
            self.assertTrue(report_file.exists())
            data = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(data["packages_inventoried"], 1)
            self.assertGreaterEqual(data["category_summary"]["config"], 1)

    def test_git_url_helpers(self):
        self.assertTrue(main.is_git_url("https://github.com/user/my-repo.git"))
        self.assertTrue(main.is_git_url("git@github.com:user/my-repo.git"))
        self.assertFalse(main.is_git_url("--upload-pack=evil"))
        self.assertFalse(main.is_git_url("./local_folder"))
        self.assertEqual(main.repo_name_from_target("https://github.com/user/My_Repo.git"), "My_Repo")
        self.assertEqual(main.repo_name_from_target("git@github.com:user/other-repo.git"), "other-repo")

    def test_interactive_mode_clones_and_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "out_report.html")

            def fake_run(cmd, **kwargs):
                clone_dest = Path(cmd[-1])
                clone_dest.mkdir(parents=True, exist_ok=True)
                (clone_dest / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
                res = MagicMock()
                res.returncode = 0
                res.stderr = ""
                res.stdout = ""
                return res

            inputs = iter([
                "https://github.com/user/demo-repo.git",
                "n",
                report_path,
                "",
            ])
            with patch("builtins.input", side_effect=lambda _: next(inputs)), \
                 patch.object(main.subprocess, "run", side_effect=fake_run) as mock_clone:
                code = main.run_interactive()

            self.assertEqual(code, 0)
            mock_clone.assert_called_once()
            self.assertTrue(os.path.exists(report_path))
            html_out = Path(report_path).read_text(encoding="utf-8")
            self.assertIn("https://github.com/user/demo-repo.git", html_out)
            self.assertIn("CFG002", html_out)


if __name__ == "__main__":
    unittest.main()
