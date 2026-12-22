import datetime
import html
import json
from pathlib import Path
import re

from models import Finding, SEVERITY_ORDER

SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")
SEVERITY_PENALTIES = {
    "critical": 30,
    "high": 15,
    "medium": 7,
    "low": 2,
    "info": 0,
}


def summarize_severities(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_KEYS}
    for f in findings:
        key = f.severity.lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def summarize_categories(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {"secret": 0, "config": 0, "dependency": 0}
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1
    return counts


def compute_security_posture(severity_summary: dict[str, int]) -> dict:
    penalty = sum(
        severity_summary.get(sev, 0) * weight
        for sev, weight in SEVERITY_PENALTIES.items()
    )
    score = max(0, 100 - penalty)
    if severity_summary.get("critical", 0) > 0:
        grade = "F" if score <= 70 else "D"
        status = "ACTION REQUIRED"
    elif score >= 95:
        grade, status = "A", "PASS"
    elif score >= 85:
        grade, status = "B", "GOOD"
    elif score >= 70:
        grade, status = "C", "WARN"
    elif score >= 50:
        grade, status = "D", "WARN"
    else:
        grade, status = "F", "ACTION REQUIRED"
    return {"score": score, "grade": grade, "status": status}


def build_report_data(
    target_path: str,
    checks_run: list[str],
    findings: list[Finding],
    package_count: int = 0,
    duration_seconds: float = 0.0,
) -> dict:
    sorted_findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity.lower(), -1), f.category),
        reverse=True,
    )
    sev_summary = summarize_severities(sorted_findings)
    cat_summary = summarize_categories(sorted_findings)
    return {
        "target": target_path,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "checks": checks_run,
        "packages_inventoried": package_count,
        "duration_seconds": round(duration_seconds, 2),
        "total_findings": len(sorted_findings),
        "posture": compute_security_posture(sev_summary),
        "severity_summary": sev_summary,
        "category_summary": cat_summary,
        "findings": [f.to_dict() for f in sorted_findings],
    }


def infer_format(output_path: str) -> str:
    ext = Path(output_path).suffix.lower()
    if ext == ".json":
        return "json"
    if ext in (".md", ".markdown"):
        return "md"
    if ext in (".html", ".htm"):
        return "html"
    return "json"


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def _format_location(f: dict) -> str:
    loc = f["file"]
    if f.get("line"):
        loc += f":{f['line']}"
    if f.get("commit"):
        loc += f" (commit {f['commit']})"
    return loc


def _format_timestamp(iso_ts: str) -> str:
    try:
        dt = datetime.datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso_ts


def _extract_advisory_url(rule_id: str) -> str | None:
    if re.match(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", rule_id, re.IGNORECASE):
        return f"https://github.com/advisories/{rule_id}"
    if re.match(r"^CVE-\d{4}-\d+$", rule_id, re.IGNORECASE):
        return f"https://nvd.nist.gov/vuln/detail/{rule_id}"
    if re.match(r"^PYSEC-\d{4}-\d+$", rule_id, re.IGNORECASE):
        return f"https://osv.dev/vulnerability/{rule_id}"
    return None


def _safe_http_url(url: str) -> str | None:
    stripped = url.strip()
    if stripped.lower().startswith(("https://", "http://")):
        return stripped
    return None


def render_markdown(report: dict) -> str:
    posture = report.get("posture") or compute_security_posture(report["severity_summary"])
    cat_summary = report.get("category_summary") or {}
    lines = [
        "# AppSec / DevSecOps Scan Report",
        "",
        f"**Security Grade:** `{posture['grade']}` ({posture['score']}/100) — **{posture['status']}**",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Timestamp:** `{_format_timestamp(report['timestamp'])}`",
        f"- **Checks:** `{', '.join(report['checks'])}`",
        f"- **Packages Inventoried:** {report['packages_inventoried']}",
        f"- **Duration:** {report['duration_seconds']}s",
        f"- **Total Findings:** {report['total_findings']}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in SEVERITY_KEYS:
        lines.append(f"| {sev.capitalize()} | {report['severity_summary'].get(sev, 0)} |")

    lines.extend([
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| Secrets | {cat_summary.get('secret', 0)} |",
        f"| Config | {cat_summary.get('config', 0)} |",
        f"| Dependencies | {cat_summary.get('dependency', 0)} |",
        "",
        "## Findings",
        "",
    ])
    if not report["findings"]:
        lines.append("No security issues detected.")
        return "\n".join(lines) + "\n"

    for i, f in enumerate(report["findings"], start=1):
        lines.extend([
            f"### {i}. [{f['severity'].upper()}] {f['rule_id']} — {f['title']}",
            f"- **Category:** {f['category']}",
            f"- **Location:** `{_format_location(f)}`",
            f"- **Evidence:** {f['evidence']}",
        ])
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        lines.append("")

    return "\n".join(lines)


def _render_finding_card(f: dict, open_by_default: bool) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    sev = f["severity"].lower()
    if sev not in SEVERITY_KEYS:
        sev = "info"
    cat = f.get("category", "other").lower()
    rule_id = f.get("rule_id", "")
    title = f.get("title", "")
    location = _format_location(f)
    evidence = f.get("evidence", "")
    remediation = f.get("remediation", "")
    meta = f.get("metadata") or {}

    advisory_url = _extract_advisory_url(rule_id)
    if advisory_url:
        rule_html = f'<a class="rule-pill rule-link" href="{esc(advisory_url)}" target="_blank" rel="noopener noreferrer">{esc(rule_id)} &#8599;</a>'
    else:
        rule_html = f'<span class="rule-pill">{esc(rule_id)}</span>'

    meta_chips = []
    if meta.get("ecosystem"):
        meta_chips.append(f'<span class="meta-chip">Ecosystem: <strong>{esc(meta["ecosystem"])}</strong></span>')
    if meta.get("fixed_version"):
        meta_chips.append(f'<span class="meta-chip meta-fix">Fixed in: <strong>{esc(meta["fixed_version"])}</strong></span>')
    if meta.get("aliases"):
        meta_chips.append(f'<span class="meta-chip">Aliases: <strong>{esc(", ".join(meta["aliases"]))}</strong></span>')
    if meta.get("entropy") is not None:
        meta_chips.append(f'<span class="meta-chip">Entropy: <strong>{esc(meta["entropy"])}</strong></span>')
    if f.get("commit"):
        meta_chips.append(f'<span class="meta-chip">Commit: <strong>{esc(f["commit"])}</strong></span>')
    meta_html = f'<div class="meta-row">{"".join(meta_chips)}</div>' if meta_chips else ""

    remediation_html = (
        f'<div class="detail-block remediation">'
        f'<div class="detail-label">Recommended Remediation</div>'
        f'<p>{esc(remediation)}</p>'
        f'</div>'
        if remediation
        else ""
    )

    search_blob = " ".join([sev, cat, rule_id, title, location, evidence, remediation]).lower()
    open_attr = " open" if open_by_default else ""

    return f"""
      <details class="finding-card sev-{sev}" data-severity="{sev}" data-category="{esc(cat)}" data-search="{esc(search_blob)}"{open_attr}>
        <summary class="finding-summary">
          <div class="finding-main">
            <div class="pill-row">
              <span class="sev-badge badge-{sev}">{esc(sev.upper())}</span>
              <span class="cat-pill">{esc(cat.capitalize())}</span>
              {rule_html}
            </div>
            <div class="finding-title">{esc(title)}</div>
          </div>
          <div class="finding-right">
            <code class="loc-pill">{esc(location)}</code>
            <span class="chevron" aria-hidden="true">&#9662;</span>
          </div>
        </summary>
        <div class="finding-body">
          <div class="detail-block evidence">
            <div class="detail-label">Evidence</div>
            <p>{esc(evidence)}</p>
          </div>
          {remediation_html}
          {meta_html}
        </div>
      </details>"""


def render_html(report: dict) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    sev_summary = report.get("severity_summary") or {}
    cat_summary = report.get("category_summary") or {"secret": 0, "config": 0, "dependency": 0}
    posture = report.get("posture") or compute_security_posture(sev_summary)
    findings = report.get("findings") or []
    total = len(findings)

    target = report.get("target", "")
    safe_target_url = _safe_http_url(target)
    if safe_target_url:
        target_html = f'<a href="{esc(safe_target_url)}" target="_blank" rel="noopener noreferrer">{esc(target)} &#8599;</a>'
    else:
        target_html = f"<code>{esc(target)}</code>"

    checks_html = "".join(f'<span class="check-chip">{esc(c)}</span>' for c in report.get("checks", []))
    grade = posture["grade"]
    grade_class = "grade-good" if grade in ("A", "B") else ("grade-warn" if grade == "C" else "grade-bad")

    # Stacked severity bar
    bar_segments = []
    if total > 0:
        for sev in SEVERITY_KEYS:
            count = sev_summary.get(sev, 0)
            if count > 0:
                pct = (count / total) * 100
                bar_segments.append(
                    f'<div class="bar-seg seg-{sev}" style="width:{pct:.2f}%" title="{sev.capitalize()}: {count} ({pct:.0f}%)"></div>'
                )
    else:
        bar_segments.append('<div class="bar-seg seg-clean" style="width:100%" title="No findings"></div>')
    stacked_bar_html = "".join(bar_segments)

    # Category breakdown bars
    cat_labels = [("secret", "Secrets"), ("config", "Configuration"), ("dependency", "Dependencies")]
    cat_rows = []
    for key, label in cat_labels:
        count = cat_summary.get(key, 0)
        pct = (count / total) * 100 if total > 0 else 0
        cat_rows.append(
            f'<div class="cat-bar-row">'
            f'<div class="cat-bar-head"><span>{label}</span><strong>{count}</strong></div>'
            f'<div class="cat-track"><div class="cat-fill cat-{key}" style="width:{pct:.1f}%"></div></div>'
            f'</div>'
        )
    cat_breakdown_html = "".join(cat_rows)

    # KPI cards
    kpi_items = [
        ("total", "Total Findings", total, "kpi-total"),
        ("critical", "Critical", sev_summary.get("critical", 0), "kpi-critical"),
        ("high", "High", sev_summary.get("high", 0), "kpi-high"),
        ("medium", "Medium", sev_summary.get("medium", 0), "kpi-medium"),
        ("low", "Low", sev_summary.get("low", 0), "kpi-low"),
        ("packages", "Packages", report.get("packages_inventoried", 0), "kpi-packages"),
    ]
    kpi_html = "".join(
        f'<div class="kpi-card {cls}">'
        f'<div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div>'
        f'</div>'
        for _, label, value, cls in kpi_items
    )

    # Filter pills
    filter_pills = [
        f'<button class="filter-pill active" data-filter-sev="all">All <span>{total}</span></button>'
    ]
    for sev in SEVERITY_KEYS:
        count = sev_summary.get(sev, 0)
        filter_pills.append(
            f'<button class="filter-pill pill-{sev}" data-filter-sev="{sev}">{sev.capitalize()} <span>{count}</span></button>'
        )
    filter_pills_html = "".join(filter_pills)

    # Finding cards
    open_by_default = total <= 10
    if findings:
        cards_html = "\n".join(_render_finding_card(f, open_by_default) for f in findings)
    else:
        cards_html = """
      <div class="empty-state">
        <div class="empty-icon">&#10003;</div>
        <h3>No Security Issues Detected</h3>
        <p>All configured checks completed without flagging any secrets, misconfigurations, or known dependency vulnerabilities.</p>
      </div>"""

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DevSec Scan Report — {esc(Path(target).name or target)}</title>
  <style>
    :root {{
      --bg: #f3f5f9;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --shadow: 0 1px 3px rgba(15, 23, 42, 0.06), 0 4px 14px rgba(15, 23, 42, 0.04);
      --accent: #2563eb;
      --critical: #dc2626;
      --critical-bg: #fef2f2;
      --high: #ea580c;
      --high-bg: #fff7ed;
      --medium: #d97706;
      --medium-bg: #fffbeb;
      --low: #2563eb;
      --low-bg: #eff6ff;
      --info: #475569;
      --info-bg: #f1f5f9;
      --ok: #059669;
      --ok-bg: #ecfdf5;
    }}
    [data-theme="dark"] {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #263244;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --shadow: 0 1px 3px rgba(0, 0, 0, 0.35), 0 8px 24px rgba(0, 0, 0, 0.25);
      --critical-bg: rgba(220, 38, 38, 0.14);
      --high-bg: rgba(234, 88, 12, 0.14);
      --medium-bg: rgba(217, 119, 6, 0.14);
      --low-bg: rgba(37, 99, 235, 0.16);
      --info-bg: rgba(148, 163, 184, 0.14);
      --ok-bg: rgba(5, 150, 105, 0.16);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; padding: 2rem 1.25rem 3rem; }}
    .hero {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.5rem 1.75rem;
      box-shadow: var(--shadow);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1.5rem;
      flex-wrap: wrap;
      margin-bottom: 1.25rem;
    }}
    .eyebrow {{
      text-transform: uppercase;
      letter-spacing: 0.08em;
      font-size: 0.72rem;
      font-weight: 700;
      color: var(--accent);
      margin-bottom: 0.35rem;
    }}
    .hero h1 {{ margin: 0 0 0.5rem; font-size: 1.6rem; letter-spacing: -0.02em; }}
    .hero-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 1.2rem;
      color: var(--muted);
      font-size: 0.87rem;
      align-items: center;
    }}
    .hero-meta a {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
    .hero-meta a:hover {{ text-decoration: underline; }}
    .hero-meta code {{ background: var(--surface-alt); padding: 0.12rem 0.4rem; border-radius: 6px; border: 1px solid var(--border); }}
    .checks-row {{ display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.7rem; }}
    .check-chip {{
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.18rem 0.55rem;
      border-radius: 999px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: var(--muted);
    }}
    .hero-right {{ display: flex; align-items: center; gap: 1rem; }}
    .posture-box {{
      display: flex;
      align-items: center;
      gap: 0.85rem;
      padding: 0.75rem 1.1rem;
      border-radius: 12px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
    }}
    .grade-circle {{
      width: 52px;
      height: 52px;
      border-radius: 50%;
      display: grid;
      place-items: center;
      font-size: 1.5rem;
      font-weight: 800;
      color: #fff;
    }}
    .grade-good {{ background: linear-gradient(135deg, #10b981, #047857); }}
    .grade-warn {{ background: linear-gradient(135deg, #f59e0b, #b45309); }}
    .grade-bad {{ background: linear-gradient(135deg, #ef4444, #991b1b); }}
    .posture-score {{ font-size: 1.15rem; font-weight: 700; line-height: 1.2; }}
    .posture-status {{ font-size: 0.72rem; font-weight: 700; letter-spacing: 0.05em; color: var(--muted); }}
    .header-actions {{ display: flex; gap: 0.5rem; }}
    .icon-btn {{
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.45rem 0.8rem;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.82rem;
      font-weight: 600;
    }}
    .icon-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 0.85rem;
      margin-bottom: 1.25rem;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-top: 3px solid var(--border);
      border-radius: 12px;
      padding: 0.95rem 1.1rem;
      box-shadow: var(--shadow);
    }}
    .kpi-total {{ border-top-color: var(--text); }}
    .kpi-critical {{ border-top-color: var(--critical); }}
    .kpi-high {{ border-top-color: var(--high); }}
    .kpi-medium {{ border-top-color: var(--medium); }}
    .kpi-low {{ border-top-color: var(--low); }}
    .kpi-packages {{ border-top-color: var(--ok); }}
    .kpi-label {{ font-size: 0.78rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-value {{ font-size: 1.85rem; font-weight: 800; margin-top: 0.2rem; letter-spacing: -0.02em; }}
    .charts-grid {{
      display: grid;
      grid-template-columns: 1.3fr 1fr;
      gap: 1rem;
      margin-bottom: 1.25rem;
    }}
    @media (max-width: 760px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.15rem 1.3rem;
      box-shadow: var(--shadow);
    }}
    .panel-title {{ font-size: 0.85rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin: 0 0 0.9rem; }}
    .stacked-bar {{
      display: flex;
      height: 16px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--surface-alt);
      margin-bottom: 0.9rem;
    }}
    .bar-seg {{ height: 100%; }}
    .seg-critical {{ background: var(--critical); }}
    .seg-high {{ background: var(--high); }}
    .seg-medium {{ background: var(--medium); }}
    .seg-low {{ background: var(--low); }}
    .seg-info {{ background: var(--info); }}
    .seg-clean {{ background: var(--ok); }}
    .legend {{ display: flex; flex-wrap: wrap; gap: 0.5rem 1.1rem; font-size: 0.82rem; color: var(--muted); }}
    .legend-dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 0.35rem; }}
    .cat-bar-row {{ margin-bottom: 0.65rem; }}
    .cat-bar-row:last-child {{ margin-bottom: 0; }}
    .cat-bar-head {{ display: flex; justify-content: space-between; font-size: 0.84rem; margin-bottom: 0.25rem; }}
    .cat-track {{ height: 8px; border-radius: 999px; background: var(--surface-alt); overflow: hidden; }}
    .cat-fill {{ height: 100%; border-radius: 999px; }}
    .cat-secret {{ background: #dc2626; }}
    .cat-config {{ background: #d97706; }}
    .cat-dependency {{ background: #2563eb; }}
    .toolbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
      margin-bottom: 1rem;
    }}
    .filter-group {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
    .filter-pill {{
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }}
    .filter-pill span {{ color: var(--muted); font-weight: 700; }}
    .filter-pill.active {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
    .filter-pill.active span {{ color: rgba(255,255,255,0.85); }}
    .search-controls {{ display: flex; gap: 0.5rem; flex-wrap: wrap; }}
    .search-input, .cat-select {{
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.42rem 0.75rem;
      border-radius: 8px;
      font-size: 0.84rem;
    }}
    .search-input {{ min-width: 220px; }}
    .findings-list {{ display: flex; flex-direction: column; gap: 0.8rem; }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 5px solid var(--info);
      border-radius: 12px;
      box-shadow: var(--shadow);
      overflow: hidden;
    }}
    .finding-card.sev-critical {{ border-left-color: var(--critical); }}
    .finding-card.sev-high {{ border-left-color: var(--high); }}
    .finding-card.sev-medium {{ border-left-color: var(--medium); }}
    .finding-card.sev-low {{ border-left-color: var(--low); }}
    .finding-summary {{
      list-style: none;
      cursor: pointer;
      padding: 1rem 1.2rem;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      flex-wrap: wrap;
    }}
    .finding-summary::-webkit-details-marker {{ display: none; }}
    .pill-row {{ display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; margin-bottom: 0.4rem; }}
    .sev-badge {{
      color: #fff;
      font-size: 0.7rem;
      font-weight: 800;
      padding: 0.18rem 0.55rem;
      border-radius: 6px;
      letter-spacing: 0.04em;
    }}
    .badge-critical {{ background: var(--critical); }}
    .badge-high {{ background: var(--high); }}
    .badge-medium {{ background: var(--medium); }}
    .badge-low {{ background: var(--low); }}
    .badge-info {{ background: var(--info); }}
    .cat-pill, .rule-pill {{
      font-size: 0.73rem;
      font-weight: 600;
      padding: 0.16rem 0.55rem;
      border-radius: 6px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      color: var(--muted);
    }}
    .rule-pill {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--text); text-decoration: none; }}
    .rule-link:hover {{ border-color: var(--accent); color: var(--accent); }}
    .finding-title {{ font-size: 1rem; font-weight: 700; }}
    .finding-right {{ display: flex; align-items: center; gap: 0.65rem; }}
    .loc-pill {{
      font-size: 0.78rem;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 0.22rem 0.6rem;
      border-radius: 6px;
      color: var(--muted);
      word-break: break-all;
    }}
    .chevron {{ color: var(--muted); transition: transform 0.18s ease; font-size: 0.9rem; }}
    details[open] .chevron {{ transform: rotate(180deg); }}
    .finding-body {{
      border-top: 1px solid var(--border);
      padding: 1rem 1.2rem 1.15rem;
      background: var(--surface-alt);
      display: grid;
      gap: 0.75rem;
    }}
    .detail-block {{
      padding: 0.75rem 0.95rem;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--surface);
    }}
    .detail-block.remediation {{
      border-left: 4px solid var(--ok);
      background: var(--ok-bg);
    }}
    .detail-label {{
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 0.25rem;
    }}
    .detail-block p {{ margin: 0; font-size: 0.9rem; word-break: break-word; }}
    .meta-row {{ display: flex; flex-wrap: wrap; gap: 0.45rem; }}
    .meta-chip {{
      font-size: 0.78rem;
      padding: 0.2rem 0.6rem;
      border-radius: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
    }}
    .meta-chip strong {{ color: var(--text); }}
    .meta-fix {{ border-color: rgba(5, 150, 105, 0.35); background: var(--ok-bg); }}
    .empty-state {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 2.75rem 1.5rem;
      text-align: center;
      box-shadow: var(--shadow);
    }}
    .empty-icon {{
      width: 52px;
      height: 52px;
      border-radius: 50%;
      background: var(--ok-bg);
      color: var(--ok);
      font-size: 1.6rem;
      font-weight: 800;
      display: grid;
      place-items: center;
      margin: 0 auto 0.85rem;
    }}
    .empty-state h3 {{ margin: 0 0 0.35rem; }}
    .empty-state p {{ margin: 0 auto; max-width: 460px; color: var(--muted); font-size: 0.92rem; }}
    .no-match {{ display: none; text-align: center; padding: 1.5rem; color: var(--muted); }}
    .footer {{
      margin-top: 2rem;
      text-align: center;
      font-size: 0.8rem;
      color: var(--muted);
    }}
    @media print {{
      body {{ background: #fff; color: #000; }}
      .header-actions, .toolbar {{ display: none !important; }}
      .container {{ max-width: none; padding: 0; }}
      .hero, .kpi-card, .panel, .finding-card {{ box-shadow: none; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div>
        <div class="eyebrow">AppSec &bull; DevSecOps Report</div>
        <h1>Security Scan Summary</h1>
        <div class="hero-meta">
          <span>Target: {target_html}</span>
          <span>Scanned: <strong>{esc(_format_timestamp(report['timestamp']))}</strong></span>
          <span>Duration: <strong>{report['duration_seconds']}s</strong></span>
        </div>
        <div class="checks-row">{checks_html}</div>
      </div>
      <div class="hero-right">
        <div class="posture-box">
          <div class="grade-circle {grade_class}">{esc(grade)}</div>
          <div>
            <div class="posture-score">{posture['score']}/100</div>
            <div class="posture-status">{esc(posture['status'])}</div>
          </div>
        </div>
        <div class="header-actions">
          <button class="icon-btn" type="button" id="themeToggle">Dark</button>
          <button class="icon-btn" type="button" onclick="window.print()">Print / PDF</button>
        </div>
      </div>
    </header>

    <section class="kpi-grid">{kpi_html}</section>

    <section class="charts-grid">
      <div class="panel">
        <h2 class="panel-title">Severity Distribution</h2>
        <div class="stacked-bar">{stacked_bar_html}</div>
        <div class="legend">
          <span><span class="legend-dot seg-critical"></span>Critical: {sev_summary.get('critical', 0)}</span>
          <span><span class="legend-dot seg-high"></span>High: {sev_summary.get('high', 0)}</span>
          <span><span class="legend-dot seg-medium"></span>Medium: {sev_summary.get('medium', 0)}</span>
          <span><span class="legend-dot seg-low"></span>Low: {sev_summary.get('low', 0)}</span>
          <span><span class="legend-dot seg-info"></span>Info: {sev_summary.get('info', 0)}</span>
        </div>
      </div>
      <div class="panel">
        <h2 class="panel-title">Findings by Category</h2>
        {cat_breakdown_html}
      </div>
    </section>

    <section class="toolbar">
      <div class="filter-group" id="sevFilters">{filter_pills_html}</div>
      <div class="search-controls">
        <select id="catFilter" class="cat-select" aria-label="Filter by category">
          <option value="all">All Categories</option>
          <option value="secret">Secrets</option>
          <option value="config">Config</option>
          <option value="dependency">Dependencies</option>
        </select>
        <input id="searchInput" class="search-input" type="search" placeholder="Search rule, package, file..." aria-label="Search findings">
      </div>
    </section>

    <section class="findings-list" id="findingsList">
      {cards_html}
      <div class="no-match" id="noMatch">No findings match the current filters.</div>
    </section>

    <footer class="footer">
      Generated by <strong>devsec_checker</strong> &bull; All sensitive values are automatically redacted
    </footer>
  </div>

  <script>
    (function () {{
      const root = document.documentElement;
      const themeBtn = document.getElementById('themeToggle');
      themeBtn.addEventListener('click', () => {{
        const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        themeBtn.textContent = next === 'dark' ? 'Light' : 'Dark';
      }});

      let activeSev = 'all';
      const cards = Array.from(document.querySelectorAll('.finding-card'));
      const catSelect = document.getElementById('catFilter');
      const searchInput = document.getElementById('searchInput');
      const noMatch = document.getElementById('noMatch');

      function applyFilters() {{
        const cat = catSelect.value;
        const q = searchInput.value.trim().toLowerCase();
        let visible = 0;
        cards.forEach((card) => {{
          const matchSev = activeSev === 'all' || card.dataset.severity === activeSev;
          const matchCat = cat === 'all' || card.dataset.category === cat;
          const matchText = !q || card.dataset.search.includes(q);
          const show = matchSev && matchCat && matchText;
          card.style.display = show ? '' : 'none';
          if (show) visible++;
        }});
        if (cards.length > 0) {{
          noMatch.style.display = visible === 0 ? 'block' : 'none';
        }}
      }}

      document.querySelectorAll('[data-filter-sev]').forEach((btn) => {{
        btn.addEventListener('click', () => {{
          document.querySelectorAll('[data-filter-sev]').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          activeSev = btn.dataset.filterSev;
          applyFilters();
        }});
      }});

      catSelect.addEventListener('change', applyFilters);
      searchInput.addEventListener('input', applyFilters);

      window.addEventListener('beforeprint', () => {{
        cards.forEach((c) => {{ c.setAttribute('open', ''); }});
      }});
    }})();
  </script>
</body>
</html>
"""


def write_report(report: dict, output_path: str, fmt: str | None = None) -> str:
    chosen = (fmt or infer_format(output_path)).lower()
    if chosen == "json":
        content = render_json(report)
    elif chosen in ("md", "markdown"):
        content = render_markdown(report)
    elif chosen == "html":
        content = render_html(report)
    else:
        raise ValueError(f"Unsupported report format: {chosen}")

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return str(path)
