import requests

from models import Finding, Package

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
BATCH_SIZE = 100
MAX_DETAIL_FETCHES = 50


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def extract_severity(vuln: dict) -> str:
    db_sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db_sev, str):
        low = db_sev.lower()
        if low in ("critical", "high", "medium", "low"):
            return low
        if low == "moderate":
            return "medium"

    for entry in vuln.get("severity") or []:
        score_raw = entry.get("score")
        if isinstance(score_raw, (int, float)):
            return _score_to_severity(float(score_raw))
        if isinstance(score_raw, str):
            try:
                return _score_to_severity(float(score_raw))
            except ValueError:
                pass

    return "medium"


def extract_fixed_version(vuln: dict, pkg: Package) -> str | None:
    for affected in vuln.get("affected") or []:
        aff_pkg = affected.get("package") or {}
        if aff_pkg.get("name", "").lower() != pkg.name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for ev in rng.get("events") or []:
                fixed = ev.get("fixed")
                if fixed:
                    return fixed
    return None


def vuln_to_finding(pkg: Package, vuln: dict) -> Finding:
    vuln_id = vuln.get("id", "UNKNOWN")
    summary = vuln.get("summary") or vuln.get("details", "")[:140] or "Known vulnerability reported by OSV."
    severity = extract_severity(vuln)
    fixed = extract_fixed_version(vuln, pkg)
    aliases = vuln.get("aliases") or []

    remediation = (
        f"Upgrade {pkg.name} to version {fixed} or later."
        if fixed
        else f"Review advisory {vuln_id} and upgrade {pkg.name} or apply vendor mitigation."
    )
    return Finding(
        category="dependency",
        rule_id=vuln_id,
        title=f"Vulnerable dependency: {pkg.name}@{pkg.version}",
        file=pkg.source_file,
        severity=severity,
        evidence=f"{summary}" + (f" (aliases: {', '.join(aliases)})" if aliases else ""),
        remediation=remediation,
        metadata={
            "package": pkg.name,
            "version": pkg.version,
            "ecosystem": pkg.ecosystem,
            "purl": pkg.purl,
            "aliases": aliases,
            "fixed_version": fixed,
        },
    )


def _canonical_vuln_key(vuln: dict) -> str:
    """Group duplicate advisories (e.g. GHSA + PYSEC) that share a CVE or alias."""
    vuln_id = vuln.get("id", "UNKNOWN")
    aliases = vuln.get("aliases") or []
    all_ids = {vuln_id, *aliases}
    cves = sorted(i for i in all_ids if i.upper().startswith("CVE-"))
    if cves:
        return cves[0]
    ghsas = sorted(i for i in all_ids if i.upper().startswith("GHSA-"))
    if ghsas:
        return ghsas[0]
    return vuln_id


def _deduplicate_vulns(vulns: list[dict]) -> list[dict]:
    """Keep one advisory per canonical ID, preferring GHSA entries (richer metadata)."""
    grouped: dict[str, dict] = {}
    for vuln in vulns:
        key = _canonical_vuln_key(vuln)
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = vuln
            continue
        cur_id = vuln.get("id", "")
        old_id = existing.get("id", "")
        if cur_id.startswith("GHSA-") and not old_id.startswith("GHSA-"):
            grouped[key] = vuln
    return list(grouped.values())


def query_osv_vulnerabilities(
    packages: list[Package],
    timeout: int = 15,
    session=None,
) -> tuple[list[Finding], int, str | None]:
    """Query OSV batch API for exact-versioned packages.

    Returns (findings, skipped_unpinned_count, error_message).
    """
    queryable = [p for p in packages if p.version]
    skipped = len(packages) - len(queryable)
    if not queryable:
        return [], skipped, None

    client = session or requests.Session()
    findings: list[Finding] = []
    seen_pairs: set[tuple[str, str]] = set()
    detail_cache: dict[str, dict] = {}
    detail_fetches = 0

    for start in range(0, len(queryable), BATCH_SIZE):
        chunk = queryable[start:start + BATCH_SIZE]
        payload = {
            "queries": [
                {
                    "version": p.version,
                    "package": {"name": p.name, "ecosystem": p.ecosystem},
                }
                for p in chunk
            ]
        }
        try:
            resp = client.post(OSV_BATCH_URL, json=payload, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
        except (requests.RequestException, ValueError) as exc:
            return findings, skipped, str(exc)

        results = data.get("results") or []
        for pkg, result in zip(chunk, results):
            raw_vulns = result.get("vulns") or []
            hydrated_vulns: list[dict] = []
            for vuln in raw_vulns:
                vuln_id = vuln.get("id", "UNKNOWN")
                # querybatch returns minimal {id, modified}; hydrate details when absent
                if vuln_id != "UNKNOWN" and "summary" not in vuln and "details" not in vuln:
                    if vuln_id in detail_cache:
                        vuln = detail_cache[vuln_id]
                    elif detail_fetches < MAX_DETAIL_FETCHES:
                        detail_fetches += 1
                        try:
                            d_resp = client.get(OSV_VULN_URL.format(vuln_id=vuln_id), timeout=timeout)
                            if d_resp.ok:
                                full_vuln = d_resp.json()
                                detail_cache[vuln_id] = full_vuln
                                vuln = full_vuln
                        except (requests.RequestException, ValueError):
                            pass
                hydrated_vulns.append(vuln)

            for vuln in _deduplicate_vulns(hydrated_vulns):
                canonical_key = _canonical_vuln_key(vuln)
                pair = (pkg.purl, canonical_key)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                findings.append(vuln_to_finding(pkg, vuln))

    return findings, skipped, None
