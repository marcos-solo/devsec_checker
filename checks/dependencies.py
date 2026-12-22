import json
from pathlib import Path
import re
import tomllib

from ignore import iter_project_files
from models import Package

PY_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^;,\s]+))?"
)
NPM_CLEAN_VER_RE = re.compile(r"^[~^=v\s]*([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$")


def parse_python_requirement(line: str, rel_path: str, dev: bool = False) -> Package | None:
    cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
    if not cleaned or cleaned.startswith("-"):
        return None
    if cleaned.startswith(("git+", "http://", "https://", "file://", "./", "../")):
        return None
    if " @ " in cleaned:
        name = cleaned.split(" @ ", 1)[0].split("[", 1)[0].strip()
        return Package(name=name, ecosystem="PyPI", version=None, source_file=rel_path, exact=False, dev=dev)

    match = PY_SPEC_RE.match(cleaned)
    if not match:
        return None
    name, op, ver = match.group(1), match.group(2), match.group(3)
    exact = op in ("==", "===") and bool(ver) and "*" not in ver
    version = ver if ver and "*" not in ver else None
    return Package(name=name, ecosystem="PyPI", version=version, source_file=rel_path, exact=exact, dev=dev)


def parse_requirements_txt(content: str, rel_path: str) -> list[Package]:
    packages: list[Package] = []
    dev = "dev" in Path(rel_path).name.lower()
    for line in content.splitlines():
        pkg = parse_python_requirement(line, rel_path, dev=dev)
        if pkg is not None:
            packages.append(pkg)
    return packages


def parse_pyproject_toml(content: str, rel_path: str) -> list[Package]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []

    packages: list[Package] = []
    project = data.get("project") or {}
    for req in project.get("dependencies") or []:
        if isinstance(req, str):
            pkg = parse_python_requirement(req, rel_path, dev=False)
            if pkg is not None:
                packages.append(pkg)

    optional = project.get("optional-dependencies") or {}
    for group_name, reqs in optional.items():
        is_dev = group_name.lower() in ("dev", "test", "testing", "lint", "docs")
        for req in reqs or []:
            if isinstance(req, str):
                pkg = parse_python_requirement(req, rel_path, dev=is_dev)
                if pkg is not None:
                    packages.append(pkg)

    return packages


def _extract_npm_version(spec: str) -> tuple[str | None, bool]:
    if not isinstance(spec, str):
        return None, False
    stripped = spec.strip()
    if stripped.startswith(("file:", "git+", "http://", "https://", "workspace:")):
        return None, False
    if re.match(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$", stripped):
        return stripped, True
    match = NPM_CLEAN_VER_RE.match(stripped)
    if match:
        return match.group(1), False
    return None, False


def parse_package_json(content: str, rel_path: str) -> list[Package]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages: list[Package] = []
    for section, is_dev in (("dependencies", False), ("devDependencies", True)):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            version, exact = _extract_npm_version(spec)
            packages.append(Package(
                name=name,
                ecosystem="npm",
                version=version,
                source_file=rel_path,
                exact=exact,
                dev=is_dev,
            ))
    return packages


def parse_package_lock_json(content: str, rel_path: str) -> list[Package]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages: list[Package] = []
    if isinstance(data.get("packages"), dict):
        # lockfileVersion 2 / 3
        for pkg_path, meta in data["packages"].items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if not version:
                continue
            # Handle nested node_modules paths like "node_modules/a/node_modules/@scope/b"
            name = meta.get("name")
            if not name:
                if "node_modules/" in pkg_path:
                    name = pkg_path.rsplit("node_modules/", 1)[1]
                else:
                    name = pkg_path
            packages.append(Package(
                name=name,
                ecosystem="npm",
                version=version,
                source_file=rel_path,
                exact=True,
                dev=bool(meta.get("dev", False)),
            ))
    elif isinstance(data.get("dependencies"), dict):
        # lockfileVersion 1
        def walk(deps_dict: dict):
            for name, meta in deps_dict.items():
                if not isinstance(meta, dict):
                    continue
                version = meta.get("version")
                if version:
                    packages.append(Package(
                        name=name,
                        ecosystem="npm",
                        version=version,
                        source_file=rel_path,
                        exact=True,
                        dev=bool(meta.get("dev", False)),
                    ))
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    walk(nested)

        walk(data["dependencies"])

    return packages


def deduplicate_packages(packages: list[Package]) -> list[Package]:
    """Deduplicate by (ecosystem, normalized_name, version), preferring exact/non-dev entries."""
    by_key: dict[tuple[str, str], list[Package]] = {}
    for pkg in packages:
        norm_name = pkg.name.lower() if pkg.ecosystem == "PyPI" else pkg.name
        by_key.setdefault((pkg.ecosystem, norm_name), []).append(pkg)

    result: list[Package] = []
    for candidates in by_key.values():
        exact_pkgs = [p for p in candidates if p.exact and p.version]
        chosen = exact_pkgs if exact_pkgs else candidates
        seen_versions: set[str | None] = set()
        for p in sorted(chosen, key=lambda x: (not x.exact, x.dev, x.version or "")):
            if p.version in seen_versions:
                continue
            seen_versions.add(p.version)
            result.append(p)

    result.sort(key=lambda p: (p.ecosystem, p.name.lower(), p.version or ""))
    return result


def collect_packages(root: Path, ignore_patterns: list[str] | None = None) -> list[Package]:
    raw_packages: list[Package] = []
    for full_path, rel_path in iter_project_files(
        root,
        ignore_patterns=ignore_patterns,
        skip_lockfiles=False,
    ):
        name_lower = full_path.name.lower()
        is_req = name_lower == "requirements.txt" or (
            name_lower.startswith("requirements") and name_lower.endswith(".txt")
        )
        is_pyproject = name_lower == "pyproject.toml"
        is_pkg_json = name_lower == "package.json"
        is_pkg_lock = name_lower == "package-lock.json"

        if not (is_req or is_pyproject or is_pkg_json or is_pkg_lock):
            continue

        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if is_req:
            raw_packages.extend(parse_requirements_txt(content, rel_path))
        elif is_pyproject:
            raw_packages.extend(parse_pyproject_toml(content, rel_path))
        elif is_pkg_json:
            raw_packages.extend(parse_package_json(content, rel_path))
        elif is_pkg_lock:
            raw_packages.extend(parse_package_lock_json(content, rel_path))

    return deduplicate_packages(raw_packages)
