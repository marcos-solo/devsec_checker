from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class Finding:
    category: str  # "secret", "config", "dependency"
    rule_id: str
    title: str
    file: str
    evidence: str
    severity: str
    line: int | None = None
    commit: str | None = None
    remediation: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Package:
    name: str
    ecosystem: str  # "PyPI" or "npm"
    version: str | None
    source_file: str
    exact: bool = False
    dev: bool = False

    @property
    def purl(self) -> str:
        eco = self.ecosystem.lower()
        name = self.name.lower() if eco == "pypi" else self.name
        if eco == "npm" and name.startswith("@"):
            name = "%40" + name[1:]
        if self.version:
            return f"pkg:{eco}/{name}@{self.version}"
        return f"pkg:{eco}/{name}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["purl"] = self.purl
        return data
