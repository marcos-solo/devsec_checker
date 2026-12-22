import datetime
import json
from pathlib import Path
import uuid

from models import Package


def build_cyclonedx_sbom(project_name: str, packages: list[Package]) -> dict:
    components = []
    for pkg in packages:
        comp = {
            "type": "library",
            "bom-ref": pkg.purl,
            "name": pkg.name,
            "purl": pkg.purl,
            "scope": "optional" if pkg.dev else "required",
        }
        if pkg.version:
            comp["version"] = pkg.version
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": [
                {
                    "name": "devsec_checker",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": project_name,
            },
        },
        "components": components,
    }


def write_sbom(sbom: dict, output_path: str) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return str(path)
