"""
SBOM (Software Bill of Materials) Generator
Generates SBOM in CycloneDX and SPDX formats
"""

import json
import uuid
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass


@dataclass
class SBOMComponent:
    """Represents a component in the SBOM"""
    name: str
    version: str
    purl: str  # Package URL
    component_type: str = "library"
    license: Optional[str] = None
    description: Optional[str] = None
    supplier: Optional[str] = None
    hashes: Optional[Dict[str, str]] = None


class SBOMGenerator:
    """Generates Software Bill of Materials (SBOM)"""

    def __init__(self, project_name: str, project_version: str = "1.0.0"):
        self.project_name = project_name
        self.project_version = project_version
        self.components: List[SBOMComponent] = []
        self.timestamp = datetime.utcnow().isoformat() + "Z"

    def add_component(self, name: str, version: str, ecosystem: str, **kwargs):
        """Add a component to the SBOM"""
        # Generate Package URL (purl)
        purl = self._generate_purl(name, version, ecosystem)

        component = SBOMComponent(
            name=name,
            version=version,
            purl=purl,
            license=kwargs.get('license'),
            description=kwargs.get('description'),
            supplier=kwargs.get('supplier'),
            hashes=kwargs.get('hashes')
        )

        self.components.append(component)

    def _generate_purl(self, name: str, version: str, ecosystem: str) -> str:
        """Generate Package URL (purl) for a component"""
        ecosystem_map = {
            "pypi": "pkg:pypi",
            "npm": "pkg:npm",
            "maven": "pkg:maven",
            "go": "pkg:golang",
            "cargo": "pkg:cargo",
            "rubygems": "pkg:gem",
        }

        purl_prefix = ecosystem_map.get(ecosystem, f"pkg:{ecosystem}")

        # Handle Maven special case (groupId:artifactId)
        if ecosystem == "maven" and ":" in name:
            parts = name.split(":")
            return f"{purl_prefix}/{parts[0]}/{parts[1]}@{version}"

        return f"{purl_prefix}/{name}@{version}"

    def generate_cyclonedx(self) -> Dict:
        """Generate SBOM in CycloneDX format (JSON)"""
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": self.timestamp,
                "component": {
                    "type": "application",
                    "name": self.project_name,
                    "version": self.project_version
                },
                "tools": [
                    {
                        "vendor": "CYBERSQRP",
                        "name": "SQOT",
                        "version": "1.0.0"
                    }
                ]
            },
            "components": []
        }

        for comp in self.components:
            component_dict = {
                "type": comp.component_type,
                "name": comp.name,
                "version": comp.version,
                "purl": comp.purl
            }

            if comp.license:
                component_dict["licenses"] = [{"license": {"id": comp.license}}]

            if comp.description:
                component_dict["description"] = comp.description

            if comp.supplier:
                component_dict["supplier"] = {"name": comp.supplier}

            if comp.hashes:
                component_dict["hashes"] = [
                    {"alg": alg.upper(), "content": value}
                    for alg, value in comp.hashes.items()
                ]

            sbom["components"].append(component_dict)

        return sbom

    def generate_spdx(self) -> Dict:
        """Generate SBOM in SPDX format (JSON)"""
        sbom = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{self.project_name}-{self.project_version}",
            "documentNamespace": f"https://sbom.example.com/{self.project_name}-{uuid.uuid4()}",
            "creationInfo": {
                "created": self.timestamp,
                "creators": [
                    "Tool: SQOT-1.0.0",
                    "Organization: CYBERSQRP"
                ]
            },
            "packages": []
        }

        # Add main package
        sbom["packages"].append({
            "SPDXID": "SPDXRef-Package-Main",
            "name": self.project_name,
            "versionInfo": self.project_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False
        })

        # Add components as packages
        for idx, comp in enumerate(self.components):
            package_dict = {
                "SPDXID": f"SPDXRef-Package-{idx + 1}",
                "name": comp.name,
                "versionInfo": comp.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": comp.purl
                    }
                ]
            }

            if comp.license:
                package_dict["licenseConcluded"] = comp.license
                package_dict["licenseDeclared"] = comp.license

            if comp.description:
                package_dict["description"] = comp.description

            if comp.supplier:
                package_dict["supplier"] = f"Organization: {comp.supplier}"

            sbom["packages"].append(package_dict)

        # Add relationships
        sbom["relationships"] = [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-Main"
            }
        ]

        # Add dependencies
        for idx in range(len(self.components)):
            sbom["relationships"].append({
                "spdxElementId": "SPDXRef-Package-Main",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": f"SPDXRef-Package-{idx + 1}"
            })

        return sbom

    def export_cyclonedx(self, filepath: str):
        """Export SBOM in CycloneDX format to file"""
        sbom = self.generate_cyclonedx()
        with open(filepath, 'w') as f:
            json.dump(sbom, f, indent=2)

    def export_spdx(self, filepath: str):
        """Export SBOM in SPDX format to file"""
        sbom = self.generate_spdx()
        with open(filepath, 'w') as f:
            json.dump(sbom, f, indent=2)

    def get_summary(self) -> Dict:
        """Get summary of the SBOM"""
        return {
            "project_name": self.project_name,
            "project_version": self.project_version,
            "total_components": len(self.components),
            "timestamp": self.timestamp
        }
