"""
Dependency Analyzer Module
Analyzes project dependencies across multiple package managers and ecosystems
"""

import os
import json
import re
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class Dependency:
    """Represents a software dependency"""
    name: str
    version: str
    ecosystem: str
    scope: str = "runtime"  # runtime, development, optional
    license: Optional[str] = None
    description: Optional[str] = None
    dependencies: List[str] = None

    def __post_init__(self):
        if self.dependencies is None:
            self.dependencies = []


class DependencyAnalyzer:
    """Analyzes project dependencies from various package managers"""

    def __init__(self):
        self.dependencies: List[Dependency] = []
        self.dependency_tree: Dict = {}

    def analyze_directory(self, directory: str) -> List[Dependency]:
        """Analyze all dependency files in a directory"""
        self.dependencies = []
        path = Path(directory)

        # Python dependencies
        if (path / "requirements.txt").exists():
            self._parse_requirements_txt(path / "requirements.txt")
        if (path / "Pipfile").exists():
            self._parse_pipfile(path / "Pipfile")
        if (path / "pyproject.toml").exists():
            self._parse_pyproject_toml(path / "pyproject.toml")

        # Node.js dependencies
        if (path / "package.json").exists():
            self._parse_package_json(path / "package.json")

        # Java dependencies
        if (path / "pom.xml").exists():
            self._parse_pom_xml(path / "pom.xml")
        if (path / "build.gradle").exists():
            self._parse_gradle(path / "build.gradle")

        # Go dependencies
        if (path / "go.mod").exists():
            self._parse_go_mod(path / "go.mod")

        # Ruby dependencies
        if (path / "Gemfile").exists():
            self._parse_gemfile(path / "Gemfile")

        # Rust dependencies
        if (path / "Cargo.toml").exists():
            self._parse_cargo_toml(path / "Cargo.toml")

        return self.dependencies

    def _parse_requirements_txt(self, filepath: Path):
        """Parse Python requirements.txt file"""
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    # Parse package specifier
                    match = re.match(r'([a-zA-Z0-9_\-\[\]]+)(.*)', line)
                    if match:
                        name = match.group(1)
                        version_spec = match.group(2).strip()

                        # Extract version from specifiers like ==2.0.0, >=1.0.0
                        version = "unknown"
                        if version_spec:
                            version_match = re.search(r'==\s*([0-9.]+)', version_spec)
                            if version_match:
                                version = version_match.group(1)
                            else:
                                version = version_spec

                        self.dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem="pypi"
                        ))

    def _parse_pipfile(self, filepath: Path):
        """Parse Python Pipfile"""
        # Simple TOML-like parsing
        with open(filepath, 'r') as f:
            content = f.read()
            in_packages = False
            in_dev_packages = False

            for line in content.split('\n'):
                line = line.strip()

                if line == '[packages]':
                    in_packages = True
                    in_dev_packages = False
                elif line == '[dev-packages]':
                    in_packages = False
                    in_dev_packages = True
                elif line.startswith('['):
                    in_packages = False
                    in_dev_packages = False
                elif in_packages or in_dev_packages:
                    match = re.match(r'([a-zA-Z0-9_\-]+)\s*=\s*"([^"]*)"', line)
                    if match:
                        name = match.group(1)
                        version_spec = match.group(2)

                        self.dependencies.append(Dependency(
                            name=name,
                            version=version_spec if version_spec != "*" else "latest",
                            ecosystem="pypi",
                            scope="development" if in_dev_packages else "runtime"
                        ))

    def _parse_pyproject_toml(self, filepath: Path):
        """Parse Python pyproject.toml file"""
        # Basic parsing without external TOML library
        with open(filepath, 'r') as f:
            content = f.read()

            # Look for dependencies section
            in_dependencies = False
            for line in content.split('\n'):
                line = line.strip()

                if 'dependencies' in line and '=' in line:
                    in_dependencies = True
                elif in_dependencies and line.startswith(']'):
                    in_dependencies = False
                elif in_dependencies and '"' in line:
                    # Extract package name and version
                    match = re.search(r'"([a-zA-Z0-9_\-]+)([^"]*)"', line)
                    if match:
                        name = match.group(1)
                        version_spec = match.group(2)

                        self.dependencies.append(Dependency(
                            name=name,
                            version=version_spec if version_spec else "latest",
                            ecosystem="pypi"
                        ))

    def _parse_package_json(self, filepath: Path):
        """Parse Node.js package.json file"""
        with open(filepath, 'r') as f:
            data = json.load(f)

            # Runtime dependencies
            for name, version in data.get('dependencies', {}).items():
                self.dependencies.append(Dependency(
                    name=name,
                    version=version.lstrip('^~'),
                    ecosystem="npm",
                    scope="runtime"
                ))

            # Dev dependencies
            for name, version in data.get('devDependencies', {}).items():
                self.dependencies.append(Dependency(
                    name=name,
                    version=version.lstrip('^~'),
                    ecosystem="npm",
                    scope="development"
                ))

    def _parse_pom_xml(self, filepath: Path):
        """Parse Java Maven pom.xml file"""
        with open(filepath, 'r') as f:
            content = f.read()

            # Simple XML parsing for dependencies
            dependency_pattern = r'<dependency>.*?<groupId>(.*?)</groupId>.*?<artifactId>(.*?)</artifactId>.*?<version>(.*?)</version>.*?</dependency>'
            matches = re.findall(dependency_pattern, content, re.DOTALL)

            for group_id, artifact_id, version in matches:
                name = f"{group_id.strip()}:{artifact_id.strip()}"
                self.dependencies.append(Dependency(
                    name=name,
                    version=version.strip(),
                    ecosystem="maven"
                ))

    def _parse_gradle(self, filepath: Path):
        """Parse Java Gradle build file"""
        with open(filepath, 'r') as f:
            for line in f:
                # Match implementation, compile, testImplementation, etc.
                match = re.match(r'\s*(implementation|compile|testImplementation|api)\s+["\']([^:]+):([^:]+):([^"\']+)', line)
                if match:
                    scope_type = match.group(1)
                    group_id = match.group(2)
                    artifact_id = match.group(3)
                    version = match.group(4)

                    name = f"{group_id}:{artifact_id}"
                    scope = "development" if "test" in scope_type.lower() else "runtime"

                    self.dependencies.append(Dependency(
                        name=name,
                        version=version,
                        ecosystem="maven",
                        scope=scope
                    ))

    def _parse_go_mod(self, filepath: Path):
        """Parse Go go.mod file"""
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                # Match require statements
                match = re.match(r'([^\s]+)\s+v([0-9.]+)', line)
                if match:
                    name = match.group(1)
                    version = match.group(2)

                    self.dependencies.append(Dependency(
                        name=name,
                        version=version,
                        ecosystem="go"
                    ))

    def _parse_gemfile(self, filepath: Path):
        """Parse Ruby Gemfile"""
        with open(filepath, 'r') as f:
            for line in f:
                # Match gem statements
                match = re.match(r'\s*gem\s+["\']([^"\']+)["\'](?:,\s*["\']([^"\']+)["\'])?', line)
                if match:
                    name = match.group(1)
                    version = match.group(2) if match.group(2) else "latest"

                    self.dependencies.append(Dependency(
                        name=name,
                        version=version,
                        ecosystem="rubygems"
                    ))

    def _parse_cargo_toml(self, filepath: Path):
        """Parse Rust Cargo.toml file"""
        with open(filepath, 'r') as f:
            content = f.read()
            in_dependencies = False

            for line in content.split('\n'):
                line = line.strip()

                if line == '[dependencies]':
                    in_dependencies = True
                elif line.startswith('['):
                    in_dependencies = False
                elif in_dependencies and '=' in line:
                    match = re.match(r'([a-zA-Z0-9_\-]+)\s*=\s*"([^"]*)"', line)
                    if match:
                        name = match.group(1)
                        version = match.group(2)

                        self.dependencies.append(Dependency(
                            name=name,
                            version=version,
                            ecosystem="cargo"
                        ))

    def get_dependency_count(self) -> Dict[str, int]:
        """Get count of dependencies by ecosystem"""
        counts = {}
        for dep in self.dependencies:
            counts[dep.ecosystem] = counts.get(dep.ecosystem, 0) + 1
        return counts

    def get_dependencies_by_ecosystem(self, ecosystem: str) -> List[Dependency]:
        """Get all dependencies for a specific ecosystem"""
        return [dep for dep in self.dependencies if dep.ecosystem == ecosystem]

    def export_json(self, filepath: str):
        """Export dependencies to JSON"""
        data = {
            "total_dependencies": len(self.dependencies),
            "by_ecosystem": self.get_dependency_count(),
            "dependencies": [asdict(dep) for dep in self.dependencies]
        }

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
