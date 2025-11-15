# SQOT - Security Quality Operations Tool

A comprehensive security analysis tool that provides:
- **Vulnerability Scanning** - Detect known vulnerabilities in dependencies
- **Dependency Analysis** - Analyze project dependencies across multiple ecosystems
- **SBOM Generation** - Generate Software Bill of Materials (CycloneDX/SPDX)
- **HBOM Generation** - Generate Hardware Bill of Materials for OT/IoT systems
- **OT Device Detection** - Detect and analyze Operational Technology devices
- **Crypto Agility Analysis** - Analyze cryptographic implementations and post-quantum readiness

## Features

### 1. Vulnerability Scanner
Scans project dependencies for known security vulnerabilities:
- Checks against vulnerability database (CVE)
- Severity assessment (CRITICAL, HIGH, MEDIUM, LOW)
- Risk level calculation
- Fix recommendations

### 2. Dependency Analyzer
Analyzes dependencies across multiple package managers:
- Python (requirements.txt, Pipfile, pyproject.toml)
- Node.js (package.json)
- Java (pom.xml, build.gradle)
- Go (go.mod)
- Ruby (Gemfile)
- Rust (Cargo.toml)

### 3. SBOM Generator
Generates Software Bill of Materials in standard formats:
- CycloneDX 1.4 (JSON)
- SPDX 2.3 (JSON)
- Package URL (purl) support
- License and dependency tracking

### 4. HBOM Generator
Generates Hardware Bill of Materials for:
- Hardware components (CPU, memory, storage, etc.)
- OT/ICS devices (PLCs, SCADA, HMI, RTU, DCS)
- Firmware version tracking
- Network device inventory

### 5. OT Device Detector
Detects and analyzes Operational Technology devices:
- Protocol detection (Modbus, DNP3, OPC-UA, Profinet, etc.)
- Device fingerprinting (Siemens, Allen-Bradley, Schneider, etc.)
- Risk assessment
- Security recommendations

### 6. Crypto Agility Analyzer
Analyzes cryptographic implementations:
- Algorithm detection (AES, RSA, ECC, SHA, etc.)
- Quantum vulnerability assessment
- Deprecated crypto detection
- Post-quantum migration planning
- Crypto agility score (0-100)

## Installation

```bash
# Clone the repository
git clone https://github.com/CYBERSQRP/SQOT.git
cd SQOT

# Install dependencies
pip install -r requirements.txt

# Install the package
pip install -e .
```

## Usage

### Quick Start - Full Scan

Run a complete security analysis with all modules:

```bash
sqot full-scan /path/to/project --name "MyProject" --version "1.0.0"
```

This will generate:
- Dependency analysis
- Vulnerability scan results
- SBOM (Software Bill of Materials)
- HBOM (Hardware Bill of Materials)
- OT device detection results
- Cryptographic asset analysis

All reports are saved to `./sqot-reports/`

### Individual Commands

#### 1. Analyze Dependencies

```bash
sqot analyze-dependencies /path/to/project --output dependencies.json
```

#### 2. Scan for Vulnerabilities

```bash
sqot scan-vulnerabilities /path/to/project --output vulnerabilities.json
```

#### 3. Generate SBOM

```bash
# CycloneDX format
sqot generate-sbom /path/to/project --name "MyApp" --format cyclonedx

# SPDX format
sqot generate-sbom /path/to/project --name "MyApp" --format spdx

# Both formats
sqot generate-sbom /path/to/project --name "MyApp" --format both
```

#### 4. Generate HBOM

```bash
# With OT device detection
sqot generate-hbom --name "IndustrialSystem" --detect-ot --output ./reports

# Custom format
sqot generate-hbom --name "IndustrialSystem" --format custom
```

#### 5. Detect OT Devices

```bash
# Using configuration file
sqot detect-ot --config devices.json --output ot-devices.json

# Simulation mode
sqot detect-ot --output ot-devices.json
```

#### 6. Analyze Cryptographic Assets

```bash
# Basic analysis
sqot analyze-crypto /path/to/project --output crypto-analysis.json

# With post-quantum migration plan
sqot analyze-crypto /path/to/project --migration-plan
```

## Output Formats

### Vulnerability Scan Report

```json
{
  "summary": {
    "total_packages": 25,
    "vulnerable_packages": 3,
    "safe_packages": 22,
    "total_vulnerabilities": 5,
    "severity_breakdown": {
      "CRITICAL": 1,
      "HIGH": 2,
      "MEDIUM": 2,
      "LOW": 0
    }
  },
  "reports": [...]
}
```

### SBOM (CycloneDX Format)

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "components": [
    {
      "type": "library",
      "name": "requests",
      "version": "2.31.0",
      "purl": "pkg:pypi/requests@2.31.0"
    }
  ]
}
```

### OT Device Detection

```json
{
  "summary": {
    "total_devices": 3,
    "detected_protocols": ["Modbus", "DNP3", "OPC-UA"]
  },
  "devices": [
    {
      "device_type": "PLC",
      "manufacturer": "Siemens",
      "protocols": ["S7Comm", "Profinet"],
      "risk_assessment": {
        "risk_level": "HIGH"
      }
    }
  ]
}
```

### Crypto Agility Score

```json
{
  "summary": {
    "agility_score": {
      "score": 75.5,
      "grade": "C",
      "quantum_vulnerable": 12,
      "deprecated": 2,
      "weak": 3
    }
  }
}
```

## Use Cases

### Software Development
- Track dependencies and licenses
- Detect vulnerabilities before deployment
- Generate SBOMs for compliance
- Ensure crypto agility

### OT/ICS Security
- Inventory industrial control systems
- Detect unsecured OT protocols
- Generate HBOMs for asset management
- Assess OT device risks

### Post-Quantum Cryptography Planning
- Identify quantum-vulnerable algorithms
- Generate migration plans
- Track crypto agility progress
- Detect deprecated cryptography

### Compliance & Auditing
- SBOM generation for supply chain security
- Vulnerability reporting
- Crypto asset inventory
- Security posture assessment

## Architecture

```
sqot/
├── scanners/
│   ├── vulnerability_scanner.py  # CVE scanning
│   └── dependency_analyzer.py    # Dependency parsing
├── generators/
│   ├── sbom_generator.py         # SBOM (CycloneDX/SPDX)
│   └── hbom_generator.py         # HBOM for hardware
├── analyzers/
│   ├── ot_detector.py            # OT device detection
│   └── crypto_analyzer.py        # Crypto agility analysis
└── cli.py                        # Main CLI interface
```

## Supported Protocols (OT Detection)

- **Fieldbus**: Modbus, Profinet, S7Comm
- **SCADA**: DNP3, IEC 60870-5-104, IEC 61850
- **Industrial Ethernet**: EtherNet/IP, OPC-UA
- **Building Automation**: BACnet
- **IoT**: MQTT, CoAP

## Supported Cryptographic Algorithms

### Symmetric
- AES (128/192/256) ✓ Quantum-safe
- ChaCha20 ✓ Quantum-safe
- 3DES ⚠ Deprecated
- DES ⚠ Deprecated

### Asymmetric
- RSA (1024/2048/3072/4096) ⚠ Quantum-vulnerable
- ECC (P-256/P-384/P-521) ⚠ Quantum-vulnerable
- Ed25519, X25519 ⚠ Quantum-vulnerable

### Post-Quantum (PQC)
- CRYSTALS-Kyber ✓ NIST approved
- CRYSTALS-Dilithium ✓ NIST approved
- FALCON ✓ NIST approved
- SPHINCS+ ✓ NIST approved

### Hash Functions
- SHA-256/384/512 ✓ Quantum-safe
- SHA3 ✓ Quantum-safe
- SHA-1 ⚠ Deprecated
- MD5 ⚠ Deprecated

## Roadmap

- [ ] Integration with NVD (National Vulnerability Database)
- [ ] OSV (Open Source Vulnerabilities) API support
- [ ] Active network scanning for OT devices
- [ ] SBOM diff and comparison
- [ ] CI/CD pipeline integration
- [ ] Web dashboard for visualization
- [ ] Automated remediation suggestions
- [ ] Container image scanning

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT License - see LICENSE file for details

## Security

For security issues, please contact: security@cybersqrp.com

## Support

- Documentation: [docs/](docs/)
- Issues: [GitHub Issues](https://github.com/CYBERSQRP/SQOT/issues)
- Email: support@cybersqrp.com
