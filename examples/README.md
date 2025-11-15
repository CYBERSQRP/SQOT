# SQOT Examples

This directory contains example configurations and usage scenarios for SQOT.

## Files

- `sample_ot_config.json` - Example OT device configuration file

## Usage Examples

### Example 1: Analyze Python Project

```bash
# Create a sample Python project
mkdir my-project
cd my-project

# Create requirements.txt
cat > requirements.txt << EOF
requests==2.28.0
flask==2.2.0
django==3.2.15
openssl==1.1.1k
EOF

# Run SQOT analysis
sqot analyze-dependencies .
sqot scan-vulnerabilities .
sqot generate-sbom . --name "MyPythonApp" --version "1.0.0"
```

### Example 2: Full Security Scan

```bash
# Run complete scan on a project
sqot full-scan /path/to/project \
  --name "IndustrialApp" \
  --version "2.1.0" \
  --output ./security-reports
```

### Example 3: OT Device Detection

```bash
# Use the sample configuration
sqot detect-ot --config examples/sample_ot_config.json --output ot-report.json
```

### Example 4: Generate HBOM for Industrial System

```bash
sqot generate-hbom \
  --name "Factory-Floor-System" \
  --version "3.0" \
  --detect-ot \
  --format both \
  --output ./hbom-reports
```

### Example 5: Crypto Agility Analysis with Migration Plan

```bash
# Scan codebase for cryptographic usage
sqot analyze-crypto /path/to/source \
  --output crypto-report.json \
  --migration-plan
```

This will generate:
- `crypto-report.json` - Detailed crypto asset inventory
- `crypto-report-migration-plan.json` - Post-quantum migration plan

## Expected Output

After running the full scan, you'll find these files in the output directory:

```
sqot-reports/
├── dependencies.json
├── vulnerabilities.json
├── MyApp-sbom.json
├── MyApp-hbom.json
├── ot-devices.json
└── crypto-analysis.json
```

## Integration with CI/CD

### GitHub Actions Example

```yaml
name: SQOT Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Set up Python
        uses: actions/setup-python@v2
        with:
          python-version: '3.9'
      - name: Install SQOT
        run: |
          pip install sqot
      - name: Run Security Scan
        run: |
          sqot full-scan . --name "${{ github.repository }}" --output ./reports
      - name: Upload Reports
        uses: actions/upload-artifact@v2
        with:
          name: security-reports
          path: ./reports
```

### GitLab CI Example

```yaml
sqot-scan:
  stage: test
  image: python:3.9
  script:
    - pip install sqot
    - sqot full-scan . --name "$CI_PROJECT_NAME" --output ./reports
  artifacts:
    paths:
      - ./reports
    expire_in: 1 week
```
