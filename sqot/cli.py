"""
SQOT - Security Quality Operations Tool
Main CLI interface
"""

import click
import json
import os
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

from sqot.scanners.vulnerability_scanner import VulnerabilityScanner
from sqot.scanners.dependency_analyzer import DependencyAnalyzer
from sqot.generators.sbom_generator import SBOMGenerator
from sqot.generators.hbom_generator import HBOMGenerator
from sqot.analyzers.ot_detector import OTDetector
from sqot.analyzers.crypto_analyzer import CryptoAgilityAnalyzer

console = Console()


@click.group()
@click.version_option(version="1.0.0")
def main():
    """
    SQOT - Security Quality Operations Tool

    Comprehensive tool for vulnerability scanning, dependency analysis,
    SBOM/HBOM generation, OT device detection, and crypto agility analysis.
    """
    pass


@main.command()
@click.argument('directory', type=click.Path(exists=True), default='.')
@click.option('--output', '-o', help='Output JSON file', default='dependencies.json')
def analyze_dependencies(directory, output):
    """Analyze project dependencies"""
    console.print("\n[bold cyan]Analyzing Dependencies...[/bold cyan]\n")

    analyzer = DependencyAnalyzer()
    dependencies = analyzer.analyze_directory(directory)

    if not dependencies:
        console.print("[yellow]No dependencies found in the directory.[/yellow]")
        return

    # Display summary
    table = Table(title="Dependency Summary")
    table.add_column("Ecosystem", style="cyan")
    table.add_column("Count", style="magenta")

    counts = analyzer.get_dependency_count()
    for ecosystem, count in counts.items():
        table.add_row(ecosystem, str(count))

    console.print(table)
    console.print(f"\n[green]Total dependencies: {len(dependencies)}[/green]")

    # Export to JSON
    analyzer.export_json(output)
    console.print(f"[green]Results exported to {output}[/green]\n")


@main.command()
@click.argument('directory', type=click.Path(exists=True), default='.')
@click.option('--output', '-o', help='Output JSON file', default='vulnerabilities.json')
def scan_vulnerabilities(directory, output):
    """Scan dependencies for vulnerabilities"""
    console.print("\n[bold cyan]Scanning for Vulnerabilities...[/bold cyan]\n")

    # First analyze dependencies
    analyzer = DependencyAnalyzer()
    dependencies = analyzer.analyze_directory(directory)

    if not dependencies:
        console.print("[yellow]No dependencies found to scan.[/yellow]")
        return

    # Convert to format for vulnerability scanner
    packages = [{"name": d.name, "version": d.version} for d in dependencies]

    # Scan for vulnerabilities
    scanner = VulnerabilityScanner()
    scanner.scan_packages(packages)

    # Display results
    summary = scanner.get_summary()

    console.print(f"[bold]Total Packages Scanned:[/bold] {summary['total_packages']}")
    console.print(f"[red]Vulnerable Packages:[/red] {summary['vulnerable_packages']}")
    console.print(f"[green]Safe Packages:[/green] {summary['safe_packages']}")
    console.print(f"\n[bold]Vulnerabilities by Severity:[/bold]")

    for severity, count in summary['severity_breakdown'].items():
        if count > 0:
            color = "red" if severity == "CRITICAL" else "yellow" if severity == "HIGH" else "white"
            console.print(f"  [{color}]{severity}:[/{color}] {count}")

    # Show vulnerable packages
    if summary['vulnerable_packages'] > 0:
        console.print("\n[bold]Vulnerable Packages:[/bold]")
        for report in scanner.reports:
            if report.vulnerabilities:
                console.print(f"\n[red]• {report.package_name} {report.package_version}[/red]")
                for vuln in report.vulnerabilities:
                    console.print(f"  - {vuln.cve_id}: {vuln.description}")
                    if vuln.fixed_version:
                        console.print(f"    [green]Fix: Upgrade to {vuln.fixed_version}[/green]")

    # Export to JSON
    scanner.export_json(output)
    console.print(f"\n[green]Results exported to {output}[/green]\n")


@main.command()
@click.argument('directory', type=click.Path(exists=True), default='.')
@click.option('--name', '-n', help='Project name', required=True)
@click.option('--version', '-v', help='Project version', default='1.0.0')
@click.option('--format', '-f', type=click.Choice(['cyclonedx', 'spdx', 'both']), default='cyclonedx')
@click.option('--output', '-o', help='Output directory', default='.')
def generate_sbom(directory, name, version, format, output):
    """Generate Software Bill of Materials (SBOM)"""
    console.print("\n[bold cyan]Generating SBOM...[/bold cyan]\n")

    # Analyze dependencies
    analyzer = DependencyAnalyzer()
    dependencies = analyzer.analyze_directory(directory)

    if not dependencies:
        console.print("[yellow]No dependencies found to generate SBOM.[/yellow]")
        return

    # Create SBOM generator
    sbom_gen = SBOMGenerator(name, version)

    # Add components
    for dep in dependencies:
        sbom_gen.add_component(
            name=dep.name,
            version=dep.version,
            ecosystem=dep.ecosystem,
            license=dep.license,
            description=dep.description
        )

    # Generate and export
    output_dir = Path(output)
    output_dir.mkdir(exist_ok=True)

    if format in ['cyclonedx', 'both']:
        cyclonedx_file = output_dir / f"{name}-sbom-cyclonedx.json"
        sbom_gen.export_cyclonedx(str(cyclonedx_file))
        console.print(f"[green]CycloneDX SBOM exported to {cyclonedx_file}[/green]")

    if format in ['spdx', 'both']:
        spdx_file = output_dir / f"{name}-sbom-spdx.json"
        sbom_gen.export_spdx(str(spdx_file))
        console.print(f"[green]SPDX SBOM exported to {spdx_file}[/green]")

    summary = sbom_gen.get_summary()
    console.print(f"\n[bold]SBOM Summary:[/bold]")
    console.print(f"  Components: {summary['total_components']}")
    console.print()


@main.command()
@click.option('--name', '-n', help='System name', required=True)
@click.option('--version', '-v', help='System version', default='1.0')
@click.option('--detect-ot', is_flag=True, help='Auto-detect common OT devices')
@click.option('--format', '-f', type=click.Choice(['cyclonedx', 'custom', 'both']), default='custom')
@click.option('--output', '-o', help='Output directory', default='.')
def generate_hbom(name, version, detect_ot, format, output):
    """Generate Hardware Bill of Materials (HBOM)"""
    console.print("\n[bold cyan]Generating HBOM...[/bold cyan]\n")

    hbom_gen = HBOMGenerator(name, version)

    # Add sample hardware components
    hbom_gen.add_hardware_component(
        name="Main CPU",
        component_type="processor",
        manufacturer="Intel",
        model="Xeon E5-2670",
        version="v3",
        properties={"cores": "12", "threads": "24", "frequency": "2.3GHz"}
    )

    hbom_gen.add_hardware_component(
        name="System Memory",
        component_type="memory",
        manufacturer="Samsung",
        model="DDR4",
        version="2400MHz",
        properties={"capacity": "64GB"}
    )

    # Detect OT devices if requested
    if detect_ot:
        console.print("[cyan]Detecting OT devices...[/cyan]")
        detected = hbom_gen.detect_common_ot_devices()
        console.print(f"[green]Detected {len(detected)} OT devices[/green]\n")

    # Generate and export
    output_dir = Path(output)
    output_dir.mkdir(exist_ok=True)

    if format in ['cyclonedx', 'both']:
        cyclonedx_file = output_dir / f"{name}-hbom-cyclonedx.json"
        hbom_gen.export_cyclonedx(str(cyclonedx_file))
        console.print(f"[green]CycloneDX HBOM exported to {cyclonedx_file}[/green]")

    if format in ['custom', 'both']:
        custom_file = output_dir / f"{name}-hbom.json"
        hbom_gen.export_custom(str(custom_file))
        console.print(f"[green]Custom HBOM exported to {custom_file}[/green]")

    summary = hbom_gen.get_summary()
    console.print(f"\n[bold]HBOM Summary:[/bold]")
    console.print(f"  Hardware Components: {summary['total_hardware_components']}")
    console.print(f"  OT Devices: {summary['total_ot_devices']}")
    console.print(f"  Critical OT Devices: {summary['critical_ot_devices']}")
    console.print()


@main.command()
@click.option('--config', '-c', help='Configuration file with device info')
@click.option('--output', '-o', help='Output JSON file', default='ot-devices.json')
def detect_ot(config, output):
    """Detect Operational Technology (OT) devices"""
    console.print("\n[bold cyan]Detecting OT Devices...[/bold cyan]\n")

    detector = OTDetector()

    if config and os.path.exists(config):
        detector.detect_from_config(config)
    else:
        # Simulate detection
        console.print("[yellow]No config provided. Running simulation...[/yellow]\n")

        # Simulate some detected devices
        simulated_scan = {
            "hosts": [
                {
                    "ip": "192.168.1.10",
                    "mac": "00:1A:2B:3C:4D:5E",
                    "hostname": "siemens-plc-01",
                    "ports": [102, 502],
                    "banner": "Siemens S7-1200 PLC"
                },
                {
                    "ip": "192.168.1.20",
                    "mac": "00:1A:2B:3C:4D:5F",
                    "hostname": "scada-master",
                    "ports": [20000],
                    "banner": "SCADA Master Station"
                }
            ]
        }
        detector.detect_from_network_scan(simulated_scan)

    if not detector.detected_devices:
        console.print("[yellow]No OT devices detected.[/yellow]")
        return

    # Display results
    table = Table(title="Detected OT Devices")
    table.add_column("Device Type", style="cyan")
    table.add_column("Manufacturer", style="magenta")
    table.add_column("IP Address", style="yellow")
    table.add_column("Protocols", style="green")
    table.add_column("Confidence", style="blue")

    for device in detector.detected_devices:
        table.add_row(
            device.device_type,
            device.manufacturer or "Unknown",
            device.ip_address or "N/A",
            ", ".join(device.protocols),
            f"{device.confidence:.0%}"
        )

    console.print(table)

    summary = detector.get_summary()
    console.print(f"\n[bold]Detection Summary:[/bold]")
    console.print(f"  Total Devices: {summary['total_devices_detected']}")
    console.print(f"  High-Risk Devices: {summary['high_risk_devices']}")
    console.print(f"  Protocols: {', '.join(summary['protocols_detected'])}")

    # Export to JSON
    detector.export_json(output)
    console.print(f"\n[green]Results exported to {output}[/green]\n")


@main.command()
@click.argument('directory', type=click.Path(exists=True), default='.')
@click.option('--output', '-o', help='Output JSON file', default='crypto-analysis.json')
@click.option('--migration-plan', is_flag=True, help='Generate PQC migration plan')
def analyze_crypto(directory, output, migration_plan):
    """Analyze cryptographic assets and crypto agility"""
    console.print("\n[bold cyan]Analyzing Cryptographic Assets...[/bold cyan]\n")

    analyzer = CryptoAgilityAnalyzer()
    analyzer.scan_directory(directory)

    if analyzer.inventory.total_assets == 0:
        console.print("[yellow]No cryptographic assets detected.[/yellow]")
        return

    # Display agility score
    agility_score = analyzer.get_crypto_agility_score()

    score_color = "green" if agility_score['grade'] in ['A', 'B'] else "yellow" if agility_score['grade'] == 'C' else "red"

    console.print(Panel(
        f"[bold {score_color}]Crypto Agility Score: {agility_score['score']}/100 (Grade: {agility_score['grade']})[/bold {score_color}]\n\n"
        f"Total Assets: {agility_score['total_assets']}\n"
        f"Quantum Vulnerable: {agility_score['quantum_vulnerable']}\n"
        f"Deprecated: {agility_score['deprecated']}\n"
        f"Weak Crypto: {agility_score['weak']}",
        title="Crypto Agility Assessment"
    ))

    # Display asset breakdown
    console.print("\n[bold]Asset Breakdown:[/bold]")

    crypto_by_category = {}
    for asset in analyzer.inventory.assets:
        category = asset.category or "unknown"
        crypto_by_category[category] = crypto_by_category.get(category, 0) + 1

    for category, count in crypto_by_category.items():
        console.print(f"  {category}: {count}")

    # Show critical issues
    critical_assets = [a for a in analyzer.inventory.assets if a.risk_level in ["HIGH", "CRITICAL"]]
    if critical_assets:
        console.print("\n[bold red]Critical Issues:[/bold red]")
        for asset in critical_assets[:5]:  # Show top 5
            console.print(f"  • {asset.name} at {asset.location}")
            console.print(f"    Risk: {asset.risk_level}")
            if asset.recommendations:
                console.print(f"    → {asset.recommendations[0]}")

    # Export results
    analyzer.export_json(output)
    console.print(f"\n[green]Results exported to {output}[/green]")

    # Generate migration plan if requested
    if migration_plan:
        plan = analyzer.get_migration_plan()
        plan_file = output.replace('.json', '-migration-plan.json')

        with open(plan_file, 'w') as f:
            json.dump(plan, f, indent=2)

        console.print(f"[green]Migration plan exported to {plan_file}[/green]")

        console.print("\n[bold]Post-Quantum Migration Plan:[/bold]")
        console.print(f"  Estimated Effort: {plan['estimated_effort']}")

        if plan['immediate_actions']:
            console.print("\n  [red]Immediate Actions:[/red]")
            for action in plan['immediate_actions']:
                console.print(f"    • {action['action']}")

    console.print()


@main.command()
@click.argument('directory', type=click.Path(exists=True), default='.')
@click.option('--name', '-n', help='Project/System name', required=True)
@click.option('--version', '-v', help='Version', default='1.0.0')
@click.option('--output', '-o', help='Output directory', default='./sqot-reports')
def full_scan(directory, name, version, output):
    """Run complete security analysis (all modules)"""
    console.print("\n[bold cyan]═══════════════════════════════════════[/bold cyan]")
    console.print("[bold cyan]  SQOT Full Security Scan[/bold cyan]")
    console.print("[bold cyan]═══════════════════════════════════════[/bold cyan]\n")

    output_dir = Path(output)
    output_dir.mkdir(exist_ok=True)

    # 1. Dependency Analysis
    console.print("[bold]1. Analyzing Dependencies...[/bold]")
    analyzer = DependencyAnalyzer()
    dependencies = analyzer.analyze_directory(directory)
    analyzer.export_json(str(output_dir / "dependencies.json"))
    console.print(f"   ✓ Found {len(dependencies)} dependencies\n")

    # 2. Vulnerability Scanning
    console.print("[bold]2. Scanning Vulnerabilities...[/bold]")
    packages = [{"name": d.name, "version": d.version} for d in dependencies]
    scanner = VulnerabilityScanner()
    scanner.scan_packages(packages)
    scanner.export_json(str(output_dir / "vulnerabilities.json"))
    vuln_summary = scanner.get_summary()
    console.print(f"   ✓ Found {vuln_summary['total_vulnerabilities']} vulnerabilities\n")

    # 3. SBOM Generation
    console.print("[bold]3. Generating SBOM...[/bold]")
    sbom_gen = SBOMGenerator(name, version)
    for dep in dependencies:
        sbom_gen.add_component(dep.name, dep.version, dep.ecosystem)
    sbom_gen.export_cyclonedx(str(output_dir / f"{name}-sbom.json"))
    console.print(f"   ✓ SBOM generated with {len(dependencies)} components\n")

    # 4. HBOM Generation
    console.print("[bold]4. Generating HBOM...[/bold]")
    hbom_gen = HBOMGenerator(name, version)
    hbom_gen.detect_common_ot_devices()
    hbom_gen.export_custom(str(output_dir / f"{name}-hbom.json"))
    hbom_summary = hbom_gen.get_summary()
    console.print(f"   ✓ HBOM generated with {hbom_summary['total_ot_devices']} OT devices\n")

    # 5. OT Detection
    console.print("[bold]5. Detecting OT Devices...[/bold]")
    ot_detector = OTDetector()
    ot_detector.scan_for_protocols()
    ot_detector.export_json(str(output_dir / "ot-devices.json"))
    ot_summary = ot_detector.get_summary()
    console.print(f"   ✓ Detected {ot_summary['total_devices_detected']} OT devices\n")

    # 6. Crypto Analysis
    console.print("[bold]6. Analyzing Cryptographic Assets...[/bold]")
    crypto_analyzer = CryptoAgilityAnalyzer()
    crypto_analyzer.scan_directory(directory)
    crypto_analyzer.export_json(str(output_dir / "crypto-analysis.json"))
    crypto_score = crypto_analyzer.get_crypto_agility_score()
    console.print(f"   ✓ Crypto Agility Score: {crypto_score['score']}/100 (Grade: {crypto_score['grade']})\n")

    # Summary Report
    console.print("\n[bold cyan]═══════════════════════════════════════[/bold cyan]")
    console.print("[bold cyan]  Scan Complete - Summary Report[/bold cyan]")
    console.print("[bold cyan]═══════════════════════════════════════[/bold cyan]\n")

    console.print(f"[bold]Dependencies:[/bold] {len(dependencies)}")
    console.print(f"[bold]Vulnerabilities:[/bold] {vuln_summary['total_vulnerabilities']} ({vuln_summary['severity_breakdown'].get('CRITICAL', 0)} Critical)")
    console.print(f"[bold]OT Devices:[/bold] {hbom_summary['total_ot_devices']} ({hbom_summary['critical_ot_devices']} Critical)")
    console.print(f"[bold]Crypto Assets:[/bold] {crypto_score['total_assets']} ({crypto_score['quantum_vulnerable']} Quantum Vulnerable)")
    console.print(f"\n[green]All reports saved to: {output_dir}[/green]\n")


if __name__ == '__main__':
    main()
