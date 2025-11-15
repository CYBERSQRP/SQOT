#!/usr/bin/env python3
"""
Quick test to verify SQOT installation
"""

def test_imports():
    """Test that all modules can be imported"""
    try:
        from sqot.scanners.vulnerability_scanner import VulnerabilityScanner
        from sqot.scanners.dependency_analyzer import DependencyAnalyzer
        from sqot.generators.sbom_generator import SBOMGenerator
        from sqot.generators.hbom_generator import HBOMGenerator
        from sqot.analyzers.ot_detector import OTDetector
        from sqot.analyzers.crypto_analyzer import CryptoAgilityAnalyzer
        print("✓ All modules imported successfully")
        return True
    except ImportError as e:
        print(f"✗ Import failed: {e}")
        return False


def test_basic_functionality():
    """Test basic functionality of each module"""
    from sqot.scanners.vulnerability_scanner import VulnerabilityScanner
    from sqot.scanners.dependency_analyzer import DependencyAnalyzer
    from sqot.generators.sbom_generator import SBOMGenerator
    from sqot.generators.hbom_generator import HBOMGenerator
    from sqot.analyzers.ot_detector import OTDetector
    from sqot.analyzers.crypto_analyzer import CryptoAgilityAnalyzer

    print("\nTesting modules:")

    # Test Vulnerability Scanner
    scanner = VulnerabilityScanner()
    scanner.scan_package("requests", "2.25.0")
    print("  ✓ VulnerabilityScanner")

    # Test Dependency Analyzer
    analyzer = DependencyAnalyzer()
    print("  ✓ DependencyAnalyzer")

    # Test SBOM Generator
    sbom = SBOMGenerator("test-project", "1.0.0")
    sbom.add_component("test-lib", "1.0.0", "pypi")
    print("  ✓ SBOMGenerator")

    # Test HBOM Generator
    hbom = HBOMGenerator("test-system", "1.0")
    hbom.add_hardware_component(name="Test CPU", component_type="processor")
    print("  ✓ HBOMGenerator")

    # Test OT Detector
    ot = OTDetector()
    print("  ✓ OTDetector")

    # Test Crypto Analyzer
    crypto = CryptoAgilityAnalyzer()
    print("  ✓ CryptoAgilityAnalyzer")

    print("\n✓ All functionality tests passed")


if __name__ == "__main__":
    print("SQOT Installation Test")
    print("=" * 50)

    if test_imports():
        test_basic_functionality()
        print("\n" + "=" * 50)
        print("✓ SQOT is installed and working correctly!")
        print("\nRun 'sqot --help' to get started.")
    else:
        print("\n✗ Installation verification failed")
        print("Please ensure all dependencies are installed:")
        print("  pip install -r requirements.txt")
