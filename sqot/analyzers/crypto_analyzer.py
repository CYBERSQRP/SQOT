"""
Crypto Agility Analyzer
Analyzes cryptographic assets, algorithms, and prepares for post-quantum transition
"""

import re
import json
import os
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, field, asdict
from pathlib import Path


@dataclass
class CryptoAsset:
    """Represents a cryptographic asset"""
    asset_type: str  # algorithm, key, certificate, protocol
    name: str
    location: str
    algorithm: Optional[str] = None
    key_size: Optional[int] = None
    category: Optional[str] = None  # symmetric, asymmetric, hash, signature
    quantum_safe: bool = False
    deprecated: bool = False
    risk_level: str = "UNKNOWN"
    recommendations: List[str] = field(default_factory=list)


@dataclass
class CryptoInventory:
    """Complete cryptographic inventory"""
    assets: List[CryptoAsset] = field(default_factory=list)
    total_assets: int = 0
    quantum_vulnerable: int = 0
    deprecated_crypto: int = 0
    weak_crypto: int = 0


class CryptoAgilityAnalyzer:
    """Analyzes cryptographic implementations for agility and quantum-readiness"""

    # Cryptographic algorithm classifications
    CRYPTO_ALGORITHMS = {
        # Symmetric encryption
        "AES-256": {"category": "symmetric", "key_size": 256, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "AES-192": {"category": "symmetric", "key_size": 192, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "AES-128": {"category": "symmetric", "key_size": 128, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "ChaCha20": {"category": "symmetric", "key_size": 256, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "3DES": {"category": "symmetric", "key_size": 168, "quantum_safe": False, "deprecated": True, "risk": "HIGH"},
        "DES": {"category": "symmetric", "key_size": 56, "quantum_safe": False, "deprecated": True, "risk": "CRITICAL"},
        "RC4": {"category": "symmetric", "key_size": 128, "quantum_safe": False, "deprecated": True, "risk": "CRITICAL"},

        # Asymmetric encryption
        "RSA-4096": {"category": "asymmetric", "key_size": 4096, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "RSA-3072": {"category": "asymmetric", "key_size": 3072, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "RSA-2048": {"category": "asymmetric", "key_size": 2048, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "RSA-1024": {"category": "asymmetric", "key_size": 1024, "quantum_safe": False, "deprecated": True, "risk": "HIGH"},
        "ECC-P256": {"category": "asymmetric", "key_size": 256, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "ECC-P384": {"category": "asymmetric", "key_size": 384, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "ECC-P521": {"category": "asymmetric", "key_size": 521, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "Ed25519": {"category": "asymmetric", "key_size": 255, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},
        "X25519": {"category": "asymmetric", "key_size": 255, "quantum_safe": False, "deprecated": False, "risk": "MEDIUM"},

        # Post-Quantum (PQC) algorithms
        "CRYSTALS-Kyber": {"category": "pqc-kem", "key_size": 0, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "CRYSTALS-Dilithium": {"category": "pqc-signature", "key_size": 0, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "FALCON": {"category": "pqc-signature", "key_size": 0, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "SPHINCS+": {"category": "pqc-signature", "key_size": 0, "quantum_safe": True, "deprecated": False, "risk": "LOW"},

        # Hash functions
        "SHA-256": {"category": "hash", "key_size": 256, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "SHA-384": {"category": "hash", "key_size": 384, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "SHA-512": {"category": "hash", "key_size": 512, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "SHA3-256": {"category": "hash", "key_size": 256, "quantum_safe": True, "deprecated": False, "risk": "LOW"},
        "SHA-1": {"category": "hash", "key_size": 160, "quantum_safe": False, "deprecated": True, "risk": "HIGH"},
        "MD5": {"category": "hash", "key_size": 128, "quantum_safe": False, "deprecated": True, "risk": "CRITICAL"},
    }

    # Pattern matching for crypto detection in code
    CRYPTO_PATTERNS = {
        "AES": r'\b(AES|aes)[-_]?(256|192|128)?\b',
        "RSA": r'\b(RSA|rsa)[-_]?(4096|3072|2048|1024)?\b',
        "SHA": r'\b(SHA|sha)[-_]?(512|384|256|1)\b',
        "MD5": r'\bMD5|md5\b',
        "DES": r'\b(3DES|DES|des)\b',
        "ECC": r'\b(ECC|ECDSA|ECDH|P-256|P-384|P-521)\b',
        "Ed25519": r'\bEd25519|ed25519\b',
        "ChaCha20": r'\bChaCha20|chacha20\b',
    }

    def __init__(self):
        self.inventory = CryptoInventory()
        self.scanned_files: Set[str] = set()

    def scan_directory(self, directory: str, extensions: List[str] = None) -> CryptoInventory:
        """Scan directory for cryptographic assets"""
        if extensions is None:
            extensions = ['.py', '.java', '.js', '.go', '.c', '.cpp', '.rs', '.rb', '.php']

        path = Path(directory)

        for file_path in path.rglob('*'):
            if file_path.is_file() and file_path.suffix in extensions:
                self.scan_file(str(file_path))

        self._calculate_summary()
        return self.inventory

    def scan_file(self, filepath: str):
        """Scan a single file for cryptographic usage"""
        if filepath in self.scanned_files:
            return

        self.scanned_files.add(filepath)

        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                self._detect_crypto_in_content(content, filepath)
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")

    def _detect_crypto_in_content(self, content: str, filepath: str):
        """Detect cryptographic algorithms in file content"""
        for algo_family, pattern in self.CRYPTO_PATTERNS.items():
            matches = re.finditer(pattern, content, re.IGNORECASE)

            for match in matches:
                matched_text = match.group(0)
                line_num = content[:match.start()].count('\n') + 1

                # Determine specific algorithm
                algorithm = self._identify_algorithm(matched_text)

                if algorithm and algorithm in self.CRYPTO_ALGORITHMS:
                    algo_info = self.CRYPTO_ALGORITHMS[algorithm]

                    asset = CryptoAsset(
                        asset_type="algorithm",
                        name=algorithm,
                        location=f"{filepath}:{line_num}",
                        algorithm=algorithm,
                        key_size=algo_info.get("key_size"),
                        category=algo_info.get("category"),
                        quantum_safe=algo_info.get("quantum_safe", False),
                        deprecated=algo_info.get("deprecated", False),
                        risk_level=algo_info.get("risk", "UNKNOWN"),
                        recommendations=self._generate_recommendations(algorithm, algo_info)
                    )

                    self.inventory.assets.append(asset)

    def _identify_algorithm(self, matched_text: str) -> Optional[str]:
        """Identify specific algorithm from matched text"""
        text_upper = matched_text.upper()

        # Check exact matches first
        for algo_name in self.CRYPTO_ALGORITHMS.keys():
            if algo_name.upper() in text_upper or algo_name.upper().replace('-', '') in text_upper.replace('-', '').replace('_', ''):
                return algo_name

        # Pattern-based identification
        if 'AES' in text_upper:
            if '256' in text_upper:
                return 'AES-256'
            elif '192' in text_upper:
                return 'AES-192'
            elif '128' in text_upper:
                return 'AES-128'
            return 'AES-256'  # Default to strongest

        if 'RSA' in text_upper:
            if '4096' in text_upper:
                return 'RSA-4096'
            elif '3072' in text_upper:
                return 'RSA-3072'
            elif '2048' in text_upper:
                return 'RSA-2048'
            elif '1024' in text_upper:
                return 'RSA-1024'
            return 'RSA-2048'  # Default

        if 'SHA' in text_upper:
            if '512' in text_upper:
                return 'SHA-512'
            elif '384' in text_upper:
                return 'SHA-384'
            elif '256' in text_upper:
                return 'SHA-256'
            elif '1' in text_upper:
                return 'SHA-1'
            return 'SHA-256'  # Default

        if 'MD5' in text_upper:
            return 'MD5'

        if '3DES' in text_upper:
            return '3DES'
        elif 'DES' in text_upper:
            return 'DES'

        if 'P-256' in text_upper or 'P256' in text_upper:
            return 'ECC-P256'
        if 'P-384' in text_upper or 'P384' in text_upper:
            return 'ECC-P384'
        if 'P-521' in text_upper or 'P521' in text_upper:
            return 'ECC-P521'

        if 'ED25519' in text_upper:
            return 'Ed25519'

        if 'CHACHA20' in text_upper:
            return 'ChaCha20'

        return None

    def _generate_recommendations(self, algorithm: str, algo_info: Dict) -> List[str]:
        """Generate recommendations for crypto agility"""
        recommendations = []

        if algo_info.get("deprecated"):
            recommendations.append(f"URGENT: {algorithm} is deprecated and should be replaced immediately")

        if algo_info.get("risk") in ["HIGH", "CRITICAL"]:
            recommendations.append(f"HIGH RISK: {algorithm} has known vulnerabilities")

        if not algo_info.get("quantum_safe") and algo_info.get("category") == "asymmetric":
            recommendations.append("Quantum vulnerable: Consider hybrid classical/post-quantum approach")
            recommendations.append("Plan migration to NIST-approved PQC algorithms (Kyber, Dilithium)")

        if algorithm == "RSA-2048":
            recommendations.append("Consider upgrading to RSA-3072 or RSA-4096 for long-term security")

        if algorithm in ["MD5", "SHA-1"]:
            recommendations.append("Replace with SHA-256 or SHA-3 family")

        if algorithm in ["DES", "3DES"]:
            recommendations.append("Replace with AES-256")

        # Crypto agility recommendations
        if not algo_info.get("quantum_safe"):
            recommendations.append("Implement crypto-agility framework to enable algorithm switching")

        return recommendations

    def _calculate_summary(self):
        """Calculate summary statistics"""
        self.inventory.total_assets = len(self.inventory.assets)
        self.inventory.quantum_vulnerable = sum(
            1 for asset in self.inventory.assets
            if not asset.quantum_safe and asset.category in ["asymmetric", "pqc-kem", "pqc-signature"]
        )
        self.inventory.deprecated_crypto = sum(
            1 for asset in self.inventory.assets if asset.deprecated
        )
        self.inventory.weak_crypto = sum(
            1 for asset in self.inventory.assets
            if asset.risk_level in ["HIGH", "CRITICAL"]
        )

    def get_crypto_agility_score(self) -> Dict:
        """Calculate crypto agility readiness score"""
        total = self.inventory.total_assets
        if total == 0:
            return {"score": 0, "grade": "N/A", "details": "No cryptographic assets detected"}

        # Calculate score components
        quantum_safe_ratio = sum(1 for a in self.inventory.assets if a.quantum_safe) / total
        no_deprecated_ratio = 1 - (self.inventory.deprecated_crypto / total)
        no_weak_ratio = 1 - (self.inventory.weak_crypto / total)

        # Weighted score
        score = (quantum_safe_ratio * 0.4 + no_deprecated_ratio * 0.4 + no_weak_ratio * 0.2) * 100

        # Assign grade
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 60:
            grade = "D"
        else:
            grade = "F"

        return {
            "score": round(score, 2),
            "grade": grade,
            "details": {
                "quantum_safe_ratio": round(quantum_safe_ratio * 100, 2),
                "no_deprecated_ratio": round(no_deprecated_ratio * 100, 2),
                "no_weak_ratio": round(no_weak_ratio * 100, 2)
            },
            "total_assets": total,
            "quantum_vulnerable": self.inventory.quantum_vulnerable,
            "deprecated": self.inventory.deprecated_crypto,
            "weak": self.inventory.weak_crypto
        }

    def export_json(self, filepath: str):
        """Export crypto analysis to JSON"""
        data = {
            "summary": {
                "total_assets": self.inventory.total_assets,
                "quantum_vulnerable": self.inventory.quantum_vulnerable,
                "deprecated_crypto": self.inventory.deprecated_crypto,
                "weak_crypto": self.inventory.weak_crypto,
                "agility_score": self.get_crypto_agility_score()
            },
            "assets": [asdict(asset) for asset in self.inventory.assets],
            "scanned_files": list(self.scanned_files)
        }

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)

    def get_migration_plan(self) -> Dict:
        """Generate post-quantum migration plan"""
        migration_plan = {
            "immediate_actions": [],
            "short_term": [],
            "long_term": [],
            "estimated_effort": "MEDIUM"
        }

        # Immediate: Replace deprecated/weak crypto
        deprecated_assets = [a for a in self.inventory.assets if a.deprecated]
        if deprecated_assets:
            migration_plan["immediate_actions"].append({
                "priority": "CRITICAL",
                "action": f"Replace {len(deprecated_assets)} deprecated cryptographic implementations",
                "assets": [a.name for a in deprecated_assets[:5]]  # Top 5
            })

        # Short-term: Implement hybrid crypto
        quantum_vulnerable = [a for a in self.inventory.assets if not a.quantum_safe and a.category == "asymmetric"]
        if quantum_vulnerable:
            migration_plan["short_term"].append({
                "priority": "HIGH",
                "action": "Implement hybrid classical/post-quantum cryptography",
                "affected_assets": len(quantum_vulnerable)
            })

        # Long-term: Full PQC migration
        migration_plan["long_term"].append({
            "priority": "MEDIUM",
            "action": "Complete migration to NIST-approved post-quantum algorithms",
            "target_algorithms": ["CRYSTALS-Kyber", "CRYSTALS-Dilithium", "FALCON"]
        })

        # Estimate effort
        if len(deprecated_assets) > 10 or len(quantum_vulnerable) > 20:
            migration_plan["estimated_effort"] = "HIGH"
        elif len(deprecated_assets) > 5 or len(quantum_vulnerable) > 10:
            migration_plan["estimated_effort"] = "MEDIUM"
        else:
            migration_plan["estimated_effort"] = "LOW"

        return migration_plan
