"""
OT (Operational Technology) Device Detector
Detects and identifies OT devices, protocols, and industrial control systems
"""

import re
import json
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, field, asdict


@dataclass
class OTProtocol:
    """Represents an OT protocol"""
    name: str
    port: int
    description: str
    category: str  # fieldbus, ethernet, wireless, etc.


@dataclass
class DetectedDevice:
    """Represents a detected OT device"""
    device_type: str
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    protocols: List[str] = field(default_factory=list)
    fingerprint: Optional[str] = None
    confidence: float = 0.0
    metadata: Dict[str, str] = field(default_factory=dict)


class OTDetector:
    """Detects Operational Technology devices and protocols"""

    # Common OT protocols and their characteristics
    OT_PROTOCOLS = {
        "Modbus": OTProtocol("Modbus", 502, "Serial communication protocol for PLCs", "fieldbus"),
        "DNP3": OTProtocol("DNP3", 20000, "Distributed Network Protocol for SCADA", "scada"),
        "OPC-UA": OTProtocol("OPC-UA", 4840, "Open Platform Communications Unified Architecture", "ethernet"),
        "Profinet": OTProtocol("Profinet", 34964, "Industrial Ethernet protocol", "ethernet"),
        "EtherNet/IP": OTProtocol("EtherNet/IP", 44818, "Ethernet Industrial Protocol", "ethernet"),
        "BACnet": OTProtocol("BACnet", 47808, "Building Automation and Control Networks", "building"),
        "MQTT": OTProtocol("MQTT", 1883, "Message Queuing Telemetry Transport for IoT", "iot"),
        "CoAP": OTProtocol("CoAP", 5683, "Constrained Application Protocol", "iot"),
        "S7Comm": OTProtocol("S7Comm", 102, "Siemens S7 Communication Protocol", "fieldbus"),
        "IEC 60870-5-104": OTProtocol("IEC 60870-5-104", 2404, "Telecontrol protocol for power systems", "scada"),
        "IEC 61850": OTProtocol("IEC 61850", 102, "Power utility automation protocol", "scada"),
    }

    # Device fingerprints (vendor/model signatures)
    DEVICE_FINGERPRINTS = {
        "Siemens PLC": {
            "keywords": ["siemens", "s7-", "simatic"],
            "protocols": ["S7Comm", "Profinet"],
            "device_type": "PLC"
        },
        "Allen-Bradley PLC": {
            "keywords": ["rockwell", "allen-bradley", "controllogix", "compactlogix"],
            "protocols": ["EtherNet/IP"],
            "device_type": "PLC"
        },
        "Schneider Electric PLC": {
            "keywords": ["schneider", "modicon", "m340", "m580"],
            "protocols": ["Modbus"],
            "device_type": "PLC"
        },
        "ABB RTU": {
            "keywords": ["abb", "rtu"],
            "protocols": ["DNP3", "IEC 60870-5-104"],
            "device_type": "RTU"
        },
        "GE SCADA": {
            "keywords": ["ge", "scada", "cimplicity"],
            "protocols": ["DNP3"],
            "device_type": "SCADA"
        },
        "Honeywell DCS": {
            "keywords": ["honeywell", "experion"],
            "protocols": ["OPC-UA"],
            "device_type": "DCS"
        }
    }

    def __init__(self):
        self.detected_devices: List[DetectedDevice] = []
        self.detected_protocols: Set[str] = set()

    def detect_from_network_scan(self, scan_data: Dict) -> List[DetectedDevice]:
        """Detect OT devices from network scan data"""
        # This would integrate with actual network scanning tools
        # For now, we'll simulate detection based on provided data

        if "hosts" in scan_data:
            for host in scan_data["hosts"]:
                device = self._analyze_host(host)
                if device:
                    self.detected_devices.append(device)
                    self.detected_protocols.update(device.protocols)

        return self.detected_devices

    def detect_from_config(self, config_path: str) -> List[DetectedDevice]:
        """Detect OT devices from configuration file"""
        try:
            with open(config_path, 'r') as f:
                config_data = json.load(f)

            if "devices" in config_data:
                for device_info in config_data["devices"]:
                    device = DetectedDevice(
                        device_type=device_info.get("type", "Unknown"),
                        manufacturer=device_info.get("manufacturer"),
                        model=device_info.get("model"),
                        ip_address=device_info.get("ip"),
                        mac_address=device_info.get("mac"),
                        protocols=device_info.get("protocols", []),
                        confidence=1.0,
                        metadata=device_info.get("metadata", {})
                    )
                    self.detected_devices.append(device)
                    self.detected_protocols.update(device.protocols)

        except Exception as e:
            print(f"Error reading config: {e}")

        return self.detected_devices

    def _analyze_host(self, host_data: Dict) -> Optional[DetectedDevice]:
        """Analyze a host to determine if it's an OT device"""
        open_ports = host_data.get("ports", [])
        hostname = host_data.get("hostname", "").lower()
        banner = host_data.get("banner", "").lower()
        ip_address = host_data.get("ip")
        mac_address = host_data.get("mac")

        # Check for OT protocols on open ports
        detected_protocols = []
        for protocol_name, protocol_info in self.OT_PROTOCOLS.items():
            if protocol_info.port in open_ports:
                detected_protocols.append(protocol_name)

        # If no OT protocols detected, likely not an OT device
        if not detected_protocols:
            return None

        # Try to fingerprint the device
        device_type = "Unknown OT Device"
        manufacturer = None
        model = None
        confidence = 0.5

        search_text = f"{hostname} {banner}".lower()

        for fingerprint_name, fingerprint_data in self.DEVICE_FINGERPRINTS.items():
            # Check if any keywords match
            keyword_matches = sum(
                1 for keyword in fingerprint_data["keywords"]
                if keyword in search_text
            )

            # Check if protocols match
            protocol_matches = sum(
                1 for protocol in detected_protocols
                if protocol in fingerprint_data["protocols"]
            )

            if keyword_matches > 0 or protocol_matches > 0:
                device_type = fingerprint_data["device_type"]
                manufacturer = fingerprint_name.split()[0]
                confidence = min(1.0, (keyword_matches * 0.3 + protocol_matches * 0.4))
                break

        device = DetectedDevice(
            device_type=device_type,
            manufacturer=manufacturer,
            model=model,
            ip_address=ip_address,
            mac_address=mac_address,
            protocols=detected_protocols,
            fingerprint=search_text[:100],
            confidence=confidence,
            metadata={"hostname": hostname}
        )

        return device

    def scan_for_protocols(self, network_range: str = "192.168.1.0/24") -> Dict[str, List[int]]:
        """Scan network for OT protocols (simulation)"""
        # In a real implementation, this would perform actual network scanning
        # For demonstration, we'll return simulated results

        detected = {}

        # Simulate finding some OT protocols
        simulated_findings = {
            "Modbus": [502],
            "DNP3": [20000],
            "OPC-UA": [4840],
            "MQTT": [1883]
        }

        for protocol, ports in simulated_findings.items():
            detected[protocol] = ports
            self.detected_protocols.add(protocol)

        return detected

    def generate_device_profile(self, device: DetectedDevice) -> Dict:
        """Generate a detailed profile for a detected device"""
        profile = {
            "device_type": device.device_type,
            "manufacturer": device.manufacturer,
            "model": device.model,
            "network": {
                "ip_address": device.ip_address,
                "mac_address": device.mac_address
            },
            "protocols": device.protocols,
            "confidence": device.confidence,
            "risk_assessment": self._assess_device_risk(device),
            "recommendations": self._generate_recommendations(device),
            "metadata": device.metadata
        }

        return profile

    def _assess_device_risk(self, device: DetectedDevice) -> Dict:
        """Assess security risk of a detected OT device"""
        risk_level = "LOW"
        risk_factors = []

        # Critical device types
        if device.device_type in ["PLC", "SCADA", "DCS", "Safety System"]:
            risk_factors.append("Critical infrastructure device")
            risk_level = "HIGH"

        # Insecure protocols
        insecure_protocols = ["Modbus", "DNP3", "S7Comm"]
        if any(p in device.protocols for p in insecure_protocols):
            risk_factors.append("Uses protocols without built-in security")
            if risk_level == "LOW":
                risk_level = "MEDIUM"

        # Legacy devices
        if device.confidence < 0.7:
            risk_factors.append("Device identification uncertain")

        return {
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "cvss_base": 7.5 if risk_level == "HIGH" else 5.0 if risk_level == "MEDIUM" else 2.0
        }

    def _generate_recommendations(self, device: DetectedDevice) -> List[str]:
        """Generate security recommendations for a device"""
        recommendations = []

        if device.device_type in ["PLC", "SCADA", "DCS"]:
            recommendations.append("Implement network segmentation to isolate OT devices")
            recommendations.append("Deploy industrial firewall with deep packet inspection")

        if "Modbus" in device.protocols or "DNP3" in device.protocols:
            recommendations.append("Consider upgrading to secure variants (Modbus/TCP with TLS, DNP3 Secure Authentication)")

        if device.ip_address:
            recommendations.append("Ensure device is not directly accessible from the Internet")
            recommendations.append("Implement strict access control lists (ACLs)")

        recommendations.append("Enable logging and monitoring for anomaly detection")
        recommendations.append("Keep firmware updated with latest security patches")

        return recommendations

    def export_json(self, filepath: str):
        """Export detection results to JSON"""
        data = {
            "summary": {
                "total_devices": len(self.detected_devices),
                "detected_protocols": list(self.detected_protocols),
                "device_types": list(set(d.device_type for d in self.detected_devices))
            },
            "devices": [
                self.generate_device_profile(device)
                for device in self.detected_devices
            ]
        }

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)

    def get_summary(self) -> Dict:
        """Get summary of OT detection"""
        device_types = {}
        for device in self.detected_devices:
            device_types[device.device_type] = device_types.get(device.device_type, 0) + 1

        return {
            "total_devices_detected": len(self.detected_devices),
            "protocols_detected": list(self.detected_protocols),
            "device_types": device_types,
            "high_risk_devices": sum(
                1 for d in self.detected_devices
                if self._assess_device_risk(d)["risk_level"] == "HIGH"
            )
        }
