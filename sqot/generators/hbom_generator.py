"""
HBOM (Hardware Bill of Materials) Generator
Generates HBOM for hardware components, OT devices, and embedded systems
"""

import json
import uuid
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass, field


@dataclass
class HardwareComponent:
    """Represents a hardware component"""
    name: str
    component_type: str  # processor, memory, storage, network, sensor, controller, etc.
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    version: Optional[str] = None
    serial_number: Optional[str] = None
    firmware_version: Optional[str] = None
    description: Optional[str] = None
    properties: Dict[str, str] = field(default_factory=dict)


@dataclass
class OTDevice:
    """Represents an Operational Technology (OT) device"""
    name: str
    device_type: str  # PLC, SCADA, HMI, RTU, IED, DCS, etc.
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    firmware_version: Optional[str] = None
    protocol: Optional[str] = None  # Modbus, DNP3, OPC-UA, etc.
    criticality: str = "medium"  # low, medium, high, critical
    components: List[HardwareComponent] = field(default_factory=list)


class HBOMGenerator:
    """Generates Hardware Bill of Materials (HBOM)"""

    def __init__(self, system_name: str, system_version: str = "1.0"):
        self.system_name = system_name
        self.system_version = system_version
        self.hardware_components: List[HardwareComponent] = []
        self.ot_devices: List[OTDevice] = []
        self.timestamp = datetime.utcnow().isoformat() + "Z"

    def add_hardware_component(self, **kwargs) -> HardwareComponent:
        """Add a hardware component to the HBOM"""
        component = HardwareComponent(**kwargs)
        self.hardware_components.append(component)
        return component

    def add_ot_device(self, **kwargs) -> OTDevice:
        """Add an OT device to the HBOM"""
        device = OTDevice(**kwargs)
        self.ot_devices.append(device)
        return device

    def detect_common_ot_devices(self) -> List[OTDevice]:
        """Detect and add common OT device profiles"""
        # This is a simulation - in real implementation, this would scan network
        common_devices = [
            {
                "name": "Main PLC Controller",
                "device_type": "PLC",
                "manufacturer": "Siemens",
                "model": "S7-1200",
                "protocol": "Profinet",
                "criticality": "high"
            },
            {
                "name": "SCADA Master Station",
                "device_type": "SCADA",
                "manufacturer": "Schneider Electric",
                "model": "ClearSCADA",
                "protocol": "DNP3",
                "criticality": "critical"
            },
            {
                "name": "Operator HMI Panel",
                "device_type": "HMI",
                "manufacturer": "Rockwell Automation",
                "model": "PanelView Plus",
                "protocol": "EtherNet/IP",
                "criticality": "medium"
            }
        ]

        detected_devices = []
        for device_data in common_devices:
            device = self.add_ot_device(**device_data)
            detected_devices.append(device)

        return detected_devices

    def add_component_to_device(self, device: OTDevice, component: HardwareComponent):
        """Add a hardware component to an OT device"""
        device.components.append(component)

    def generate_hbom_cyclonedx(self) -> Dict:
        """Generate HBOM in CycloneDX format"""
        hbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": self.timestamp,
                "component": {
                    "type": "device",
                    "name": self.system_name,
                    "version": self.system_version
                },
                "tools": [
                    {
                        "vendor": "CYBERSQRP",
                        "name": "SQOT-HBOM",
                        "version": "1.0.0"
                    }
                ]
            },
            "components": []
        }

        # Add hardware components
        for comp in self.hardware_components:
            component_dict = {
                "type": "device",
                "name": comp.name,
                "description": comp.description or f"{comp.component_type} component"
            }

            if comp.manufacturer:
                component_dict["manufacturer"] = comp.manufacturer

            if comp.version:
                component_dict["version"] = comp.version

            if comp.model:
                component_dict["group"] = comp.model

            properties = []
            if comp.serial_number:
                properties.append({"name": "serial_number", "value": comp.serial_number})
            if comp.firmware_version:
                properties.append({"name": "firmware_version", "value": comp.firmware_version})
            if comp.component_type:
                properties.append({"name": "component_type", "value": comp.component_type})

            for key, value in comp.properties.items():
                properties.append({"name": key, "value": value})

            if properties:
                component_dict["properties"] = properties

            hbom["components"].append(component_dict)

        # Add OT devices
        for device in self.ot_devices:
            device_dict = {
                "type": "device",
                "name": device.name,
                "description": f"{device.device_type} device"
            }

            if device.manufacturer:
                device_dict["manufacturer"] = device.manufacturer

            if device.model:
                device_dict["group"] = device.model

            if device.firmware_version:
                device_dict["version"] = device.firmware_version

            properties = []
            if device.device_type:
                properties.append({"name": "device_type", "value": device.device_type})
            if device.ip_address:
                properties.append({"name": "ip_address", "value": device.ip_address})
            if device.mac_address:
                properties.append({"name": "mac_address", "value": device.mac_address})
            if device.protocol:
                properties.append({"name": "protocol", "value": device.protocol})
            if device.criticality:
                properties.append({"name": "criticality", "value": device.criticality})

            if properties:
                device_dict["properties"] = properties

            # Add nested components
            if device.components:
                device_dict["components"] = []
                for comp in device.components:
                    comp_dict = {
                        "type": "device",
                        "name": comp.name,
                        "description": f"{comp.component_type} component"
                    }
                    if comp.manufacturer:
                        comp_dict["manufacturer"] = comp.manufacturer
                    if comp.model:
                        comp_dict["group"] = comp.model
                    device_dict["components"].append(comp_dict)

            hbom["components"].append(device_dict)

        return hbom

    def generate_hbom_custom(self) -> Dict:
        """Generate HBOM in custom detailed format"""
        hbom = {
            "hbom_version": "1.0",
            "system": {
                "name": self.system_name,
                "version": self.system_version,
                "timestamp": self.timestamp
            },
            "hardware_components": [],
            "ot_devices": [],
            "summary": self.get_summary()
        }

        # Add hardware components
        for comp in self.hardware_components:
            hbom["hardware_components"].append({
                "name": comp.name,
                "type": comp.component_type,
                "manufacturer": comp.manufacturer,
                "model": comp.model,
                "version": comp.version,
                "serial_number": comp.serial_number,
                "firmware_version": comp.firmware_version,
                "description": comp.description,
                "properties": comp.properties
            })

        # Add OT devices
        for device in self.ot_devices:
            device_dict = {
                "name": device.name,
                "type": device.device_type,
                "manufacturer": device.manufacturer,
                "model": device.model,
                "ip_address": device.ip_address,
                "mac_address": device.mac_address,
                "firmware_version": device.firmware_version,
                "protocol": device.protocol,
                "criticality": device.criticality,
                "components": []
            }

            for comp in device.components:
                device_dict["components"].append({
                    "name": comp.name,
                    "type": comp.component_type,
                    "manufacturer": comp.manufacturer,
                    "model": comp.model,
                    "version": comp.version
                })

            hbom["ot_devices"].append(device_dict)

        return hbom

    def export_cyclonedx(self, filepath: str):
        """Export HBOM in CycloneDX format to file"""
        hbom = self.generate_hbom_cyclonedx()
        with open(filepath, 'w') as f:
            json.dump(hbom, f, indent=2)

    def export_custom(self, filepath: str):
        """Export HBOM in custom format to file"""
        hbom = self.generate_hbom_custom()
        with open(filepath, 'w') as f:
            json.dump(hbom, f, indent=2)

    def get_summary(self) -> Dict:
        """Get summary of the HBOM"""
        ot_by_type = {}
        for device in self.ot_devices:
            ot_by_type[device.device_type] = ot_by_type.get(device.device_type, 0) + 1

        hw_by_type = {}
        for comp in self.hardware_components:
            hw_by_type[comp.component_type] = hw_by_type.get(comp.component_type, 0) + 1

        critical_devices = sum(1 for d in self.ot_devices if d.criticality in ["high", "critical"])

        return {
            "system_name": self.system_name,
            "system_version": self.system_version,
            "total_hardware_components": len(self.hardware_components),
            "total_ot_devices": len(self.ot_devices),
            "critical_ot_devices": critical_devices,
            "ot_devices_by_type": ot_by_type,
            "hardware_by_type": hw_by_type,
            "timestamp": self.timestamp
        }
