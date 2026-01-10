import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass


@dataclass
class ScanResult:
    ip: str
    port: int
    protocol: str
    service: str | None
    product: str | None
    version: str | None
    source: str = "nmap"


class NmapScanner:
    def __init__(self, timeout: int = 60):
        self.timeout = timeout

    def scan(self, ip: str, ports: list[int]) -> list[ScanResult]:
        port_arg = ",".join(str(p) for p in ports)

        cmd = [
            "nmap",
            "-sT",      # TCP connect (safe)
            "-sV",      # service/version detection
            "-p", port_arg,
            "-oX", "-", # XML to stdout
            ip,
        ]

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip())

        return self._parse_xml(proc.stdout)

    def _parse_xml(self, xml_data: str) -> list[ScanResult]:
        results: list[ScanResult] = []
        root = ET.fromstring(xml_data)

        for host in root.findall("host"):
            addr = host.find("address")
            if addr is None:
                continue
            ip = addr.attrib.get("addr")

            for port in host.findall(".//port"):
                portid = int(port.attrib.get("portid"))
                proto = port.attrib.get("protocol")

                service = port.find("service")
                if service is not None:
                    results.append(
                        ScanResult(
                            ip=ip,
                            port=portid,
                            protocol=proto,
                            service=service.attrib.get("name"),
                            product=service.attrib.get("product"),
                            version=service.attrib.get("version"),
                        )
                    )

        return results
