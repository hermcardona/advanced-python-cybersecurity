import os
from dataclasses import dataclass
from typing import Any
import shodan

@dataclass
class ServiceRecord:
    ip: str
    port: int
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    source: str = "shodan"

class ShodanRecon:
    def __init__(self, api_key: str | None = None):
        api_key = api_key or os.getenv("SHODAN_API_KEY")
        if not api_key:
            raise RuntimeError("SHODAN_API_KEY is not set.")
        self.client = shodan.Shodan(api_key)

    def search(self, query: str, limit: int = 50) -> list[ServiceRecord]:
        res: dict[str, Any] = self.client.search(query, limit=limit)
        out: list[ServiceRecord] = []
        for m in res.get("matches", []):
            ip = m.get("ip_str")
            port = m.get("port")
            if not ip or not port:
                continue
            out.append(ServiceRecord(
                ip=ip,
                port=int(port),
                product=m.get("product"),
                version=m.get("version"),
                banner=(m.get("data") or "").strip()[:2000],
            ))
        return out
