# Herramientas/__init__.py
# Expone los módulos del paquete de forma limpia

from .network import NetworkDetector
from .arpscan import ARPScanner
from .scanner import PortScanner
from .vuln_scanner import VulnScanner
from .attacker import Attacker

__all__ = [
    "NetworkDetector",
    "ARPScanner", 
    "PortScanner",
    "VulnScanner",
    "Attacker",
]

# ```
# 
# ---
# 
#  Diagrama de Flujo de Clases
# 
# main.py
#   └── NetworkDetector     → detecta red local automáticamente
#   └── Dashboard (UI)
#         ├── usa ARPScanner      → descubre hosts con ARP
#         ├── usa PortScanner     → escanea puertos con Nmap
#         ├── usa VulnScanner     → detecta vulnerabilidades
#         ├── usa Attacker        → simula ataques controlados
#         └── usa ReportGenerator → genera el informe final
