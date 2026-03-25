# Herramientas/arpscan.py
# Módulo de descubrimiento de hosts mediante ARP (usa Scapy)
# Detecta todos los dispositivos activos en la red local

import logging
import time
from dataclasses import dataclass, field
from typing import Optional

from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Modelo de datos: representa un host descubierto
# ---------------------------------------------------------------------------

@dataclass
class Host:
    """
    Representa un dispositivo encontrado en la red.
    
    Usamos dataclass para tener una estructura limpia
    sin escribir __init__ manualmente.
    """
    ip: str
    mac: str
    hostname: str = "Desconocido"
    vendor: str = "Desconocido"       # Fabricante deducido por la MAC
    response_time_ms: float = 0.0     # Tiempo de respuesta en milisegundos
    is_target: bool = False           # ¿El usuario lo marcó como objetivo?

    def __str__(self) -> str:
        return f"{self.ip:18} | {self.mac:20} | {self.hostname}"


# ---------------------------------------------------------------------------
# Escáner ARP principal
# ---------------------------------------------------------------------------

class ARPScanner:
    """
    Descubre dispositivos activos en una red mediante paquetes ARP.

    Flujo:
         Construye un paquete ARP "¿Quién tiene X.X.X.X?"
         Lo envuelve en un frame Ethernet broadcast (FF:FF:FF:FF:FF:FF)
         Lo envía a toda la red y espera respuestas
         Cada respuesta = un host activo
    """

    def __init__(self, timeout: int = 2, verbose: bool = False):
        """
        Args:
            timeout: Segundos esperando respuestas ARP
            verbose: Si True, Scapy muestra detalles internos
        """
        self.timeout = timeout
        self.verbose = verbose
        self.hosts: list[Host] = []        # Hosts descubiertos
        self.scan_duration: float = 0.0    # Cuánto tardó el escaneo

    # -----------------------------------------------------------------------
    # Método principal de escaneo
    # -----------------------------------------------------------------------

    def scan(self, network_cidr: str) -> list[Host]:
        """
        Escanea el rango CIDR dado y devuelve los hosts encontrados.

        Args:
            network_cidr: Rango en formato CIDR, ej: "192.168.1.0/24"

        Returns:
            Lista de objetos Host con IP, MAC y más datos

        Raises:
            PermissionError: Si no se ejecuta con privilegios de root
            ValueError: Si el rango CIDR es inválido
        """
        logger.info(f"Iniciando escaneo ARP en: {network_cidr}")
        self.hosts.clear()

        # Construir el paquete ARP + Ethernet
        paquete = self._build_arp_packet(network_cidr)

        # Enviar y capturar respuestas
        start = time.time()
        respondidos, _ = self._send_packet(paquete)
        self.scan_duration = round(time.time() - start, 2)

        # Procesar cada respuesta recibida
        for enviado, recibido in respondidos:
            host = self._parse_response(enviado, recibido)
            self.hosts.append(host)

        # Ordenar por IP para mostrar de forma limpia
        self.hosts.sort(key=lambda h: self._ip_sort_key(h.ip))

        logger.info(
            f"Escaneo completado en {self.scan_duration}s — "
            f"{len(self.hosts)} hosts encontrados"
        )
        return self.hosts

    # -----------------------------------------------------------------------
    # Construcción del paquete ARP
    # -----------------------------------------------------------------------

    def _build_arp_packet(self, network_cidr: str):
        """
        Construye el paquete que se enviará.

        Estructura:
            Ether(dst="ff:ff:ff:ff:ff:ff")  ← broadcast a TODOS
            / ARP(pdst=network_cidr)         ← pregunta por el rango
        """
        ethernet = Ether(dst="ff:ff:ff:ff:ff:ff")   # Destino: broadcast
        arp_request = ARP(pdst=network_cidr)          # "¿Quién tiene estas IPs?"

        return ethernet / arp_request   # "/" en Scapy = apilar capas

    # -----------------------------------------------------------------------
    # Envío con manejo de errores
    # -----------------------------------------------------------------------

    def _send_packet(self, paquete):
        """
        Envía el paquete y recoge respuestas.

        srp() = Send and Receive at layer 2 (capa de enlace)
        Devuelve: (respondidos, sin_respuesta)
        """
        try:
            respondidos, sin_respuesta = srp(
                paquete,
                timeout=self.timeout,
                verbose=self.verbose,   # False = sin spam en consola
                retry=1                 # Reintenta una vez si no hay respuesta
            )
            return respondidos, sin_respuesta

        except PermissionError:
            raise PermissionError(
                "ARP requiere privilegios de root. "
                "Ejecuta con: sudo python main.py"
            )
        except Exception as e:
            logger.error(f"Error enviando paquetes ARP: {e}")
            raise

    # -----------------------------------------------------------------------
    # Procesado de respuestas
    # -----------------------------------------------------------------------

    def _parse_response(self, enviado, recibido) -> Host:
        """
        Extrae IP y MAC de cada respuesta ARP recibida.
        
        recibido[ARP].psrc = IP del que respondió
        recibido[Ether].src = MAC del que respondió
        """
        ip = recibido[ARP].psrc
        mac = recibido[Ether].src.upper()   # Normalizar a mayúsculas
        vendor = self._get_vendor(mac)

        return Host(
            ip=ip,
            mac=mac,
            vendor=vendor,
        )

    # -----------------------------------------------------------------------
    # Utilidades
    # -----------------------------------------------------------------------

    def _get_vendor(self, mac: str) -> str:
        """
        Identifica el fabricante del dispositivo por los primeros 3 bytes
        de la MAC (OUI - Organizationally Unique Identifier).

        Ejemplo: AA:BB:CC → fabricante registrado para ese prefijo
        Esto es educativo: muestra que las MACs revelan el fabricante.
        """
        # Tabla reducida de fabricantes comunes (para demo educativa)
        OUI_TABLE = {
            "00:50:56": "VMware",
            "00:0C:29": "VMware",
            "08:00:27": "VirtualBox",
            "52:54:00": "QEMU/KVM",
            "00:1A:A0": "Dell",
            "3C:D9:2B": "Hewlett-Packard",
            "F8:1A:67": "TP-Link",
            "B0:BE:76": "Raspberry Pi",
            "DC:A6:32": "Raspberry Pi",
            "00:E0:4C": "Realtek",
        }
        oui = mac[:8].upper()
        return OUI_TABLE.get(oui, "Desconocido")

    def _ip_sort_key(self, ip: str) -> tuple:
        """Convierte IP a tupla numérica para ordenar correctamente."""
        try:
            return tuple(int(p) for p in ip.split("."))
        except ValueError:
            return (0, 0, 0, 0)

    def get_hosts_as_dict(self) -> list[dict]:
        """
        Devuelve los hosts como lista de diccionarios.
        Útil para mostrar en la interfaz o generar el reporte.
        """
        return [
            {
                "ip": h.ip,
                "mac": h.mac,
                "vendor": h.vendor,
                "hostname": h.hostname,
                "is_target": h.is_target,
            }
            for h in self.hosts
        ]

    def mark_as_target(self, ip: str) -> Optional[Host]:
        """
        Marca un host como objetivo seleccionado.
        Devuelve el Host marcado o None si no existe.
        """
        for host in self.hosts:
            host.is_target = (host.ip == ip)   # Solo uno puede ser target
            if host.is_target:
                logger.info(f"Objetivo seleccionado: {host.ip} [{host.mac}]")
                return host
        return None

    def get_target(self) -> Optional[Host]:
        """Devuelve el host marcado como objetivo, o None."""
        for host in self.hosts:
            if host.is_target:
                return host
        return None

    def print_results(self) -> None:
        """Imprime tabla de resultados en consola (útil para debug)."""
        if not self.hosts:
            print("No se encontraron hosts.")
            return

        print(f"\n{'─'*60}")
        print(f"  Hosts encontrados ({len(self.hosts)}) — Red escaneada")
        print(f"{'─'*60}")
        print(f"  {'IP':<18} {'MAC':<20} {'Fabricante'}")
        print(f"{'─'*60}")

        for host in self.hosts:
            print(f"  {host.ip:<18} {host.mac:<20} {host.vendor}")

        print(f"{'─'*60}")
        print(f"  Escaneo completado en {self.scan_duration}s\n")