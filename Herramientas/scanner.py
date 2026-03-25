# Herramientas/scanner.py
# Módulo de escaneo de puertos y detección de servicios con Nmap
# Usa python-nmap como wrapper sobre el binario nmap del sistema

import logging
import time
from dataclasses import dataclass, field
from typing import Optional

import nmap 

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Modelos de datos
# ---------------------------------------------------------------------------

@dataclass
class Puerto:
    """
    Representa un puerto escaneado y su estado.
    
    estado puede ser: open | closed | filtered
    """
    numero: int
    protocolo: str          # tcp / udp
    estado: str             # open / closed / filtered
    servicio: str           # http, ssh, ftp...
    version: str = ""       # Versión del software detectada
    extra_info: str = ""    # Info adicional que devuelve nmap

    @property
    def esta_abierto(self) -> bool:
        return self.estado == "open"

    def __str__(self) -> str:
        version = f" ({self.version})" if self.version else ""
        return f"{self.numero:>5}/{self.protocolo}  {self.estado:<10}  {self.servicio}{version}"


@dataclass
class ResultadoScan:
    """
    Resultado completo del escaneo de un host.
    Agrupa todos los puertos encontrados y metadatos del escaneo.
    """
    ip: str
    hostname: str = "Desconocido"
    estado_host: str = "unknown"        # up / down / unknown
    sistema_operativo: str = "?"        # OS detectado (si es posible)
    puertos: list[Puerto] = field(default_factory=list)
    duracion: float = 0.0               # Segundos que tardó el escaneo
    comando_nmap: str = ""              # El comando exacto ejecutado

    @property
    def puertos_abiertos(self) -> list[Puerto]:
        """Filtra y devuelve solo los puertos con estado 'open'."""
        return [p for p in self.puertos if p.esta_abierto]

    def resumen(self) -> str:
        abiertos = len(self.puertos_abiertos)
        total = len(self.puertos)
        return f"{self.ip} — {abiertos} abiertos de {total} escaneados"


# ---------------------------------------------------------------------------
# Escáner principal
# ---------------------------------------------------------------------------

class PortScanner:
    """
    Wrapper  sobre python-nmap.
    
    Ofrece tres modos de escaneo según la fase del pentest:
        - rapido:    Top 100 puertos, sin detección de versión
        - completo:  Puertos definidos + detección de versión
        - sigiloso:  SYN scan (half-open), menos detectable
    
.
    """

    # Perfiles de escaneo predefinidos
    # Cada perfil es un diccionario con argumentos para nmap
    PERFILES = {
        "rapido": {
            "descripcion": "Top 100 puertos, rápido",
            "args": "-F --open -T4",
            # -F         = Fast mode (top 100 puertos)
            # --open     = Mostrar solo puertos abiertos
            # -T4        = Velocidad agresiva (1-5, 4 es bueno balance)
        },
        "completo": {
            "descripcion": "Puertos seleccionados + versiones",
            "args": "-sV -T4 --version-intensity 5",
            # -sV        = Detectar versión del servicio
            # --version-intensity 5 = Intensidad media de detección
        },
        "sigiloso": {
            "descripcion": "SYN scan (half-open), menos detectable",
            "args": "-sS -T2 --open",
            # -sS        = SYN scan: envía SYN, no completa el handshake
            # -T2        = Velocidad baja (más sigiloso)
            # Requiere root
        },
    }

    def __init__(self, puertos: str = "21,22,23,25,53,80,443,3000,3306,8080,8443"):
        """
        Args:
            puertos: String con puertos a escanear.
                     Ejemplos: "80,443,8080" | "1-1000" | "21,22,80-90"
        """
        self.puertos = puertos
        self._nm = nmap.PortScanner()    # Instancia del wrapper nmap
        self.ultimo_resultado: Optional[ResultadoScan] = None

    # -----------------------------------------------------------------------
    # Métodos  de escaneo
    # -----------------------------------------------------------------------

    def escanear(self, ip: str, perfil: str = "completo") -> ResultadoScan:
        """
        Escanea un host y devuelve el resultado estructurado.

        Args:
            ip:      IP del objetivo (validada previamente por NetworkDetector)
            perfil:  Uno de: "rapido", "completo", "sigiloso"

        Returns:
            ResultadoScan con todos los puertos y servicios encontrados
        """
        if perfil not in self.PERFILES:
            raise ValueError(f"Perfil desconocido: '{perfil}'. Usa: {list(self.PERFILES)}")

        config = self.PERFILES[perfil]
        args = config["args"]

        logger.info(f"Escaneando {ip} | Perfil: {perfil} | Puertos: {self.puertos}")
        logger.info(f"Argumentos nmap: {args}")

        inicio = time.time()

        try:
            # Ejecutar nmap
            self._nm.scan(hosts=ip, ports=self.puertos, arguments=args)
        except nmap.PortScannerError as e:
            raise PermissionError(
                f"Nmap requiere privilegios de root para este perfil.\n"
                f"Ejecuta con: sudo python main.py\n"
                f"Detalle: {e}"
            )
        except Exception as e:
            logger.error(f"Error durante el escaneo: {e}")
            raise

        duracion = round(time.time() - inicio, 2)

        # Construir resultado
        resultado = self._procesar_resultado(ip, duracion)
        self.ultimo_resultado = resultado

        logger.info(f"Escaneo completado en {duracion}s — {resultado.resumen()}")
        return resultado

    # -----------------------------------------------------------------------
    # Procesado de resultados internos de nmap
    # -----------------------------------------------------------------------

    def _procesar_resultado(self, ip: str, duracion: float) -> ResultadoScan:
        """
        Transforma la estructura interna de nmap a nuestros dataclasses.
        
        nmap devuelve un dict anidado; esto lo convierte en objetos limpios.
        """
        resultado = ResultadoScan(ip=ip, duracion=duracion)

        # Guardar el comando exacto que ejecutó nmap (útil para el reporte)
        resultado.comando_nmap = self._nm.command_line()

        # Verificar si nmap encontró el host
        if ip not in self._nm.all_hosts():
            logger.warning(f"Host {ip} no respondió o no fue encontrado por nmap")
            resultado.estado_host = "down"
            return resultado

        datos_host = self._nm[ip]

        # Estado del host (up/down)
        resultado.estado_host = datos_host.state()

        # Hostname si nmap pudo resolverlo
        hostnames = datos_host.hostnames()
        if hostnames and hostnames[0].get("name"):
            resultado.hostname = hostnames[0]["name"]

        # Iterar sobre protocolos (tcp, udp)
        for protocolo in datos_host.all_protocols():
            puertos_raw = datos_host[protocolo]

            for num_puerto, info in sorted(puertos_raw.items()):
                puerto = Puerto(
                    numero=num_puerto,
                    protocolo=protocolo,
                    estado=info.get("state", "unknown"),
                    servicio=info.get("name", "unknown"),
                    version=self._construir_version(info),
                    extra_info=info.get("extrainfo", ""),
                )
                resultado.puertos.append(puerto)

        return resultado

    def _construir_version(self, info: dict) -> str:
        """
        Combina  + version product+ extrainfo en un string legible.
        
        Ejemplo: "Apache httpd 2.4.41 (Ubuntu)"
        """
        partes = []
        if info.get("product"):
            partes.append(info["product"])
        if info.get("version"):
            partes.append(info["version"])
        if info.get("extrainfo"):
            partes.append(f"({info['extrainfo']})")
        return " ".join(partes)

    # -----------------------------------------------------------------------
    # Utilidades y presentación
    # -----------------------------------------------------------------------

    def print_resultado(self, resultado: Optional[ResultadoScan] = None) -> None:
        """
        Imprime los resultados en consola de forma visual.
        Si no se pasa resultado, usa el último escaneo.
        """
        r = resultado or self.ultimo_resultado
        if not r:
            print("No hay resultados. Ejecuta escanear() primero.")
            return

        print(f"\n{'═'*62}")
        print(f"  RESULTADOS — {r.ip}  ({r.hostname})")
        print(f"  Estado: {r.estado_host.upper()}  |  Duración: {r.duracion}s")
        print(f"{'═'*62}")

        if not r.puertos:
            print("  Sin puertos abiertos encontrados.\n")
            return

        print(f"  {'PUERTO':<10} {'ESTADO':<12} {'SERVICIO':<15} {'VERSIÓN'}")
        print(f"  {'─'*58}")

        for puerto in r.puertos:
            # Colorear visualmente los puertos abiertos
            marca = "●" if puerto.esta_abierto else "○"
            print(f"  {marca} {puerto.numero:<8} {puerto.estado:<12} {puerto.servicio:<15} {puerto.version}")

        print(f"\n  Puertos abiertos: {len(r.puertos_abiertos)}")
        print(f"  Comando: {r.comando_nmap}")
        print(f"{'═'*62}\n")

    def get_resultado_dict(self, resultado: Optional[ResultadoScan] = None) -> dict:
        """
        Devuelve el resultado como dict para el dashboard o el reporte.
        """
        r = resultado or self.ultimo_resultado
        if not r:
            return {}

        return {
            "ip": r.ip,
            "hostname": r.hostname,
            "estado": r.estado_host,
            "duracion": r.duracion,
            "comando": r.comando_nmap,
            "puertos": [
                {
                    "numero": p.numero,
                    "protocolo": p.protocolo,
                    "estado": p.estado,
                    "servicio": p.servicio,
                    "version": p.version,
                }
                for p in r.puertos
            ],
            "puertos_abiertos": len(r.puertos_abiertos),
        }