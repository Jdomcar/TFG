# Herramientas/vuln_scanner.py
# Detección de vulnerabilidades mediante scripts NSE de Nmap

import logging
import nmap

logger = logging.getLogger(__name__)


class VulnScanner:
    """
    Ejecuta scripts NSE de Nmap contra el objetivo para detectar
    configuraciones débiles y servicios mal protegidos.
    """

    # Scripts a ejecutar y qué detecta cada uno
    SCRIPTS = {
        "ftp-anon":             "FTP con acceso anónimo sin contraseña",
        "banner":               "Banner del servicio (revela versión)",
        "http-headers":         "Cabeceras HTTP expuestas",
        "http-methods":         "Métodos peligrosos activos (PUT, DELETE...)",
        "http-robots.txt":      "Rutas ocultas en robots.txt",
        "mysql-empty-password": "MySQL accesible sin contraseña",
    }

    # Estos scripts indican riesgo alto si tienen resultado positivo
    SCRIPTS_CRITICOS = {"ftp-anon", "mysql-empty-password"}

    def __init__(self):
        self.hallazgos = []   # Lista de dicts con los resultados

    def escanear(self, ip, puertos="21,22,80,443,3000,3306,8080"):
        """
        Lanza los scripts NSE contra la IP y puertos dados.
        Devuelve lista de hallazgos encontrados.
        """
        self.hallazgos = []
        scripts_arg = ",".join(self.SCRIPTS.keys())
        nm = nmap.PortScanner()

        try:
            logger.info(f"Escaneando vulnerabilidades en {ip}...")
            nm.scan(hosts=ip, ports=puertos, arguments=f"--script={scripts_arg} -T4")
        except Exception as e:
            logger.error(f"Error Nmap NSE: {e}")
            return []

        if ip not in nm.all_hosts():
            logger.warning(f"Host {ip} no respondió")
            return []

        # Recorrer puertos y extraer resultados de cada script
        for protocolo in nm[ip].all_protocols():
            for puerto, info in nm[ip][protocolo].items():
                for script_id, output in info.get("script", {}).items():
                    if not output.strip():
                        continue

                    self.hallazgos.append({
                        "script":  script_id,
                        "puerto":  puerto,
                        "output":  output.strip(),
                        "critico": script_id in self.SCRIPTS_CRITICOS,
                        "descripcion": self.SCRIPTS.get(script_id, ""),
                    })

        logger.info(f"Hallazgos encontrados: {len(self.hallazgos)}")
        return self.hallazgos

    def imprimir_resultados(self):
        """Muestra los hallazgos en consola de forma clara."""
        if not self.hallazgos:
            print("Sin vulnerabilidades detectadas.")
            return

        print(f"\n{'─'*55}")
        print(f"  Vulnerabilidades detectadas: {len(self.hallazgos)}")
        print(f"{'─'*55}")

        for h in self.hallazgos:
            icono = "!" if h["critico"] else "ℹ️ "
            print(f"  {icono} [{h['puerto']}] {h['script']}")
            print(f"     {h['output'][:80]}")

        print(f"{'─'*55}\n")