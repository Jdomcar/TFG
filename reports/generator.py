# reports/generator.py
# Genera un informe HTML de la auditoría con todos los resultados

import os
from datetime import datetime

class ReportGenerator:
    """
    Recibe los resultados de cada fase y genera un informe HTML
    guardado en reports/output/
    """

    def __init__(self):
        os.makedirs("reports/output", exist_ok=True)

    def generar(self, red, hosts, puertos, vulnerabilidades, ataques):
        """
        Args:
            red:              dict de NetworkDetector.get_summary()
            hosts:            lista de Host de ARPScanner
            puertos:          ResultadoScan de PortScanner
            vulnerabilidades: lista de hallazgos de VulnScanner
            ataques:          lista de resultados de Attacker
        """
        fecha    = datetime.now().strftime("%Y-%m-%d %H:%M")
        nombre   = datetime.now().strftime("reporte_%Y%m%d_%H%M%S.html")
        ruta     = f"reports/output/{nombre}"

        html = self._plantilla(fecha, red, hosts, puertos, vulnerabilidades, ataques)

        with open(ruta, "w", encoding="utf-8") as f:
            f.write(html)

        return ruta

    # ── Construcción del HTML ─────────────────────────────────────────────────

    def _plantilla(self, fecha, red, hosts, puertos, vulns, ataques):

        # ── Sección: hosts descubiertos
        filas_hosts = "".join(
            f"<tr><td>{h.ip}</td><td>{h.mac}</td><td>{h.vendor}</td></tr>"
            for h in hosts
        )

        # ── Sección: puertos
        filas_puertos = ""
        if puertos:
            for p in puertos.puertos:
                color = "#00ff88" if p.esta_abierto else "#8b949e"
                filas_puertos += (
                    f"<tr><td style='color:{color}'>{p.numero}/{p.protocolo}</td>"
                    f"<td>{p.estado}</td><td>{p.servicio}</td><td>{p.version}</td></tr>"
                )

        # ── Sección: vulnerabilidades
        filas_vulns = ""
        for v in vulns:
            color = "#ff4444" if v["critico"] else "#e6edf3"
            filas_vulns += (
                f"<tr><td style='color:{color}'>{v['script']}</td>"
                f"<td>{v['puerto']}</td><td>{v['output'][:100]}</td></tr>"
            )

        # ── Sección: ataques
        filas_ataques = "".join(
            f"<tr><td>{a['ataque']}</td>"
            f"<td style='color:{'#00ff88' if a['exito'] else '#ff4444'}'>"
            f"{'ÉXITO' if a['exito'] else 'FALLIDO'}</td>"
            f"<td>{a['detalle']}</td></tr>"
            for a in ataques
        )

        return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Informe Auditoría — AuditSec Edu</title>
  <style>
    body      {{ background:#0d1117; color:#e6edf3; font-family:Courier New,monospace; padding:40px; }}
    h1        {{ color:#00ff88; }} h2 {{ color:#00ff88; margin-top:32px; }}
    p         {{ color:#8b949e; }}
    table     {{ width:100%; border-collapse:collapse; margin-top:12px; }}
    th        {{ background:#161b22; color:#00ff88; padding:8px; text-align:left; }}
    td        {{ border-bottom:1px solid #21262d; padding:8px; }}
    .badge    {{ background:#161b22; padding:4px 10px; border-radius:4px; margin-right:8px; }}
  </style>
</head>
<body>
  <h1>⬡ Informe de Auditoría</h1>
  <p>Generado: {fecha} &nbsp;|&nbsp; Red: {red['red']} &nbsp;|&nbsp; IP local: {red['ip_local']}</p>

  <h2>1. Hosts Descubiertos</h2>
  <table><tr><th>IP</th><th>MAC</th><th>Fabricante</th></tr>{filas_hosts}</table>

  <h2>2. Puertos</h2>
  <table><tr><th>Puerto</th><th>Estado</th><th>Servicio</th><th>Versión</th></tr>{filas_puertos}</table>

  <h2>3. Vulnerabilidades</h2>
  <table><tr><th>Script</th><th>Puerto</th><th>Detalle</th></tr>{filas_vulns}</table>

  <h2>4. Ataques Simulados</h2>
  <table><tr><th>Ataque</th><th>Resultado</th><th>Detalle</th></tr>{filas_ataques}</table>
</body>
</html>"""