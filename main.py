# main.py
# Punto de entrada del TFG - AuditSec Edu

import logging
import os
import sys

from config import APP_NAME, APP_VERSION, LOG_FILE
from Herramientas.network import NetworkDetector
from ui.dashboard import Dashboard


def setup_logging():
    """Configura el sistema de logs para toda la aplicación."""
    os.makedirs("logs", exist_ok=True)
    os.makedirs("reports/output", exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),   # También muestra en consola
        ]
    )


def main():
    setup_logging()
    logger = logging.getLogger("main")

    logger.info(f"Iniciando {APP_NAME} v{APP_VERSION}")

    # 1. Detectar red antes de abrir la interfaz
    detector = NetworkDetector()
    if not detector.detect():
        logger.critical("No se pudo detectar la red. Comprueba tu conexión.")
        sys.exit(1)

    resumen = detector.get_summary()
    logger.info(f"Red: {resumen}")

    # 2. Lanzar interfaz gráfica pasándole el detector
    app = Dashboard(network=detector)
    app.run()


if __name__ == "__main__":
    main()