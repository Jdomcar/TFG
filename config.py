# config.py
# Configuración centralizada del  TFG

APP_NAME = "AuditSec Edu"
APP_VERSION = "1.0.0"
APP_AUTHOR = "TFG SMR - Ciberseguridad"

# Puertos comunes a escanear
DEFAULT_PORTS = "21,22,23,25,53,80,443,3000,3306,8080,8443"

# Timeout para operaciones de red (segundos)
NETWORK_TIMEOUT = 3
ARP_TIMEOUT = 2

# Ruta de logs y reportes
LOG_FILE = "logs/audit.log"
REPORT_DIR = "reports/output/"