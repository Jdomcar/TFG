# Herramientas/network.py
import ipaddress
import netifaces
import logging

logger = logging.getLogger(__name__)

class NetworkDetector:

    def __init__(self):
        self.interface    = None
        self.local_ip     = None
        self.network_cidr = None
        self.gateway      = None

    def detect(self):
        try:
            self.interface    = self._get_active_interface()
            self.local_ip     = self._get_local_ip(self.interface)
            self.network_cidr = self._get_network_cidr(self.interface)
            self.gateway      = self._get_gateway()
            logger.info(f"Red detectada: {self.network_cidr} | IP: {self.local_ip}")
            return True
        except Exception as e:
            logger.error(f"Error detectando red: {e}")
            return False

    def _get_active_interface(self):
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            _, interface = gateways['default'][netifaces.AF_INET]
            return interface
        for iface in netifaces.interfaces():
            if iface == 'lo':
                continue
            if netifaces.AF_INET in netifaces.ifaddresses(iface):
                return iface
        raise RuntimeError("No se encontró interfaz de red activa")

    def _get_local_ip(self, interface):
        return netifaces.ifaddresses(interface)[netifaces.AF_INET][0]['addr']

    def _get_network_cidr(self, interface):
        addrs   = netifaces.ifaddresses(interface)[netifaces.AF_INET][0]
        network = ipaddress.IPv4Network(f"{addrs['addr']}/{addrs['netmask']}", strict=False)
        return str(network)

    def _get_gateway(self):
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            return gateways['default'][netifaces.AF_INET][0]
        return "Desconocida"

    def is_ip_in_network(self, ip):
        if not self.network_cidr:
            return False
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(self.network_cidr)

    def get_summary(self):
        return {
            "interfaz": self.interface,
            "ip_local": self.local_ip,
            "red":      self.network_cidr,
            "gateway":  self.gateway,
        }
