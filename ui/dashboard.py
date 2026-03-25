# ui/dashboard.py
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import ipaddress

from Herramientas.network import NetworkDetector
from Herramientas.arpscan import ARPScanner
from Herramientas.scanner import PortScanner
from Herramientas.vuln_scanner import VulnScanner
from Herramientas.attacker import Attacker
from reports.generator import ReportGenerator

BG     = "#0d1117"
BG2    = "#161b22"
VERDE  = "#00ff88"
GRIS   = "#8b949e"
BLANCO = "#e6edf3"
ROJO   = "#ff4444"
FUENTE = ("Courier New", 10)

class Dashboard:
    def __init__(self, network: NetworkDetector):
        self.network             = network
        self.objetivo            = None
        self.arp                 = ARPScanner()
        self.scanner             = PortScanner()
        self.vuln                = VulnScanner()
        self.attacker_resultados = []
        self._construir_ventana()
        self._construir_tabs()
        self._construir_log()
        self.log(f"Red detectada: {network.network_cidr} | IP local: {network.local_ip}")

    def _construir_ventana(self):
        self.root = tk.Tk()
        self.root.title("AuditSec Edu — TFG Ciberseguridad")
        self.root.geometry("1920x1080")
        self.root.configure(bg=BG)
        self.root.resizable(True, True)
        tk.Label(self.root, text="AuditSec Edu",
                 bg=BG, fg=VERDE, font=("Courier New", 14, "bold")).pack(pady=(12, 0))
        tk.Label(self.root, text=f"Red: {self.network.network_cidr}",
                 bg=BG, fg=GRIS, font=FUENTE).pack()

    def _construir_tabs(self):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("TNotebook",     background=BG,  borderwidth=0)
        style.configure("TNotebook.Tab", background=BG2, foreground=GRIS,
                        font=FUENTE, padding=[12, 4])
        style.map("TNotebook.Tab",       background=[("selected", BG)],
                                         foreground=[("selected", VERDE)])
        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=8)
        self._tab_descubrir()
        self._tab_escanear()
        self._tab_vulnerabilidades()
        self._tab_atacar()

    def _tab_descubrir(self):
        f = self._frame("1. Descubrir")
        frame_red = tk.Frame(f, bg=BG)
        frame_red.pack(fill="x", padx=8, pady=(8, 0))
        tk.Label(frame_red, text="Red objetivo:",
                 bg=BG, fg=GRIS, font=FUENTE).pack(side="left")
        self.entrada_red = tk.Entry(frame_red, bg=BG2, fg=VERDE,
                                    font=FUENTE, insertbackground=VERDE, width=22)
        self.entrada_red.pack(side="left", padx=6)
        self.entrada_red.insert(0, self.network.network_cidr)
        tk.Label(frame_red, text="Ej: /24=256  /28=16  /30=4 hosts",
                 bg=BG, fg=GRIS, font=("Courier New", 8)).pack(side="left", padx=8)
        self.lista_hosts = tk.Listbox(f, bg=BG2, fg=VERDE, font=FUENTE,
                                      selectbackground=VERDE, selectforeground=BG,
                                      height=8, borderwidth=0)
        self.lista_hosts.pack(fill="both", expand=True, padx=8, pady=8)
        self.lista_hosts.bind("<<ListboxSelect>>", self._seleccionar_host)
        self._boton(f, "Escanear red", self._accion_descubrir)
        self.lbl_objetivo = tk.Label(f, text="Objetivo: ninguno",
                                     bg=BG, fg=GRIS, font=FUENTE)
        self.lbl_objetivo.pack(pady=4)

    def _tab_escanear(self):
        f = self._frame("2. Puertos")
        self.txt_puertos = scrolledtext.ScrolledText(f, bg=BG2, fg=BLANCO,
                                                     font=FUENTE, height=10, borderwidth=0)
        self.txt_puertos.pack(fill="both", expand=True, padx=8, pady=8)
        self._boton(f, "Escanear puertos", self._accion_escanear)

    def _tab_vulnerabilidades(self):
        f = self._frame("3. Vulnerabilidades")
        self.txt_vulns = scrolledtext.ScrolledText(f, bg=BG2, fg=BLANCO,
                                                   font=FUENTE, height=10, borderwidth=0)
        self.txt_vulns.pack(fill="both", expand=True, padx=8, pady=8)
        self._boton(f, "Detectar vulnerabilidades", self._accion_vulns)

    def _tab_atacar(self):
        f = self._frame("4. Atacar")
        fila = tk.Frame(f, bg=BG)
        fila.pack(pady=12)
        self._boton(fila, "SQL Injection",   self._accion_sqli,    side="left")
        self._boton(fila, "Fuerza Bruta",    self._accion_bruta,   side="left")
        self._boton(fila, "Enum. Usuarios",  self._accion_enum,    side="left")
        self._boton(fila, "Generar Reporte", self._accion_reporte, side="left")
        self.txt_ataques = scrolledtext.ScrolledText(f, bg=BG2, fg=ROJO,
                                                     font=FUENTE, height=8, borderwidth=0)
        self.txt_ataques.pack(fill="both", expand=True, padx=8, pady=8)

    def _construir_log(self):
        tk.Label(self.root, text="LOG", bg=BG, fg=GRIS, font=FUENTE).pack(anchor="w", padx=14)
        self.txt_log = scrolledtext.ScrolledText(self.root, bg=BG2, fg=GRIS,
                                                 font=FUENTE, height=5, borderwidth=0)
        self.txt_log.pack(fill="x", padx=12, pady=(0, 8))

    def _accion_descubrir(self):
        def tarea():
            red = self.entrada_red.get().strip()
            try:
                ipaddress.IPv4Network(red, strict=False)
            except ValueError:
                self.log(f"Rango invalido: {red}")
                return
            self.log(f"Escaneando red: {red} ...")
            hosts = self.arp.scan(red)
            self.lista_hosts.delete(0, tk.END)
            for h in hosts:
                self.lista_hosts.insert(tk.END, f"{h.ip}  {h.mac}  {h.vendor}")
            self.log(f"{len(hosts)} hosts encontrados")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_escanear(self):
        if not self._validar_objetivo(): return
        def tarea():
            self.log(f"Escaneando puertos de {self.objetivo}...")
            resultado = self.scanner.escanear(self.objetivo)
            self.txt_puertos.delete("1.0", tk.END)
            for p in resultado.puertos:
                self.txt_puertos.insert(tk.END, f"{p}\n")
            self.log(f"Puertos: {len(resultado.puertos_abiertos)} abiertos")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_vulns(self):
        if not self._validar_objetivo(): return
        def tarea():
            self.log(f"Buscando vulnerabilidades en {self.objetivo}...")
            hallazgos = self.vuln.escanear(self.objetivo)
            self.txt_vulns.delete("1.0", tk.END)
            for h in hallazgos:
                icono = "! " if h["critico"] else "i "
                self.txt_vulns.insert(tk.END, f"{icono}[{h['puerto']}] {h['script']}\n  {h['output'][:80]}\n\n")
            self.log(f"Vulnerabilidades: {len(hallazgos)} hallazgos")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_sqli(self):
        if not self._validar_objetivo(): return
        def tarea():
            r = Attacker(self.objetivo).sql_injection()
            self.attacker_resultados.append(r)
            self.txt_ataques.insert(tk.END, f"[SQL INJECTION] {r['detalle']}\n")
            self.log(f"SQLi → EXITO" if r["exito"] else "SQLi → FALLIDO")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_bruta(self):
        if not self._validar_objetivo(): return
        def tarea():
            r = Attacker(self.objetivo).fuerza_bruta()
            self.attacker_resultados.append(r)
            self.txt_ataques.insert(tk.END, f"[FUERZA BRUTA] {r['detalle']}\n")
            self.log(f"Bruta → EXITO" if r["exito"] else "Bruta → FALLIDO")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_enum(self):
        if not self._validar_objetivo(): return
        def tarea():
            r = Attacker(self.objetivo).enumerar_usuarios()
            self.attacker_resultados.append(r)
            self.txt_ataques.insert(tk.END, f"[ENUM USUARIOS] {r['detalle']}\n")
            self.log(f"Enum → {r['usuarios']}")
        threading.Thread(target=tarea, daemon=True).start()

    def _accion_reporte(self):
        def tarea():
            self.log("Generando reporte...")
            gen  = ReportGenerator()
            ruta = gen.generar(
                red              = self.network.get_summary(),
                hosts            = self.arp.hosts,
                puertos          = self.scanner.ultimo_resultado,
                vulnerabilidades = self.vuln.hallazgos,
                ataques          = self.attacker_resultados,
            )
            self.log(f"Reporte guardado: {ruta}")
        threading.Thread(target=tarea, daemon=True).start()

    def _seleccionar_host(self, event):
        seleccion = self.lista_hosts.curselection()
        if seleccion:
            self.objetivo = self.lista_hosts.get(seleccion[0]).split()[0]
            self.lbl_objetivo.config(text=f"Objetivo: {self.objetivo}", fg=VERDE)
            self.log(f"Objetivo seleccionado: {self.objetivo}")

    def _validar_objetivo(self):
        if not self.objetivo:
            messagebox.showwarning("Sin objetivo", "Primero selecciona un host en Descubrir")
            return False
        return True

    def _frame(self, titulo):
        f = tk.Frame(self.tabs, bg=BG)
        self.tabs.add(f, text=titulo)
        return f

    def _boton(self, parent, texto, comando, side="top"):
        tk.Button(parent, text=texto, command=comando,
                  bg=BG2, fg=VERDE, font=FUENTE, relief="flat",
                  activebackground=VERDE, activeforeground=BG,
                  padx=12, pady=4).pack(side=side, padx=4, pady=4)

    def log(self, mensaje):
        self.txt_log.insert(tk.END, f"> {mensaje}\n")
        self.txt_log.see(tk.END)

    def run(self):
        self.root.mainloop()
