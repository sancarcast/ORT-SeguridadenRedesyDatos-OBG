#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cierra la interfaz de Wazuh a todo lo que no sea la VPN (ADR-026). Se corre una vez, desde ansible/:

    python3 scripts/parche-firewall-wazuh.py

Hace tres cambios, y cada uno se comprueba antes de escribir:
  1. roles/firewall_nftables/templates/nftables.conf.j2: con firewall_conservar_tablas el firewall reemplaza
     solo su tabla en lugar de vaciar todo el ruleset (asi no borra las reglas que arma NetBird).
  2. roles/firewall_nftables/defaults/main.yml: la variable firewall_conservar_tablas (falsa por defecto).
  3. inventory/host_vars/wazuh01/firewall.yml: el 443 solo desde la red de la VPN, y la variable en verdadero.
"""
import pathlib
import re
import sys

def leer(ruta):
    p = pathlib.Path(ruta)
    if not p.exists():
        sys.exit("ERROR: no existe %s (correr desde la carpeta ansible/)" % ruta)
    return p, p.read_text(encoding="utf-8")

hecho = []

# 1. plantilla
p, t = leer("roles/firewall_nftables/templates/nftables.conf.j2")
if "firewall_conservar_tablas" in t:
    hecho.append("plantilla: ya estaba")
else:
    viejo = ("{% if firewall_docker %}\n# Host con Docker no se vacia todo el ruleset para evitar borrar las tablas de Docker\n"
             "table inet filter\ndelete table inet filter\n{% else %}\n")
    if t.count(viejo) != 1:
        sys.exit("ERROR: la cabecera de la plantilla no es la esperada; hay que editarla a mano (ver el ADR-026).")
    nuevo = ("{% if firewall_docker or firewall_conservar_tablas | default(false) %}\n"
             "# Host con Docker, o con tablas de otros programas (NetBird), no se vacia todo el ruleset:\n"
             "# solo se reemplaza la tabla propia\ntable inet filter\ndelete table inet filter\n{% else %}\n")
    p.write_text(t.replace(viejo, nuevo), encoding="utf-8")
    hecho.append("plantilla: actualizada")

# 2. valor por defecto
p, t = leer("roles/firewall_nftables/defaults/main.yml")
if "firewall_conservar_tablas" in t:
    hecho.append("defaults: ya estaba")
else:
    p.write_text(t.rstrip("\n") + "\n\n# true: reemplazar solo la tabla propia en lugar de vaciar todo el ruleset (hosts con NetBird u otras tablas)\n"
                 "firewall_conservar_tablas: false\n", encoding="utf-8")
    hecho.append("defaults: variable agregada")

# 3. firewall de wazuh01
p, t = leer("inventory/host_vars/wazuh01/firewall.yml")
patron = re.compile(r'(descripcion: "Interfaz web del SIEM)(")(\n\s+protocolo: tcp\n\s+puertos: \[443\]\n\s+origen:\n\s+- ")10\.10\.10\.0/24(")')
if "100.64.0.0/10" in t:
    hecho.append("firewall de wazuh01: ya estaba")
else:
    if len(patron.findall(t)) != 1:
        sys.exit("ERROR: no encontre la regla «Interfaz web del SIEM» con el 443 desde 10.10.10.0/24; hay que editarla a mano: "
                 "origen 100.64.0.0/10.")
    t = patron.sub(r'\g<1>, solo por la VPN\g<2>\g<3>100.64.0.0/10\g<4>', t)
    t = t.rstrip("\n") + ("\n\n# Los hosts con NetBird conservan sus reglas al recargar el firewall\nfirewall_conservar_tablas: true\n")
    p.write_text(t, encoding="utf-8")
    hecho.append("firewall de wazuh01: el 443 queda solo para 100.64.0.0/10")

print("\n".join(hecho))
print("\nAcceso de emergencia (sin VPN): sumar temporalmente \"10.10.10.1/32\" al origen del 443 en "
      "inventory/host_vars/wazuh01/firewall.yml y correr: ansible-playbook playbooks/01-hardening-base.yml --limit wazuh01 --tags firewall")
