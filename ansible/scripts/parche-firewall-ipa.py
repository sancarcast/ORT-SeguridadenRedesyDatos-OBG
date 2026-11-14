#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cierra la interfaz web de FreeIPA a todo lo que no sea la VPN (ADR-026). Se corre una vez, desde ansible/:

    python3 scripts/parche-firewall-ipa.py

Cambia inventory/host_vars/ipa01/firewall.yml y comprueba antes de escribir:
  1. El 443 de la interfaz web deja de abrirse a toda la red de gestion (10.10.10.0/24, donde tambien esta la
     estacion del administrador) y queda solo para la red de la VPN (100.64.0.0/10).
  2. Las maquinas de la maqueta conservan el 80 y el 443 hacia ipa01, una por una: enrolarse en el dominio y
     renovar certificados usan https y http contra ipa01 por la red de gestion.
  3. firewall_conservar_tablas: true, para que recargar el firewall no borre las reglas que arma NetBird
     (el rol firewall_nftables ya lo soporta: lo agrego el parche de wazuh01).
"""
import pathlib
import re
import sys

ruta = pathlib.Path("inventory/host_vars/ipa01/firewall.yml")
if not ruta.exists():
    sys.exit("ERROR: no existe %s (correr desde la carpeta ansible/)" % ruta)
t = ruta.read_text(encoding="utf-8")

if "100.64.0.0/10" in t:
    print("firewall de ipa01: ya estaba")
    sys.exit(0)

patron = re.compile(
    r'  - descripcion: "Interfaz web de FreeIPA"\n'
    r'    protocolo: tcp\n'
    r'    puertos: \[80, 443\]\n'
    r'    origen:\n'
    r'      - "10\.10\.10\.0/24"[^\n]*\n?')
if len(patron.findall(t)) != 1:
    sys.exit('ERROR: no encontre la regla "Interfaz web de FreeIPA" (80 y 443 desde 10.10.10.0/24); hay que editarla a '
             "mano (ver el ADR-026): el 443 solo para 100.64.0.0/10 y el 80 y 443 para las maquinas de la maqueta.")

nuevas = '''  # La interfaz web es para personas, y llegan por la VPN: solo adm.infra tiene politica de NetBird hacia ipa01.
  - descripcion: "Interfaz web de FreeIPA, solo por la VPN"
    protocolo: tcp
    puertos: [443]
    origen:
      - "100.64.0.0/10"

  # Las maquinas de la maqueta si la necesitan (enrolarse en el dominio, renovar certificados), por la red de
  # gestion. Se listan una por una y no la red entera, para que la estacion del administrador, que tambien
  # esta en esa red, no llegue sin pasar por la VPN.
  - descripcion: "FreeIPA: enrolamiento y certificados de las maquinas"
    protocolo: tcp
    puertos: [80, 443]
    origen: "{{ groups['all'] | difference(['ipa01']) | map('extract', hostvars, 'ansible_host') | list }}"
'''
t = patron.sub(lambda _: nuevas, t)
if "firewall_conservar_tablas" not in t:
    t = t.rstrip("\n") + "\n\n# ipa01 tiene el agente de NetBird: al recargar el firewall se conservan sus reglas\nfirewall_conservar_tablas: true\n"
ruta.write_text(t, encoding="utf-8")
print("firewall de ipa01: el 443 de la interfaz web queda solo para 100.64.0.0/10")
print("\nAcceso de emergencia (sin VPN): agregar temporalmente \"10.10.10.1/32\" al origen de la regla de la interfaz web y correr: "
      "ansible-playbook playbooks/01-hardening-base.yml --limit ipa01 --tags firewall")
