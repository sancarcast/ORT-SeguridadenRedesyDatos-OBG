#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""JumpServer: borrar las maquinas que ya no estan en el inventario (por ejemplo gvm01). Se corre una vez, desde ansible/:

    python3 scripts/parche-jumpserver-sobrantes.py

Cambia roles/jumpserver/tasks/aprovisionamiento.yml:
  1. la consulta de maquinas pide hasta 500 (por defecto la API pagina, y una maquina sobrante podria quedar en la
     segunda pagina sin verse);
  2. una tarea nueva borra de JumpServer las maquinas que no estan en el inventario.
Despues se aplica con: ansible-playbook playbooks/09-bastion.yml --tags jumpserver-permisos
"""
import pathlib
import sys

ruta = pathlib.Path("roles/jumpserver/tasks/aprovisionamiento.yml")
if not ruta.exists():
    sys.exit("ERROR: no existe %s (correr desde la carpeta ansible/)" % ruta)
t = ruta.read_text(encoding="utf-8")
if "Borrar las maquinas que ya no estan en el inventario" in t:
    print("ya estaba aplicado")
    sys.exit(0)

consulta_vieja = '''        url: "{{ jumpserver_api }}/assets/hosts/"
        headers: "{{ js_cab }}"
        ca_path: /etc/ipa/ca.crt
        return_content: true
      register: js_hosts
'''
consulta_nueva = consulta_vieja.replace('/assets/hosts/"', '/assets/hosts/?limit=500"')
marca = "    # ---------------- grupos de usuarios y usuarios ----------------\n"
if t.count(consulta_vieja) != 1 or t.count(marca) != 1:
    sys.exit("ERROR: el archivo no es el esperado; hay que agregar la tarea a mano (ver el ADR-026).")

tarea = '''    # El inventario es la fuente de verdad: una maquina que ya no esta en el inventario (por ejemplo gvm01) se borra de
    # JumpServer y deja de aparecer en la carpeta de nadie. Se usa la lista de antes de crear las que faltaban.
    - name: Borrar las maquinas que ya no estan en el inventario
      ansible.builtin.uri:
        url: "{{ jumpserver_api }}/assets/hosts/{{ item.id }}/"
        method: DELETE
        headers: "{{ js_cab }}"
        status_code: [200, 204]
        ca_path: /etc/ipa/ca.crt
      loop: >-
        {{ (js_hosts.json.results if js_hosts.json.results is defined else js_hosts.json)
        | rejectattr('name', 'in', groups['all']) | list }}
      loop_control:
        label: "{{ item.name }}"

'''
t = t.replace(consulta_vieja, consulta_nueva).replace(marca, tarea + marca)
ruta.write_text(t, encoding="utf-8")
print("aplicado: la consulta pide hasta 500 maquinas y se borran las que no estan en el inventario")
