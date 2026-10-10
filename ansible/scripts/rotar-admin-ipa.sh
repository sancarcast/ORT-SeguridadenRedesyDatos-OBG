#!/bin/sh
#
# Genera la contrasena nueva de admin de FreeIPA, ya cifrada con Ansible Vault.

set -eu

if [ ! -f ansible.cfg ]; then
    echo "Ejecutar desde el directorio ansible/ del repositorio." >&2
    exit 1
fi

destino="inventory/host_vars/ipa01/ipa_admin_password_nueva.yml"

if [ -f "$destino" ]; then
    echo "Hay una rotacion pendiente: $destino" >&2
    echo "Aplicarla con playbooks/05-rotar-ipa-admin.yml, o borrar el archivo para descartarla." >&2
    exit 1
fi

# Mismo formato que el resto de las contrasenas
tr -dc 'a-hjkmnp-z2-9' < /dev/urandom \
    | head -c 24 \
    | ansible-vault encrypt_string --stdin-name "ipa_admin_password_nueva" \
    > "${destino}.tmp"

mv "${destino}.tmp" "$destino"

echo "Contrasena nueva generada y cifrada en: $destino"
echo "Siguiente paso: ansible-playbook playbooks/05-rotar-ipa-admin.yml"
