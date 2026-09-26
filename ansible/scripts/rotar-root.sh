#!/bin/sh
# Rotacion de las contrasenas de root

set -eu

if [ $# -eq 0 ]; then
    echo "Uso: $0 <host> [host...]" >&2
    exit 1
fi

if [ ! -f ansible.cfg ]; then
    echo "Ejecutar desde el directorio ansible/ del repositorio." >&2
    exit 1
fi

# Genera una frase de 20 caracteres en grupos de cinco separados por guiones

generar() {
    tr -dc 'a-hjkmnp-z2-9' < /dev/urandom \
        | head -c 20 \
        | sed 's/\(.\{5\}\)/\1-/g; s/-$//'
}

for host in "$@"; do
    directorio="inventory/host_vars/${host}"
    mkdir -p "${directorio}"

    generar \
        | ansible-vault encrypt_string --stdin-name "root_password" \
        > "${directorio}/vault.yml"

    echo "Rotada: ${host}"
done

echo
echo "Contrasenas rotadas y cifradas"
echo "  Tirar el playbook: ansible-playbook playbooks/02-password-root.yml"
