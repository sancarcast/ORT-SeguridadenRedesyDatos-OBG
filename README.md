# Maqueta CDG - Obligatorio Seguridad en Redes y Datos

Santiago Cardozo [309364] Claudio Lorenzo [250576]

---

## 1. Requisitos

En el host Windows:

- VirtualBox (sin Extension Pack)
- Vagrant
- WSL con Debian, para el repositorio, Ansible Vault y GPG

En WSL:

- git, gnupg, ansible-core
- Las colecciones de ansible (`ansible-galaxy collection install -r requirements.yml`, desde la carpeta ansible), ansible-core no las trae y los roles las usan
- La clave privada GPG del integrante
- Un par de claves ssh para entrar a las vms (distinto del que usamos para github)

Para la demo:

- Una app de autenticacion para el TOTP (usamos Microsoft Authenticator)
- Un navegador en Windows con la CA de freeipa importada (ver seccion 9)

ISO a descargar

- OPNsense

---

## 2. Estructura
# 2.1 Generalidades

- El repositorio se edita en WSL
- Vagrant corre en Windows, desde su propio directorio
- Ansible se corre desde WSL, no hay maquina orquestadora dentro de la maqueta

Para pasar los archivos al directorio de Vagrant sin que Windows les meta .txt:

```bash
cp vagrant/{Vagrantfile,config.yaml} /mnt/c/<directorio-vagrant>/
```

---

# 2.2 Como funciona GPG

Las contrasenas (root de cada host, sudo de la cuenta de automatizacion, credenciales
de servicios) van cifradas en el repositorio con Ansible Vault. La contrasena de vault se guarda mediante GPG

```contrasenas -> cifradas con Ansible Vault en el repo
contrasena de Vault -> cifrada con GPG para los dos (en el repo, vault-pass.gpg)
clave privada GPG -> en el WSL de cada uno de nosotros, protegida con una frase que pusimos```

Asi nada queda en texto plano. Lo unico que tenemos que recordar es la frase de GPG. La contrasena de Vault nadie la sabe, es aleatoria y solo existe
cifrada.

**Configuracion por primera vez**

En WSL, cada uno:

```bash
sudo apt install -y gnupg pinentry-curses
echo 'export GPG_TTY=$(tty)' >> ~/.bashrc && source ~/.bashrc

gpg --quick-generate-key "Nombre Apellido <correo>" future-default default 1y
gpg --armor --export <correo> > gpg/nombre-apellido.asc
```

La clave publica .asc se commitea la privada no.

**Crear la contrasena de Vault**

Importar la clave publica del otro integrante y:

```bash
gpg --import gpg/integrante.asc

openssl rand -base64 32 | gpg --encrypt --armor --trust-model always \
  -r correo1 -r correo2 \
  -o ansible/vault-pass.gpg
```

**Editar o ver secretos:**

```bash
cd ansible
ansible-vault edit inventory/host_vars/srv01/vault.yml
ansible-vault view inventory/host_vars/srv01/vault.yml
```

El script `vault-pass.sh` descifra `vault-pass.gpg` y le entrega el resultado a Ansible. Pide la frase de GPG en lugar de la del vault. Va configurado en ansible.cfg:

```ini
vault_password_file = vault-pass.sh
```

Como ansible corre en el mismo WSL donde esta la clave privada GPG, el descifrado es
transparente y no hay que pegar nada a mano

**De momento los playbooks no piden contrasena. Pendiente configurarlo**

**Secretos de una sola variable**

Los secretos del dominio y de keycloak estan cifrados variable por variable, un archivo por
secreto (no sirve `ansible-vault view`). La lista completa esta en docs/adr/ADR-008

Para leer uno (despues limpiar la pantalla y el historial con `clear; history -c`):

```bash
ansible ipa01 -m debug -a "var=ipa_pwd_adm_infra"
```

Para crear uno nuevo, desde la carpeta ansible. Se crea una sola vez y se commitea, el
despliegue desde cero no lo regenera:

```bash
tr -dc 'a-hjkmnp-z2-9' < /dev/urandom | head -c 24 \
  | ansible-vault encrypt_string --stdin-name "<variable>" \
  > inventory/host_vars/<host>/<variable>.yml
```

Nunca pasar `--vault-password-file` a mano, la contrasena sale del ansible.cfg

**Si clonas el repo**

El vault-pass.gpg del repo esta cifrado para nuestras claves, no vas a poder
descifrarlo. Tampoco los archivos vault.yml. Hay que empezar de cero:

1. Generar tu clave GPG
2. Borrar ansible/vault-pass.gpg y generar uno nuevo cifrado para tu clave
3. Borrar los archivos cifrados de inventory/host_vars/ (vault.yml y todos los que tengan !vault), no se pueden recuperar
4. Volver a crear los secretos que hagan falta con ansible-vault, la lista esta en docs/adr/ADR-008

# 2.3 Las vms y las zonas

```
vm          zona   ip gestion    ip zona       funcion
bastion01   mgmt   10.10.10.42   -             bastion (jumpserver)
ipa01       app    10.10.10.11   10.10.30.11   freeipa (ldap, kerberos, ca, dns)
kc01        app    10.10.10.12   10.10.30.12   keycloak
srv01       app    10.10.10.21   10.10.30.21   servidor de ejemplo
srv02       app    10.10.10.22   10.10.30.22   servidor de ejemplo
wazuh01     soc    10.10.10.31   10.10.20.11   siem (wazuh todo en uno)
auto01      soc    10.10.10.32   10.10.20.12   automatizacion, n8n, ia (pendiente)
gvm01       soc    10.10.10.33   10.10.20.13   greenbone (pendiente)
nb01        dmz    10.10.10.41   10.10.40.11   vpn (netbird)
dns01       dmz    10.10.10.43   10.10.40.12   dns recursivo con dnssec (unbound)
```

rtr01 (opnsense) es el gateway de cada zona, la .254. La identidad (kerberos, ldap, dns) va por la
red de gestion, no por la zona de servicio: asi no hay rutas asimetricas y rp_filter se queda en 1

Resolucion de nombres:

```
cliente -> ipa01 (autoritativo de lab.cdg.uy, reenvia el resto) -> dns01 (recursivo, valida dnssec) -> internet
```

Estado:

```
hecho:      hardening de las 9 vms, dns de tres saltos, freeipa (usuarios, hbac, sudo),
            keycloak (realm cdg federado con freeipa, totp, roles en el token),
            wazuh (servidor, agentes en todas las vms, eventos de login de ssh, keycloak,
            kerberos y nftables en el dashboard),
            docker en bastion01 y nb01 (firewall y kernel preparados, salida de contenedores probada),
            bastion (jumpserver vinculado a freeipa, permisos por rol: adm.infra y op.soc ven maquinas distintas),
            vpn (netbird con keycloak y totp; el bastion solo se alcanza con la vpn conectada)
pendiente:  mfa en jumpserver, casos de uso y respuestas activas de wazuh, vulnerabilidades (wazuh),
            n8n e ia, threat intel, automatizar la config de netbird, proxy de keycloak en la dmz,
            congelamiento y redespliegue desde cero
```

---

## 3. Instalacion OPNsense

Se hace por fuera de vagrant porque no tiene box oficial

1. Crear la VM en VirtualBox nombre rtr01
2. Adaptadores 1 a 4 desde la GUI:
   - 1: NAT
   - 2: Internal Network, nombre `dmz`
   - 3: Internal Network, nombre `app`
   - 4: Internal Network, nombre `soc`
3. El quinto adaptador por consola, porque la gui de virtualbox solo muestra cuatro.

```
VBoxManage modifyvm "rtr01" --nic5 hostonly --hostonlyadapter5 "VirtualBox Host-Only Ethernet Adapter #2"
```

4. Cargar la ISO, cambiar la contrasena de root
5. Asignar interfaces:
   - WAN: `em0`
   - LAN: `em4`
   - OPT1: `em1` (dmz), OPT2: `em2` (app), OPT3: `em3` (soc)
6. Setear las ip a cada interfaz. Van sin dhcp, sin gateway y sin ipv6:
   - LAN 10.10.10.254/24
   - OPT1 10.10.40.254/24
   - OPT2 10.10.30.254/24
   - OPT3 10.10.20.254/24
   
   La WAN no se toca queda en dhcp
8. Entrar al router con `https://10.10.10.254` con usuario root y configurar:
   - System > Settings > General: zona horaria America/Montevideo
   - Services > Network Time: habilitado, interfaces LAN, OPT1, OPT2, OPT3 (WAN no)
   - Firewall > NAT > Outbound: verificar que este en modo automatico
   - Firewall > Aliases: crear NET_MGMT, NET_SOC, NET_APP, NET_DMZ, NET_MAQUETA, los SRV_* y los PORTS_*
   - Firewall > Rules: en OPT1, OPT2 y OPT3, las tres reglas NTP, salida web y DNS
9. Recargar los alias con Firewall > Aliases > Actions > Update
10. Guardar un backup del router en `firewall/opnsense/`

**Ojo con el punto 8**: las tres reglas van en las TRES interfaces. Si a alguna zona le
falta la de salida web o la de DNS, los hosts de esa zona no bajan paquetes y el error
aparece en apt, no en el router. Ya nos paso con OPT1 y OPT3 despues de restaurar un backup

Las reglas de DNS y de salida web de cada zona se necesitan para el primer despliegue: antes de que
exista freeipa las vms resuelven contra dns publicos por el router. En la dmz la regla de DNS la
usan dns01 y nb01. Las reglas entre zonas para trafico de identidad se sacaron, ahora va por gestion


---

## 4. Levantar las maquinas

Primero, la clave publica del admin tiene que estar en el directorio de vagrant, el
Vagrantfile la lee de ahi y la instala en todas las vms:

```bash
cp ~/.ssh/id_ansible.pub /mnt/c/<directorio-vagrant>/files/admin.pub
```

Desde el directorio de Vagrant en Windows:

```
vagrant status
vagrant up
```

Levanta las 9 vms e instala la clave publica del admin en todas. Las vms quedan sin
hardenizar, eso lo hace ansible despues

kc01 lleva 4096 de ram en config.yaml (keycloak y postgresql en el mismo host)

---

## 5. Configurar con Ansible

Desde WSL, en la carpeta ansible del repo:

La primera vez o despues de recrear maquinas, hay que indicar el puerto 22: las vms
nuevas todavia no tienen el puerto 7664 (elegido por nosotros) configurado

```bash
ansible-playbook playbooks/01-hardening-base.yml -e ansible_port=22
```

De ahi en mas, sin el `-e`:

```bash
ansible-playbook playbooks/01-hardening-base.yml
```

Antes de correr los playbooks conviene chequear que todas las zonas tengan salida, sino
el error salta despues en apt y cuesta encontrarlo:

```bash
ansible all -m shell -a "timeout 5 getent hosts deb.debian.org >/dev/null && echo OK || echo SIN-SALIDA"
```

Verificar:

```bash
ansible all -m ping
ansible all -a "ip route get 1.1.1.1"     # sale por su gateway .254
ansible all -a "chronyc sources"          # sincroniza contra .254
```

Verificar auditd:

```bash
ansible all -a "auditctl -s" -b | grep enabled
ansible all -m shell -a "auditctl -l | wc -l" -b
```

Idempotencia: correr el playbook dos veces seguidas, la segunda tiene que dar changed=0
en las 9 maquinas. Esa salida va a docs/evidencias/

# 5.1 Despliegue completo

Con las vms recien creadas, en este orden. Cada uno depende del anterior:

```bash
ansible-playbook playbooks/01-hardening-base.yml -e ansible_port=22   # el -e solo la primera vez
ansible-playbook playbooks/04-identidad.yml
ansible-playbook playbooks/06-keycloak.yml
ansible-playbook playbooks/07-wazuh.yml
ansible-playbook playbooks/08-contenedores.yml
ansible-playbook playbooks/09-bastion.yml
ansible-playbook playbooks/10-vpn.yml --tags netbird
# ... pasos manuales en el dashboard de netbird (ver mas abajo), despues:
ansible-playbook playbooks/10-vpn.yml --tags netbird-agente
```

- **01**: hardening de las 9 vms, incluye el dns recursivo (dns01)
- **04**: freeipa (servidor y clientes), usuarios, grupos, hbac, sudo y la cuenta de servicio de keycloak
- **06**: keycloak (java, postgresql, certificado de la ca de freeipa) y el realm cdg: federacion con freeipa, roles y totp. Tambien reemplaza a `kcadmin` por cuentas permanentes
- **07**: wazuh (servidor todo en uno, agentes en las demas vms y verificacion desde el manager). La
  instalacion del servidor tarda unos 10 minutos, no cortarla
- **08**: docker en bastion01 y nb01, los hosts de contenedores, con la prueba de que el firewall local y docker
  conviven. Requiere haber aplicado antes el 01 con `firewall_docker` y `sysctl_reenvio` en los host_vars
- **09**: el bastion. Primero las cuentas `jms-admin` y `jms-operador` en todas las maquinas y despues jumpserver:
  instalacion, certificado de la ca de freeipa, https, enlace ldap, maquinas, grupos y permisos. Al final
  comprueba por la api que adm.infra ve las 10 maquinas y op.soc las 3 del soc. Tarda varios minutos la primera vez
- **10**: la vpn, en dos tandas. `--tags netbird` levanta el servidor en nb01 (netbird, dashboard y caddy, con
  certificado de la ca de freeipa). Despues hay pasos MANUALES en el dashboard (secciones de abajo) y recien
  entonces `--tags netbird-agente`, que une bastion01 a la vpn con una clave de configuracion. Con el 10
  aplicado, el bastion solo se alcanza con la vpn conectada

Los playbooks 02, 03 y 05 son operaciones puntuales, no forman parte del despliegue (seccion 10)

**Antes del 04, 06 y 07** tienen que existir los secretos (se crean a mano una sola vez, ver 2.2) y las
versiones de keycloak y java con su checksum en `inventory/host_vars/kc01/keycloak.yml`:

```bash
# keycloak: el hash sale de la descarga oficial
curl -fsSL https://github.com/keycloak/keycloak/releases/download/<version>/keycloak-<version>.tar.gz | sha256sum
# java (temurin): adoptium publica el hash junto al archivo
curl -fsSL <url-del-tarball>.sha256.txt
# wazuh: asistente de instalacion (serie 4.14) y clave del repositorio
curl -fsSL https://packages.wazuh.com/4.14/wazuh-install.sh | sha256sum
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sha256sum
# docker: clave del repositorio oficial
curl -fsSL https://download.docker.com/linux/debian/gpg | sha256sum
# jumpserver: instalador (la version la fija el rol, jumpserver_version)
curl -fsSL https://github.com/jumpserver/installer/releases/download/v4.10.19/jumpserver-installer-v4.10.19.tar.gz | sha256sum
```

Los de wazuh van en `inventory/host_vars/wazuh01/wazuh.yml` (wazuh_install_sha256) y en
`inventory/group_vars/all.yml` (wazuh_clave_sha256, junto con wazuh_grupos_extra)
El de docker va en `inventory/group_vars/all.yml` (docker_clave_sha256)
El del instalador de jumpserver va en `inventory/host_vars/bastion01/jumpserver.yml` (jumpserver_instalador_sha256)

**Secretos y claves del bastion (una sola vez)**

La contrasena de `admin` de jumpserver es la que se elige al cambiar la inicial; la de la cuenta de servicio
ldap es aleatoria. Las claves de las cuentas de acceso a las maquinas se generan asi: la privada va a Vault y la
publica al repositorio.

```bash
tr -dc 'a-hjkmnp-z2-9' < /dev/urandom | head -c 24 \
  | ansible-vault encrypt_string --stdin-name ipa_cuenta_jumpserver_password \
  > inventory/host_vars/ipa01/ipa_cuenta_jumpserver_password.yml

read -rs -p "Contrasena de admin de JumpServer: " P; echo
printf %s "$P" | ansible-vault encrypt_string --stdin-name jumpserver_admin_password \
  > inventory/host_vars/bastion01/jumpserver_admin_password.yml; unset P

for c in admin operador; do
  ssh-keygen -q -t ed25519 -N '' -C "jms-$c" -f /tmp/jms-$c
  ansible-vault encrypt_string --stdin-name "jumpserver_clave_$c" < /tmp/jms-$c \
    > inventory/host_vars/bastion01/jumpserver_clave_$c.yml
  printf 'jumpserver_clave_%s_publica: "%s"\n' "$c" "$(cut -d' ' -f1-2 /tmp/jms-$c.pub)" >> inventory/group_vars/all.yml
  shred -u /tmp/jms-$c /tmp/jms-$c.pub
done
```

**Secretos de la vpn (una sola vez)**

Desde `ansible/`. La contrasena del dueno y su hash bcrypt tienen que salir de la misma contrasena (el servidor
guarda el campo tal cual como hash). Hace falta `htpasswd` (apache2-utils). Cada comando se pega por separado:

```bash
d=inventory/host_vars/nb01
openssl rand -base64 32 | tr -d '\n' | ansible-vault encrypt_string --stdin-name netbird_store_key  > $d/netbird_store_key.yml
openssl rand -base64 32 | tr -d '\n' | ansible-vault encrypt_string --stdin-name netbird_cookie_key > $d/netbird_cookie_key.yml
tr -dc 'a-hjkmnp-z2-9' < /dev/urandom | head -c 32 | ansible-vault encrypt_string --stdin-name netbird_auth_secret > $d/netbird_auth_secret.yml

PW=$(tr -dc 'a-hjkmnp-z2-9' < /dev/urandom | head -c 24)
printf %s "$PW" | ansible-vault encrypt_string --stdin-name netbird_owner_password > $d/netbird_owner_password.yml
printf %s "$(htpasswd -nbBC 10 '' "$PW" | tr -d ':\n')" | ansible-vault encrypt_string --stdin-name netbird_owner_password_hash > $d/netbird_owner_password_hash.yml
unset PW

tr -dc 'a-hjkmnp-z2-9' < /dev/urandom | head -c 40 \
  | ansible-vault encrypt_string --stdin-name netbird_keycloak_client_secret \
  > inventory/host_vars/kc01/netbird_keycloak_client_secret.yml
```

Las imagenes del servidor y del dashboard se fijan por resumen en `inventory/host_vars/nb01/netbird.yml`
(se obtienen con `docker image ls --digests` en nb01, despues de que el servidor las haya bajado una vez):
`netbird_imagen_servidor: "netbirdio/netbird-server@sha256:..."` y `netbird_imagen_dashboard: "netbirdio/dashboard@sha256:..."`

**Pasos manuales en el dashboard de netbird (despues de `10-vpn.yml --tags netbird`)**

Se entra a https://vpn.lab.cdg.uy como dueno local (`admin@lab.cdg.uy`, contrasena `netbird_owner_password`). En este
orden, porque las restricciones de acceso van al final:

1. Settings, Identity Providers: agregar Keycloak como Generic OIDC (client id `netbird`, secreto
   `netbird_keycloak_client_secret`, issuer `https://sso.lab.cdg.uy/realms/cdg`). Comparar la Redirect URL que muestra
   con `https://vpn.lab.cdg.uy/oauth2/callback`
2. En una ventana privada, entrar con `adm.infra` por Keycloak (pide totp) y despues con `op.soc`. Quedan esperando aprobacion
3. Como dueno: aprobarlos, `adm.infra` como Admin y `op.soc` como User
4. Access Control, Policies: eliminar la politica Default (todos con todos)
5. Settings, Groups: activar la sincronizacion de grupos (claim `groups`) y la propagacion de grupos a los dispositivos.
   Dejar VACIA la lista de grupos permitidos: deja afuera al dueno local y bloquea el dashboard
6. Crear el grupo `bastion`, y en Setup Keys una clave reutilizable (5 usos, 30 dias, sin ephemeral peers ni extra DNS labels)
   con el grupo automatico `bastion`. Guardarla en Vault: `netbird_setup_key` en `inventory/host_vars/bastion01/`
7. Access Control: dos politicas, `admins-al-bastion` (`grp-adm-infra` hacia `bastion`, tcp 443 y 2222) y
   `soc-al-bastion-web` (`grp-op-soc` hacia `bastion`, tcp 443). Sin controles de postura
8. Correr `10-vpn.yml --tags netbird-agente` y revocar la clave de configuracion

Comprobar que no falta ningun secreto (sin salida = estan todos):

```bash
for v in ipa_dm_password ipa_admin_password ipa_pwd_adm_infra ipa_pwd_op_soc ipa_cuenta_keycloak_password; do
  ansible ipa01 -m debug -a "var=$v" | grep -q "NOT DEFINED" && echo "FALTA: $v"
done
for v in keycloak_db_password keycloak_bootstrap_admin_password keycloak_ansible_password keycloak_admin_santiago_password keycloak_admin_claudio_password; do
  ansible kc01 -m debug -a "var=$v" | grep -q "NOT DEFINED" && echo "FALTA: $v"
done
ansible wazuh01 -m debug -a "var=wazuh_registro_password" | grep -q "NOT DEFINED" && echo "FALTA: wazuh_registro_password"
for v in jumpserver_admin_password jumpserver_clave_admin jumpserver_clave_operador; do
  ansible bastion01 -m debug -a "var=$v" | grep -q "NOT DEFINED" && echo "FALTA: $v"
done
ansible ipa01 -m debug -a "var=ipa_cuenta_jumpserver_password" | grep -q "NOT DEFINED" && echo "FALTA: ipa_cuenta_jumpserver_password"
for v in netbird_auth_secret netbird_store_key netbird_cookie_key netbird_owner_password netbird_owner_password_hash; do
  ansible nb01 -m debug -a "var=$v" | grep -q "NOT DEFINED" && echo "FALTA: $v"
done
ansible kc01 -m debug -a "var=netbird_keycloak_client_secret" | grep -q "NOT DEFINED" && echo "FALTA: netbird_keycloak_client_secret"
```

La segunda corrida de cada playbook tiene que dar changed=0. La unica excepcion es la primera del 06:
muestra dos changed en "Crear el realm" a proposito (docs/adr/ADR-019)

# 5.2 Verificar cada etapa

```bash
# dns y identidad
ansible srv01 -m shell -a "getent ahostsv4 kc01.lab.cdg.uy | head -1"     # 10.10.10.12
ansible ipa01 -b -a "ipactl status"
ansible ipa_clientes -a "getent passwd admin"

# keycloak, desde otra vm (desde kc01 mismo no se prueba el firewall)
ansible srv01 -m shell -a "curl -m 10 -s -o /dev/null -w '%{http_code}\n' https://sso.lab.cdg.uy/realms/cdg/.well-known/openid-configuration"   # 200
```

```bash
# wazuh: los 10 agentes Active, el 000 (manager) incluido
ansible wazuh01 -b -m shell -a "/var/ossec/bin/agent_control -l"

# puertos de wazuh01 desde otra vm: abiertos 1514 1515 443, cerrados 55000 9200
for p in 1514 1515 443 55000 9200; do ansible srv01 -m shell -a "timeout 5 bash -c '</dev/tcp/10.10.10.31/$p' && echo $p abierto || echo $p cerrado"; done
```

Siempre `-m 10` en los curl, si el firewall descarta el paquete el comando queda colgado

Reglas y decodificadores propios de wazuh: en wazuh01, `sudo /var/ossec/bin/wazuh-logtest` y pegar una
linea real del journal. Si un evento no tiene regla que lo convierta en alerta no aparece en el
dashboard, y el fallo es silencioso

---

## 6. no olvidarse

- **Maquina recreada**: hay que borrar su entrada de `known_hosts` en WSL, sino SSH
  aborta la sesion por cambio de clave de host:

```bash
ssh-keygen -f ~/.ssh/known_hosts -R <ip>
```

- **Handlers de Ansible**: si una tarea falla, los handlers pendientes se descartan y el
  servicio queda con la configuracion vieja
- **Secretos**: nada de contrasenas en el repositorio sin cifrar
- **Actualizaciones automaticas desactivadas**: el rol base deshabilita
  unattended-upgrades. Los hosts no se parchean solos, hay que hacerlo
  con Ansible
- **auditd desde el arranque**: el rol cambia los parametros de grub pero toma efecto
  recien despues de reiniciar el host
- **rtr01 primero**: es lo primero que se prende y lo ultimo que se apaga. Sin el las vms
  no tienen salida ni hora. Y nunca guardar su estado, siempre apagado completo, sino
  vuelve con la hora vieja y se la pasa a todas
- **Backup del router**: cada vez que se toca una regla o un alias, exportar y commitear
- **SSH**: puerto 7664. El 22 solo desde la red nat (vagrant) y la estacion del admin. Entre vms no se
  puede hacer ssh, solo desde la estacion del admin y bastion01 (docs/adr/ADR-009)
- **Encendido diario**: con VBoxManage, no con `vagrant up` ni `vagrant reload` sobre maquinas ya
  hardenizadas, sshd las penaliza y vagrant se queda esperando (docs/adr/ADR-009)
- **Secretos nuevos**: se crean a mano una vez y se commitean cifrados. Uno olvidado se descubre al
  desplegar (docs/adr/ADR-008)
- **Dns**: las vms resuelven por ipa01, que reenvia a dns01. Si ipa01 cae no resuelven nombres, pero
  siguen entrando por ip
- **Java y keycloak no se actualizan con apt**: subir la version y el checksum en keycloak.yml y volver a
  correr el 06 (docs/adr/ADR-012)
- **Un puerto de servicio que cambia**: cambiar tambien la regla del firewall local y probar desde otro
  host, desde el mismo host no se nota (docs/adr/ADR-010)
- **Totp**: cada vez que se recrea el realm de keycloak se pierden los totp registrados, hay que
  enrolar de nuevo
- **Keycloak, administradores**: si se recrea la base de keycloak vuelve a existir `kcadmin` y el 06 lo
  reemplaza de nuevo. Las contrasenas iniciales de las cuentas personales vuelven a ser temporales y hay
  que reconfigurar el totp de cada una (docs/adr/ADR-019)
- **Wazuh, instalacion**: el asistente tarda unos 10 minutos en VirtualBox y los ASYNC POLL con
  finished=False son normales. Cortar ansible no mata el proceso remoto (docs/adr/ADR-020)
- **Wazuh, agentes**: misma version que el manager y se enrolan en serie. Si el manager lista uno como
  Unknown se reenrola: `manage_agents -r <id>` en wazuh01, vaciar `/var/ossec/etc/client.keys` en el
  agente y correr el 07 con `--tags wazuh-agente`
- **Wazuh, reglas propias**: se validan con `wazuh-analysisd -t` antes de reiniciar el manager. Probar
  siempre con wazuh-logtest y una linea real (docs/adr/ADR-020)
- **Wazuh, contrasenas**: las del indexador y la api las genera el asistente y estan en
  `/root/wazuh-install-files.tar` de wazuh01, no en Vault
- **Docker, firewall**: los hosts con contenedores declaran `firewall_docker`, `sysctl_reenvio` y las subredes
  de docker (la red por defecto 172.17.0.0/16 incluida) en sus host_vars. Sin eso un contenedor no tiene
  salida: los descartes se ven con `journalctl -k | grep nft-reenvio-descartado` (docs/adr/ADR-021)
- **Docker, puertos publicados**: no pasan por la cadena input, su origen se controla en
  `firewall_docker_publicados` (docs/adr/ADR-010)
- **JumpServer, se entra por el nombre**: `https://bastion.lab.cdg.uy`. Por la ip muestra "Configuration file
  has problems" antes de mirar la contrasena (DOMAINS). Hace falta la linea `10.10.10.42 bastion.lab.cdg.uy`
  en el archivo hosts de windows (docs/adr/ADR-022)
- **JumpServer, nginx**: si se recrea el nucleo y no el contenedor web, nginx responde 502 hasta recargarlo
  (`docker exec jms_web nginx -s reload`). El rol ya lo hace tras cada cambio de configuracion
- **JumpServer, certificado**: certmonger no emite nada si ya hay un certificado en la ruta (el instalador deja
  uno autofirmado `CN=localhost`). El rol lo descarta y espera a que el emisor sea la ca de freeipa
- **JumpServer, pendiente**: el segundo factor (mfa) del bastion. Antes de activarlo hay que cambiar como el
  rol se autentica contra la api, o el 09 deja de funcionar (docs/adr/ADR-022)
- **VPN, dashboard a mano**: el proveedor keycloak, las aprobaciones, los grupos, las politicas y la clave de
  configuracion se hacen en el dashboard y no estan automatizados. Hay que seguir los pasos de arriba en orden
  (docs/adr/ADR-023)
- **VPN, grupos permitidos**: dejar vacia la lista de "allow groups" de la sincronizacion de grupos. Con grupos el
  dueno local queda afuera y el dashboard queda cargando para siempre
- **VPN, dueno de netbird**: solo se crea con la base de datos vacia y su contrasena va como hash bcrypt. Para
  corregirlo: `docker compose down -v` en /opt/netbird de nb01 y volver a correr `10-vpn.yml --tags netbird`
- **VPN, proxy**: es caddy y no nginx. nginx 1.22 retiene las cabeceras gRPC y el cliente nunca conecta. El rol lo
  verifica con una llamada gRPC de prueba
- **VPN, primer registro**: si un cliente queda en "Connecting" o `netbird status` se cuelga, reiniciar el servicio
  (`systemctl restart netbird` en linux, `Restart-Service netbird` en windows). Los registros del cliente estan en
  /var/log/netbird/client.log (linux) y C:\ProgramData\Netbird\client.log (windows)
- **VPN, clave de configuracion**: se revoca despues del primer registro. Un redespliegue necesita una nueva


---

## 7. Orden de los roles

1. `base` - hora, ruta por defecto, resolucion de nombres **(resolucion minima: solo el propio host e ipa01, el resto lo resuelve el dns de freeipa)**
2. `firewall_nftables` - firewall local
3. `ssh_hardening` - endurecimiento de SSH
4. `auditd` - auditoria del sistema con reglas mapeadas a MITRE ATT&CK
5. `sysctl_hardening` - parametros del kernel
6. `password_policy` - politica de contrasenas de las cuentas locales
7. `dns_recursivo` - unbound con dnssec, solo en dns01

Despues, en el 04: `freeipa_server`, `freeipa_client` y `freeipa_dominio`, en ese orden. En el 06:
`keycloak` y `keycloak_realm`. En el 07: `wazuh_server` y `wazuh_agent`. En el 08: `docker_host`. En el 09: `cuentas_bastion` (todos los hosts) y `jumpserver`. En el 10: `netbird_server` (nb01) y `netbird_agente` (bastion01).

Si se aplica el firewall antes que base, el host queda aislado: la ruta todavia apunta
al NAT y el firewall bloquea esa interfaz.

---

## 8. ubicacion de cada cosa

```
ansible/          playbooks, roles e inventario
ansible/scripts/  rotacion de contrasenas (root de cada host, admin de freeipa)
docs/adr/         decisiones de arquitectura y por que se tomaron
docs/evidencias/  salidas de comandos que respaldan el informe
firewall/opnsense/ backup de la configuracion del firewall
vagrant/          Vagrantfile y config.yaml
gpg/              claves publicas nuestras
```

---

## 9. Accesos y usuarios

```
adm.infra   grp-adm-infra   ssh a todos los hosts, sudo con su contrasena
op.soc      grp-op-soc      ssh solo a wazuh01, auto01 y gvm01, sin sudo
```

Los dos grupos son de freeipa y de ahi salen tambien los roles de keycloak.
Las contrasenas iniciales estan en Vault (ver 2.2): `ipa_pwd_adm_infra` e `ipa_pwd_op_soc`

**SSH de los usuarios del dominio**: con contrasena, sin clave (las cuentas locales como vagrant siguen
solo con clave). Desde la estacion del admin:

```bash
ssh -p 7664 -o PubkeyAuthentication=no adm.infra@10.10.10.21
```

**Keycloak desde Windows**

1. Agregar `10.10.10.12 sso.lab.cdg.uy` a `C:\Windows\System32\drivers\etc\hosts`
2. Traer la ca de freeipa a WSL y copiarla a Windows:

```bash
ansible kc01 -b -m fetch -a "src=/etc/ipa/ca.crt dest=/tmp/ipa-ca.crt flat=yes"
```

3. Importarla como entidad raiz de confianza, en PowerShell:

```
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\ipa-ca.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

Firefox usa su propio almacen: Ajustes, Certificados, Autoridades, Importar. Despues de la defensa
conviene sacar la ca

4. Abrir `https://sso.lab.cdg.uy/realms/cdg/account/`, ingresar con el usuario y escanear el QR con la
   app de autenticacion. Es el primer ingreso de cada usuario, despues pide el codigo

**Administradores de keycloak**

`kcadmin` ya no existe: el 06 lo reemplaza en la primera corrida (docs/adr/ADR-019). Quedan tres cuentas
locales en el realm master, todas con el rol admin:

- `santiago.cardozo` y `claudio.lorenzo`: personas. La contrasena inicial es temporal, en el primer
  ingreso piden cambiarla y configurar el totp. Consola: `https://sso.lab.cdg.uy/admin/master/console/`
- `ansible`: automatizacion, sin totp. Su contrasena es `keycloak_ansible_password`

Contrasena inicial de cada persona:

```bash
ansible kc01 -m debug -a "var=keycloak_admin_santiago_password"
ansible kc01 -m debug -a "var=keycloak_admin_claudio_password"
```

**VPN (netbird) desde Windows**

El equipo tiene que confiar en la ca de freeipa en el almacen de la MAQUINA, no solo en el del usuario (el
servicio de netbird corre como el sistema). Sin eso el cliente dice "The NetBird daemon is not responding" y el
registro muestra x509 unknown authority. Los comandos estan en `docs/cliente-vpn-windows.txt`: la ca se baja
directo de ipa01 con ansible, se copia a windows y se importa en `Cert:\LocalMachine\Root`. Cada despliegue desde
cero crea una ca nueva: antes de importarla hay que quitar la anterior (esta en el mismo archivo)

Tambien hace falta en el archivo hosts de windows `10.10.10.41 vpn.lab.cdg.uy` y `10.10.10.12 sso.lab.cdg.uy`. El
cliente se conecta con `netbird up --management-url https://vpn.lab.cdg.uy`: se abre el navegador, se ingresa con la
cuenta de freeipa (keycloak pide el totp) y el equipo aparece en Peers en https://vpn.lab.cdg.uy

**JumpServer (bastion)**

1. Conectar la vpn (ver arriba) y agregar al archivo hosts de windows la direccion del bastion en la vpn, la que figura
   en Peers del dashboard de netbird (hoy `100.117.17.139 bastion.lab.cdg.uy`). El bastion no se alcanza sin la vpn
2. Abrir `https://bastion.lab.cdg.uy` e ingresar con la cuenta de freeipa: `adm.infra` o `op.soc`
   (contrasenas `ipa_pwd_adm_infra` e `ipa_pwd_op_soc`). En el espacio de trabajo aparecen los nodos
   Infraestructura y SOC: `adm.infra` ve las 10 maquinas y `op.soc` las 3 del soc
3. Por linea de comandos: `ssh -p 2222 adm.infra@bastion.lab.cdg.uy`
4. `admin` es la cuenta local de emergencia (contrasena `jumpserver_admin_password`). No ve maquinas: administra
   jumpserver desde la consola de administracion

**Wazuh desde Windows**

1. Agregar `10.10.10.31 wazuh01.lab.cdg.uy` al mismo archivo hosts
2. Abrir `https://wazuh01.lab.cdg.uy`. El certificado es autofirmado, el navegador avisa
3. Usuario `admin`. La contrasena la genera el asistente de instalacion:

```bash
ansible wazuh01 -b -m shell -a "tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A1 \"indexer_username: 'admin'\""
```

Despues limpiar la pantalla y el historial. Los eventos de login estan en Threat Hunting, Events:
`rule.id: (100101 OR 100102 OR 100201 OR 100202)` (keycloak y kerberos); sshd son las reglas 5715 y 5716

---

## 10. Operaciones

**Rotar contrasenas**

- Root de un host: `scripts/rotar-root.sh` genera la nueva y el playbook 02 la aplica (ver el encabezado de cada uno)
- `admin` de freeipa, desde la carpeta ansible. La del directory manager no se rota:

```bash
./scripts/rotar-admin-ipa.sh
ansible-playbook playbooks/05-rotar-ipa-admin.yml
git add inventory/host_vars/ipa01/ipa_admin_password.yml
```

**Actualizar paquetes**: `ansible-playbook playbooks/03-actualizaciones.yml`. Reinicia las vms que lo
necesiten y hay que correrlo antes de greenbone. No actualiza java, keycloak ni los agentes de wazuh

**Wazuh**: para subir de version, primero el manager y despues los agentes (el rol toma la version del
manager; en los agentes el paquete esta retenido y el 03 no los toca). El manager y el indexador no
estan retenidos, ver docs/adr/ADR-012

**JumpServer, dar mas maquinas a un rol**: con `admin`, en la consola de administracion: Autorizacion,
Permisos de activos, editar `op-soc-soc` y agregar el activo (o moverlo al nodo SOC desde Activos). Rige al
instante pero no queda en el repositorio: hay que reflejarlo en `jumpserver_permisos` y en el HBAC de freeipa
(`freeipa_dominio`), o se pierde al redesplegar. El rol solo crea lo que falta, no actualiza lo existente
(docs/adr/ADR-022)

**NetBird, subir de version o renovar el certificado**: para el servidor, cambiar el resumen de la imagen en
`inventory/host_vars/nb01/netbird.yml` y correr `10-vpn.yml --tags netbird`. El certificado del proxy se vuelve a emitir
solo cuando faltan menos de 30 dias, al volver a correr ese mismo playbook. Para ver el estado de la red:
`netbird status` en bastion01 y Peers en el dashboard (docs/adr/ADR-023)

**Recrear las vms**

1. `vagrant destroy` de las 9 desde el directorio de vagrant (rtr01 no se toca)
2. Borrar sus entradas de known_hosts (seccion 6)
3. `vagrant up`
4. Seccion 5.1. Los secretos y los checksums ya estan en el repo, no se vuelven a crear. Los totp de
   keycloak si se pierden
