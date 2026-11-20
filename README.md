# Obligatorio de Seguridad en Redes y Datos
> 2/12/2026 · Santiago Cardozo [309364] · Claudio Lorenzo [250576]
> Universidad ORT Uruguay · Analista en Infraestructura Informática

En el presente repositorio se expone la solucion de una infraestructura endurecida y segmentada con gestión de identidades, acceso administrativo seguro, monitoreo con respuesta automática y gestión de vulnerabilidades, para la empresa ficticia "Corporacion de Generacion S.A (CDG)".

## Índice

1. [Cobertura de la letra](#1-cobertura-de-la-letra)
2. [Arquitectura](#2-arquitectura)
3. [Cómo se construye y cómo se guardan los secretos](#3-cómo-se-construye-y-cómo-se-guardan-los-secretos)
4. [Hardening de las máquinas](#4-hardening-de-las-máquinas)
5. [Gestión de identidad y acceso (FreeIPA y Keycloak)](#5-gestión-de-identidad-y-acceso-freeipa-y-keycloak)
6. [Acceso administrativo seguro (VPN y bastión)](#6-acceso-administrativo-seguro-vpn-y-bastión)
7. [Monitoreo, detección y respuesta (Wazuh)](#7-monitoreo-detección-y-respuesta-wazuh)
8. [Gestión de vulnerabilidades (reporte priorizado, n8n y Ollama)](#8-gestión-de-vulnerabilidades-reporte-priorizado-n8n-y-ollama)
9. [Operación: cambios en vivo, verificaciones y notas](#9-operación-cambios-en-vivo-verificaciones-y-notas)
10. [Problemas encontrados](#10-problemas-encontrados)
11. [Conclusiones](#11-conclusiones)

---

## 1. Cobertura de la letra

| Bloque de la letra | Lo que hicimos | Sección |
|---|---|---|
| **Plantilla de hardening** (Debian 12, CIS L1 de referencia, idempotente, integrable con el SIEM) | Seis roles de Ansible aplicados en orden a las 9 máquinas: base, firewall local (nftables), SSH, auditoría (auditd), parámetros del kernel y política de contraseñas. Agente de Wazuh en todas | [4](#4-hardening-de-las-máquinas) |
| **Gestión de identidad y acceso** (un solo IdP, SSO con OAuth2/OIDC, RBAC, MFA, UEBA) | FreeIPA como directorio único; Keycloak como proveedor de identidad con SSO por OpenID Connect; grupos como roles; TOTP obligatorio; política de contraseñas; reglas de Wazuh por horario y por intentos | [5](#5-gestión-de-identidad-y-acceso-freeipa-y-keycloak), [7](#7-monitoreo-detección-y-respuesta-wazuh) |
| **Acceso administrativo seguro** (VPN + bastión, 2FA, acceso granular por rol) | VPN NetBird con ingreso solo por Keycloak (contraseña + TOTP) y JumpServer como bastión; cada rol ve cosas distintas | [6](#6-acceso-administrativo-seguro-vpn-y-bastión) |
| **Monitoreo, detección y respuesta** (SIEM, 2 casos de uso, 2 respuestas activas) | Wazuh todo en uno, decodificadores y reglas propias, y tres respuestas activas propias (bloqueo de origen, cierre de sesiones de Keycloak y baja del dispositivo en la VPN) | [7](#7-monitoreo-detección-y-respuesta-wazuh) |
| **Gestión de vulnerabilidades** (reporte periódico, accionables priorizados, IA, n8n) | Herramienta propia sobre los datos de Wazuh que prioriza con KEV y EPSS, y un flujo de n8n con Ollama que redacta el resumen y envía el correo | [8](#8-gestión-de-vulnerabilidades-reporte-priorizado-n8n-y-ollama) |

---

## 2. Arquitectura

### 2.1 Máquinas y zonas

La red está segmentada en cuatro zonas. El router/firewall **OPNsense (`rtr01`)** es el gateway de cada zona (la dirección
`.254`) y filtra el tráfico entre zonas; además, cada máquina tiene su propio firewall local (sección 4.2). Son dos capas
distintas: OPNsense decide qué zona habla con cuál, y nftables decide qué entra y qué sale de cada máquina.
                          

> diagrama-basico.png


| Máquina | SO | Zona | IP de gestión | IP de zona | Función |
|---|---|---|---|---|---|
| `bastion01` | Debian 12 | mgmt | 10.10.10.42 | — | Bastión (JumpServer) |
| `ipa01` | AlmaLinux 9 | app | 10.10.10.11 | 10.10.30.11 | FreeIPA: LDAP, Kerberos, CA y DNS interno |
| `kc01` | Debian 12 | app | 10.10.10.12 | 10.10.30.12 | Keycloak (proveedor de identidad, SSO) |
| `srv01`, `srv02` | Debian 12 | app | 10.10.10.21 / .22 | 10.10.30.21 / .22 | Servidores de referencia endurecidos |
| `wazuh01` | Debian 12 | soc | 10.10.10.31 | 10.10.20.11 | SIEM Wazuh (todo en uno) y reporte de vulnerabilidades |
| `auto01` | Debian 12 | soc | 10.10.10.32 | 10.10.20.12 | n8n y Ollama |
| `nb01` | Debian 12 | dmz | 10.10.10.41 | 10.10.40.11 | Servidor de la VPN (NetBird) |
| `dns01` | Debian 12 | dmz | 10.10.10.43 | 10.10.40.12 | DNS recursivo con DNSSEC (Unbound) |
| `rtr01` | OPNsense | todas | 10.10.10.254 | .254 de cada zona | Router y firewall entre zonas |

La estación del administrador (el equipo Windows con WSL) está en la red de gestión y la ve como `10.10.10.1`.

Decisiones de diseño que atraviesan todo el documento:

- **Segmentación.** El SOC (`wazuh01`, `auto01`), las aplicaciones de identidad (`ipa01`, `kc01`) y la DMZ (`nb01`, `dns01`)
  están en zonas distintas. Lo único que se expone hacia afuera está en la DMZ.
**Confirmar, dado a que SSO (keycloak) puede ser accedido desde interne tambien**.
- **La identidad viaja por la red de gestión**, no por la zona de servicio. Cada máquina ya tiene una pata en gestión, y así no
  hay rutas asimétricas: `rp_filter` queda en 1 (modo estricto) en todas.
- **Resolución de nombres en tres saltos**, el cliente consulta a `ipa01` (autoritativo de `lab.cdg.uy`,
  reenvía el resto), este consulta a `dns01` (recursivo, valida DNSSEC) y este ultimo a internet.
- **Tiempo.** Todas las máquinas sincronizan con chrony contra el servicio NTP de OPNsense (`.254` de su zona), y todas usan la
  zona horaria `America/Montevideo`. Kerberos rechaza tickets con más de 5 minutos de desfase y Wazuh correlaciona eventos por hora.
- **Dominio.** `lab.cdg.uy` (realm Kerberos `LAB.CDG.UY`). Entran al dominio todas las máquinas salvo `nb01` y `dns01`, a propósito:
  `nb01` es el borde expuesto y no debe guardar secretos del dominio, y `dns01` es el resolver que FreeIPA necesita para instalarse
  (entrar al dominio crearía una dependencia circular).

### 2.2 OPNsense (`rtr01`)

OPNsense se instala a mano porque no tiene *box* oficial de Vagrant. Es lo único que no se crea con los playbooks; su configuración se exporta y se guarda en `firewall/opnsense/`.

Configuración:

1. VM `rtr01` con 5 adaptadores: NAT (WAN), tres redes internas (`dmz`, `app`, `soc`) y el adaptador *host-only* de la red de gestión,
   el mismo al que se conectan las demás máquinas y que en Windows tiene la dirección `10.10.10.1` (sin *gateway*: `10.10.10.254`
   es la salida de las máquinas virtuales, no la del equipo).
2. Asignación de interfaces: WAN `em0`, LAN `em4` (gestión), OPT1 `em1` (dmz), OPT2 `em2` (app), OPT3 `em3` (soc).
3. Direcciones, sin DHCP ni IPv6: LAN `10.10.10.254/24`, OPT1 `10.10.40.254/24`, OPT2 `10.10.30.254/24`, OPT3 `10.10.20.254/24`.
4. Zona horaria `America/Montevideo` y servicio NTP habilitado en LAN, OPT1, OPT2 y OPT3 (no en WAN).
5. NAT de salida en modo automático.
6. Alias de red y de puertos (`NET_MGMT`, `NET_SOC`, `NET_APP`, `NET_DMZ`, `NET_MAQUETA`, `SRV_*`, `PORTS_*`) para que las reglas se lean por nombre.
7. En cada zona de servicio (OPT1, OPT2 y OPT3), tres reglas: NTP, salida web y DNS. Antes de que exista FreeIPA las máquinas resuelven
   contra DNS públicos a través del router, así que estas reglas se necesitan desde el primer despliegue (en la DMZ, la regla de DNS la
   usan `dns01` y `nb01`). Las reglas entre zonas para el tráfico de identidad se eliminaron porque ese tráfico va por gestión.
8. Para el reporte de vulnerabilidades por correo, la zona SOC necesita además salir al puerto 587 (SMTP con STARTTLS) hacia internet
   (sección 8.3).

> 01-interfaces.png
> 01-aliases.png

---

## 3. Cómo se construye y cómo se guardan los secretos

### 3.1 Entorno de trabajo

- **Equipo del administrador (Windows):** VirtualBox, Vagrant y WSL con Debian. Desde WSL se usa el repositorio (git), Ansible, Ansible Vault
  y GPG; Vagrant y VirtualBox corren en Windows.
- **En WSL:** `git`, `gnupg`, `ansible-core` y las colecciones de Ansible (`ansible-galaxy collection install -r requirements.yml`:
  `community.general` y `freeipa.ansible_freeipa`), la clave privada GPG de cada integrante y un par de claves SSH para entrar a las máquinas
  (distinto del de GitHub).
- **Para las demostraciones:** Microsoft Authenticator para la autenticación TOTP y un navegador en Windows que confíe en la CA de FreeIPA.
- **Descarga previa:** la imagen ISO de OPNsense.

### 3.2 Construcción

- **Vagrant** crea las 9 máquinas «vainilla» (imagen oficial, sin ninguna configuración nuestra) a partir de un archivo declarativo
  (`vagrant/config.yaml`): nombre, imagen, memoria, zona y direcciones. Instala solo la clave pública del administrador.
- **Ansible** corre desde WSL y configura todo lo demás. Cada playbook es **idempotente**.
- **El puerto de SSH se detecta solo**: una máquina vainilla responde por el 22 y una endurecida por el 7664; el rol
  `detectar_puerto_ssh` prueba y usa el que corresponde.

Orden de despliegue (cada playbook depende del anterior):

| # | Playbook | Qué configura |
|---|---|---|
| 01 | `01-hardening-base.yml` | Hardening de las 9 máquinas (sección 4) y Wazuh: servidor en `wazuh01` y agente en las demás (sección 7) |
| 04 | `04-identidad.yml` | FreeIPA: servidor, enrolamiento de clientes, usuarios, grupos, acceso (HBAC), sudo y política de contraseñas (sección 5.1) |
| 06 | `06-keycloak.yml` | Keycloak, su realm y las respuestas activas de Wazuh que lo necesitan (secciones 5.2 y 7.5) |
| 08 | `08-contenedores.yml` | Docker en `bastion01`, `nb01` y `auto01`, conviviendo con el firewall local |
| 09 | `09-bastion.yml` | Cuentas de acceso y JumpServer (sección 6.2) |
| 10 | `10-vpn.yml` | La VPN completa: servidor, configuración por API, agentes (sección 6.1) |
| 11 | `11-automatizacion.yml` | n8n, Ollama y el flujo del reporte (sección 8.3) |
| 12 | `12-vulnerabilidades.yml` | Reporte de vulnerabilidades priorizado y su temporizador (sección 8.2) |
| 13 | `13-wazuh-acceso.yml` | Acceso al panel de Wazuh con cuentas nominadas de FreeIPA (sección 7.6) |

Los playbooks 02 (contraseñas de root), 03 (actualizaciones) y 05 (contraseña de `admin` de FreeIPA) son operaciones puntuales.

> *Qué mostrar:* el resumen final (`PLAY RECAP`) de la **segunda** corrida de `01-hardening-base.yml` con `changed=0` en las 9 máquinas.

### 3.3 Secretos: dos capas

Ninguna contraseña está en texto plano en el repositorio.

```
contraseñas                  ─► cifradas con Ansible Vault (AES-256), una variable por archivo, en el repositorio
contraseña de Vault          ─► cifrada con GPG para los dos integrantes (vault-pass.gpg), en el repositorio
clave privada GPG            ─► solo en el WSL de cada integrante, protegida por una frase
```

- Lo único que tenemos que recordar es la frase de GPG. La contraseña de Vault es aleatoria y nadie la conoce: solo existe cifrada.
- `ansible.cfg` apunta `vault_password_file` a `vault-pass.sh`, que descifra `vault-pass.gpg` con GPG y se lo entrega a Ansible. Al correr cualquier playbook, `gpg-agent` pide la frase (por `pinentry`) si no la tiene en caché.
- Cada secreto se crea **una sola vez** (con `ansible-vault encrypt_string`), se guarda cifrado en `inventory/host_vars/<host>/` y se versiona.
- Los secretos que genera la propia automatización (tokens de la VPN, claves de configuración, la clave SSH del bastión) no van al repositorio: quedan en archivos de solo root en la máquina que los usa.
- Los checksums de las descargas (instalador de Wazuh, clave del repositorio de Docker, instalador de JumpServer, distribución de Keycloak y de Java) están fijados en el inventario; el playbook no continúa si no coinciden.

> *Qué mostrar:* un archivo de `inventory/host_vars/<host>/` abierto (se ve el bloque `!vault |` cifrado) y el comando

---
## 4. Hardening de las máquinas

Todas las máquinas (menos OPNsense, que tiene su propio endurecimiento) reciben el mismo conjunto de roles desde `ansible/playbooks/01-hardening-base.yml`, en este orden:

```
detectar_puerto_ssh → base → actualizaciones → firewall_nftables → ssh_hardening → auditd → sysctl_hardening → password_policy → dns_recursivo (solo dns01) → wazuh_server (solo wazuh01) / wazuh_agent (las demás)
```

Cada rol se puede aplicar por separado con su etiqueta (`--tags base,actualizaciones,firewall,ssh,auditoria,sysctl,contrasenas,dns`,
y `wazuh`, `wazuh-agente`). Los valores por defecto de cada rol están en `ansible/roles/<rol>/defaults/main.yml`, y lo que cambia
por máquina (puertos abiertos, por ejemplo) está en `ansible/inventory/host_vars/<máquina>/`. Es decir: **una sola plantilla de hardening** para toda la maqueta.

El orden importa: primero se deja la red y el reloj en orden (`base`), después se actualizan los paquetes, y recién ahí se cierra la máquina (firewall, SSH), todo esto para evitar cortar el acceso a los repositorios.

### 4.1 Base: nombre, hora y ruta de salida (`base`)

- **Nombre.** El nombre de cada máquina pasa a ser su FQDN (`srv02.lab.cdg.uy`) y se retira la entrada `127.0.1.1` que Debian
  asocia a ese nombre. Mientras no hay DNS (por ejemplo, durante la instalación de FreeIPA) se publica en `/etc/hosts` una
  resolución mínima de arranque: la propia máquina e `ipa01`.
- **Hora.** Zona horaria `America/Montevideo` y `chrony` contra el servidor NTP de OPNsense (el `.254` de la zona), con `iburst` y
  corrección abrupta del reloj solo en los primeros 3 ajustes (`makestep 1.0 3`).
- **Actualizaciones automáticas desactivadas.** `unattended-upgrades` y los temporizadores de `apt-daily` se enmascaran: se
  actualiza cuando se decide (rol `actualizaciones`), no cuando el sistema quiere, así los cambios son predecibles y quedan registrados en la corrida de Ansible.
- **Ruta de salida por OPNsense.** Vagrant obliga a que cada máquina tenga un adaptador NAT que instala una ruta por defecto hacia internet que se saltea al firewall. El rol la neutraliza y fija la ruta por defecto hacia el `.254` de la zona:
  - Debian: un gancho de `dhclient` impide que el cliente DHCP del adaptador NAT instale ruta y DNS, y un script en `/etc/network/if-up.d/` reinstala la ruta hacia el gateway de zona cada vez que sube una interfaz (Vagrant reconfigura las interfaces después del arranque y borraría la ruta).
  - AlmaLinux (`ipa01`): NetworkManager con `ipv4.never-default yes` en la conexión NAT.
  - Verificación: el playbook muestra `ip route get 1.1.1.1`, que debe salir por la interfaz de la zona.

### 4.2 Actualizaciones (`actualizaciones`)

Actualiza todos los paquetes (`apt full-upgrade` en Debian, `dnf update` en AlmaLinux). Si el kernel en uso no es el más nuevo de los instalados, **reinicia la máquina** (espera hasta 10 minutos a que vuelva) y después **quita los kernels viejos**. Esto último
dado a que Wazuh cuenta las vulnerabilidades por paquete instalado, así que un kernel viejo que sigue instalado sigue sumando vulnerabilidades al reporte (sección 8) aunque ya no se use.

### 4.3 Firewall local (`firewall_nftables`)

Cada máquina tiene su propio firewall con **nftables**, además de OPNsense. La política por defecto es **descartar**, y solo se
abre lo que está declarado.

| Cadena | Política | Qué admite |
|---|---|---|
| `input` | `drop` | Loopback; conexiones ya establecidas o relacionadas; ICMP (echo, destino inalcanzable, tiempo excedido, problema de parámetro) para diagnóstico y MTU; SSH de administración (puerto 7664) solo desde la estación del administrador (`10.10.10.1`) y desde el bastión (`10.10.10.42`); y los servicios propios de cada máquina (tabla de abajo). Los paquetes de estado inválido se descartan |
| `forward` | `drop` | Nada. Ninguna máquina de la maqueta reenvía tráfico, salvo OPNsense (que no usa este rol) y las que tienen Docker, que admiten únicamente el tráfico de sus contenedores |
| `output` | `accept` | Todo, excepto por la interfaz NAT de Vagrant: solo se permiten las respuestas a conexiones entrantes y el DHCP; el resto se descarta para que nada salga por fuera de OPNsense |

- **Registro de descartes.** Lo que cada cadena descarta se registra con prefijos reconocibles (`nft-entrada-descartada:`,
  `nft-reenvio-descartado:`, `nft-salida-nat-descartada:`), limitado a 5 por minuto para no llenar el disco. Wazuh lee esos mensajes y los usa en la regla 100300 (sección 7.4).
- **Servicios por máquina.** Se declaran en `host_vars/<máquina>/firewall.yml` (`firewall_reglas_extra`), cada uno con su protocolo, puertos y orígenes permitidos. Si no se indica origen, se admite desde las cuatro redes de la maqueta.

| Máquina | Puertos abiertos (aparte de SSH) y desde dónde |
|---|---|
| `ipa01` | Kerberos 88 y 464 (TCP/UDP), LDAP 389 y 636, DNS 53 (TCP/UDP): desde las redes de la maqueta. Interfaz web 443: **solo desde `100.64.0.0/10`** (la VPN). 80 y 443 hacia cada máquina de la maqueta, una por una, para el enrolamiento y los certificados |
| `kc01` | 443 (Keycloak) desde gestión y DMZ |
| `wazuh01` | 1514 y 1515 (agentes) desde gestión. Interfaz web 443: **solo desde `100.64.0.0/10`** |
| `auto01` | 5678 (n8n, publicado por Docker) solo desde gestión; Ollama no se publica |
| `nb01` | 443 (NetBird) y 3478/UDP (STUN) desde gestión y DMZ |
| `bastion01` | 443 (JumpServer web) y 2222 (JumpServer SSH): **solo desde `100.64.0.0/10`** |
| `dns01` | 53 (TCP/UDP) solo desde `ipa01` y `nb01` |
| `srv01`, `srv02` | Ninguno: solo administración |

- **Máquinas con Docker o con el agente de la VPN** (`bastion01`, `nb01`, `auto01`, `ipa01`, `wazuh01`). Docker y NetBird agregan sus propias reglas al firewall; un `flush ruleset` las borraría. En esas máquinas el rol reemplaza **solo su tabla** (`inet filter`) en lugar de vaciar todo (`firewall_docker` y `firewall_conservar_tablas`). En `forward`, los contenedores tienen una regla de salida y las reglas de los puertos publicados filtran por origen *después* de la traducción de Docker(`ct original proto-dst ... ct status dnat`), que es lo que hace que «443 solo desde la VPN» valga también para los contenedores.
- **Dos capas para lo sensible.** El acceso a Wazuh, FreeIPA y el bastión se restringe en la política de la VPN (quién llega) y en el firewall de cada servidor (nadie llega por otro camino). Ver sección 6.

> *Qué mostrar:* en `srv02` (o `wazuh01`), `sudo nft list ruleset` con la política `drop` en `input`/`forward` y las reglas de SSH;
> y en `wazuh01` la línea del 443 aceptado solo desde `100.64.0.0/10`.

### 4.4 SSH (`ssh_hardening`)

La configuración sale de una plantilla (`roles/ssh_hardening/templates/sshd_config.j2`). Lo que cambia respecto de la instalación por defecto:

| Aspecto | Configuración | Motivo |
|---|---|---|
| Puerto | `7664` (y el 22 solo mientras dura el arranque, ver abajo) | Fuera de los escaneos más comunes; el firewall solo lo abre a la estación del administrador y al bastión |
| `root` | `PermitRootLogin no` | `root` nunca entra por SSH. Se administra con `sudo` desde una cuenta nominada |
| Autenticación | `PasswordAuthentication no`, `AuthenticationMethods publickey`, `PermitEmptyPasswords no` | Solo clave pública; no hay contraseñas por SSH que adivinar |
| Personas del dominio | Para `grp-adm-infra` y `grp-op-soc` (bloque `Match Group`): `keyboard-interactive`, es decir, contraseña validada por **PAM contra FreeIPA** | Las personas entran con su cuenta del dominio, no con claves repartidas por máquina. Ver sección 5.1 |
| Quién entra | `AllowGroups ssh-usuarios grp-adm-infra grp-op-soc` | Lista blanca: nadie fuera de esos grupos entra, aunque tenga cuenta |
| Criptografía | KEX `curve25519-sha256` (y `diffie-hellman-group16-sha512`); cifrados `chacha20-poly1305`, `aes256-gcm`, `aes256-ctr`; MAC `hmac-sha2-512-etm` y `hmac-sha2-256-etm` | Solo algoritmos modernos |
| Sesión | `MaxAuthTries 3`, `LoginGraceTime 30`, `MaxSessions 2`, `ClientAliveInterval 300` × 2 | Limita la fuerza bruta y las sesiones abandonadas |
| Reenvíos | `AllowAgentForwarding no`, `AllowTcpForwarding no`, `X11Forwarding no` | Impide usar la máquina como salto o túnel |
| Registro | `LogLevel VERBOSE` | Registra la huella de la clave con que entró cada persona; Wazuh lo usa |
| Otros | `HostbasedAuthentication no`, `IgnoreRhosts yes`, `PermitUserEnvironment no`, `Compression no`, `UseDNS no`, subsistema `internal-sftp`, banner de advertencia legal (`/etc/issue.net`) | Reducen superficie |

- **Cuenta de automatización.** Mientras se desarrolla, Ansible entra con la cuenta `vagrant` y su clave; esa cuenta se agrega al grupo `ssh-usuarios` para que `AllowGroups` no la deje afuera.
- **Verificación al aplicar.** El archivo se valida con `sshd -t` **antes** de reemplazar el vigente (si tiene un error, no se despliega), después se recarga `sshd` de inmediato y se comprueba, desde la estación de Ansible, que el puerto nuevo responde. Si falla, el playbook se detiene para evitar dejar una máquina sin acceso.
- **AlmaLinux.** El puerto nuevo se etiqueta en SELinux (`ssh_port_t`) para que `sshd` pueda usarlo.
- **Puerto 22.** `sshd` sigue escuchando en el 22 y el firewall lo admite solo desde la estación del administrador: es el camino por el que se entra mediante Vagrant a una máquina recién creada, antes de endurecerla.

> *Qué mostrar:* `sudo sshd -T | grep -E "^(port|permitrootlogin|passwordauthentication|authenticationmethods|allowgroups|ciphers)"` en
> una máquina endurecida, y un intento de `ssh root@<ip> -p 7664` rechazado.

### 4.5 Auditoría (`auditd`)

`auditd` registra en el propio sistema lo que importa para detectar un ataque, y el agente de Wazuh lo envía al SIEM. Las reglas en (`roles/auditd/templates/reglas-mitre.rules.j2`) están **etiquetadas con la técnica de MITRE ATT&CK** que vigilan, así que cada evento llega al SIEM con su clave (`-k`) y se puede buscar por técnica:

| Técnica | Qué se vigila |
|---|---|
| T1003.008 Credenciales | Lectura o escritura de `/etc/shadow`, `/etc/gshadow`, `/etc/security/opasswd` |
| T1098 / T1136 Cuentas | Cambios en `/etc/passwd` y `/etc/group`; ejecución de `useradd`, `usermod`, `userdel`, `groupadd` |
| T1548.003 `sudo` | Cambios en `/etc/sudoers` y `/etc/sudoers.d/` |
| T1548.001 `setuid` | Ejecuciones donde el UID real difiere del efectivo y este es `root` |
| T1078 Cuentas válidas | Ejecución de `su` y `sudo`; `lastlog`, `wtmp`, `btmp` |
| T1562.001 Defensas | Cambios en `sshd_config`, `/etc/pam.d/`, `/etc/security/`, `/etc/audit/`, `auditctl`, `augenrules` |
| T1562.004 Firewall | Cambios en la configuración de nftables y ejecución de `nft` |
| T1547.006 Módulos | `init_module`, `finit_module`, `delete_module`, `insmod`, `rmmod`, `modprobe` |
| T1543.002 Servicios | Cambios en `/etc/systemd/system/` y `/lib/systemd/system/` |
| T1070.002 Borrado de registros | Cambios en `/var/log/audit/` y `/var/log/journal/`; borrado o renombrado en `/var/log` por usuarios reales |
| T1070 Reloj | `adjtimex`, `settimeofday`, `clock_settime`; `/etc/localtime` y la configuración de `chrony` |
| T1565.001 Datos | Cambios en `/etc/hosts` y `/etc/resolv.conf` |

Otros ajustes (`/etc/audit/auditd.conf`):

- **Cola y registro.** Cola del kernel de 8192 eventos (`-b 8192`); formato `ENRICHED` (incluye el nombre del usuario, no solo el UID); rotación de 5 archivos de 8 MB.
- **Si se llena el disco, la máquina se detiene** (`admin_space_left_action`, `disk_full_action` y `disk_error_action` en `halt`), con aviso previo por syslog a los 75 MB libres. Es lo que pide el benchmark CIS: un sistema que no puede auditar no debe seguir operando sin que alguien lo note.
- **Auditoría desde el arranque.** Se agrega `audit=1` a los parámetros del kernel (`grub`) para no perder eventos antes de que arranque `auditd`.
- **Ruleset inmutable** (`-e 2`, que bloquea cambios hasta el próximo reinicio): está implementado y desactivado en el laboratorio (`auditd_ruleset_inmutable: false`) para poder seguir ajustando reglas.
- Se retiran los rulesets de ejemplo de la distribución para que no se mezclen con los propios.

> *Qué mostrar:* `sudo auditctl -l | head -30` (reglas con sus claves `-k T1003.008-...`) y `sudo auditctl -s` con `enabled 1`.

### 4.6 Parámetros del kernel y módulos (`sysctl_hardening`)

Se despliega `/etc/sysctl.d/` con parámetros agrupados en tres bloques:

- **Kernel:** `kptr_restrict = 2` (oculta direcciones del kernel), `dmesg_restrict = 1`, `yama.ptrace_scope = 1`, `sysrq = 0`, `randomize_va_space = 2`, `unprivileged_bpf_disabled = 1`, `bpf_jit_harden = 2`, `ldisc_autoload = 0`.
- **Archivos:** `protected_symlinks`, `protected_hardlinks`, `protected_fifos = 2`, `protected_regular = 2`, `suid_dumpable = 0`.
- **Red:** sin redirecciones ICMP (aceptar ni enviar), sin enrutamiento por origen, `rp_filter = 1` (filtro de ruta inversa estricto), `tcp_syncookies = 1`, `log_martians = 1` (registra paquetes con origen imposible), sin respuestas a *broadcast* ICMP, sin anuncios de router IPv6 (`accept_ra = 0`), `ip_forward = 0`.
- **`ip_forward` solo se habilita** en las máquinas con Docker (`nb01`, `bastion01` y `auto01`, mediante la variable `sysctl_reenvio` en su `host_vars`), porque los contenedores lo necesitan.
- **Módulos de kernel deshabilitados** (`/etc/modprobe.d/`): protocolos que la maqueta no usa (`dccp`, `sctp`, `rds`, `tipc`) y almacenamiento removible (`usb-storage`, `firewire-core`, `firewire-ohci`). Se declaran con `install <módulo> /bin/false` y `blacklist`, para que ni siquiera se puedan cargar a mano.

### 4.7 Política de contraseñas local (`password_policy`)

Cubre las cuentas **locales**. Se instala `libpam-pwquality` y se configura:

| Parámetro | Valor |
|---|---|
| Longitud mínima (`minlen`) | 15 |
| Caracteres que deben cambiar respecto de la anterior (`difok`) | 5 |
| Repeticiones consecutivas del mismo carácter (`maxrepeat`) | 3 |
| Secuencia de caracteres de la misma clase (`maxsequence`) | 4 |
| Verificación contra diccionario (`dictcheck`) y contra el nombre de usuario (`usercheck`) | Sí |
| Se aplica también a `root` (`enforce_for_root`) | Sí |
| Caducidad (`/etc/login.defs`) | máximo 180 días, mínimo 1, aviso 7 días antes |
| Bloqueo de la cuenta tras vencer | 3 días de inactividad (`useradd -D -f 3`) |
| Hash | `yescrypt` en Debian |
| `umask` por defecto | `027` (el resto del mundo no lee) |

La caducidad no se aplica a los usuarios `root` ni a `vagrant`, tampoco a las cuentas ya existentes salvo que se pida (`password_aplicar_a_existentes`). Al finalizar, el rol **prueba** la política: pasa una contraseña débil (`password123`) por `pwscore` y muestra que se rechaza.

> *Qué mostrar:* `grep -E "^(PASS_|UMASK|ENCRYPT)" /etc/login.defs`, `cat /etc/security/pwquality.conf` y `echo password123 | pwscore`.

### 4.8 DNS recursivo con DNSSEC (`dns_recursivo`, solo `dns01`)

La cadena de resolución es **cliente → servidor DNS interno → resolver recursivo en la DMZ → internet**:

```
cualquier máquina ──► ipa01 (autoritativo de lab.cdg.uy; reenvía el resto con "forward only")
                          └──► dns01 (Unbound, valida DNSSEC) ──► internet
```

`dns01` es un **Unbound** que solo está para resolver hacia afuera y validar:

- **Quién puede consultarle.** Escucha en `127.0.0.1`, `10.10.40.12` y `10.10.10.43`, y su ACL rechaza a todos
  (`access-control: 0.0.0.0/0 refuse`) salvo a `ipa01` y `nb01`. El firewall local hace lo mismo a nivel de red (puerto 53 solo desde esos dos servidor).
- **Validación DNSSEC** con el ancla de confianza de la zona raíz (`root.key`), `val-permissive-mode: no` (una respuesta que no valida se descarta, no se acepta igual) y las protecciones `harden-glue`, `harden-dnssec-stripped`, `harden-below-nxdomain`, `harden-referral-path` y `harden-algo-downgrade`.
- **Privacidad y robustez.** `hide-identity` y `hide-version`, minimización de consultas (`qname-minimisation`), aleatorización de mayúsculas (`use-caps-for-id`, contra envenenamiento de caché), TTL acotados (60 a 600 s; 300 s para respuestas negativas) y `private-address` para que una respuesta pública no pueda apuntar a direcciones privadas.
- **Zona interna.** `lab.cdg.uy` se reenvía a `ipa01` y se declara `domain-insecure` (no está firmada). Así las máquinas fuera del dominio, como (`nb01`) también resuelven los nombres internos.
- **Por qué `ipa01` no valida DNSSEC.** FreeIPA se instala con `--no-dnssec-validation` y `--forward-policy only`: reenvía todo a `dns01`, que es quien valida. La validación está en un solo lugar y no se repite.
- **Verificación.** Al terminar el rol comprueba que `dns01` resuelve un nombre público, que **rechaza** un dominio con firma inválida y que acepta uno con firma válida.

> *Qué mostrar:* en `dns01`, `dig @127.0.0.1 +dnssec internetsociety.org` (con el indicador `ad`) y `dig @127.0.0.1 +dnssec
> dnssec-failed.org` (firma rota, debe responder `SERVFAIL`); o el resumen que imprime el propio playbook al final del rol.

### 4.9 Agente de Wazuh y envío de registros

El último paso del playbook es instalar el agente de Wazuh en todas las máquinas (excepto a si mismo): se registra con una contraseña de enrolamiento y entra a su grupo de agentes. Desde ahí envía al SIEM los registros de autenticación y de `sudo`, el registro de `auditd`, el de nftables y los propios de cada servicio. Detalles en la sección 7.

### 4.10 OPNsense

El router no usa estos roles. Su configuración es manual y está documentada en la sección 2.2: reglas por zona (NTP, salida web y DNS), NTP solo hacia las redes internas y la interfaz de gestión en la red de gestión. No está integrado a Wazuh en esta maqueta.

### 4.11 Demostración: de máquina vainilla a máquina endurecida (`srv02`)

`srv02` existe para mostrar el antes y el después con un solo comando:

1. **Vainilla** (`vagrant up srv02`): sin agente, sin `auditd`, sin firewall (`nft list ruleset` vacío),
   SSH por el puerto 22 con la configuración por defecto, repositorios originales y sin política de contraseñas.
2. **Endurecer**: `ansible-playbook playbooks/01-hardening-base.yml --limit srv02`.
3. **Endurecida**: agente de Wazuh activo, firewall con reglas, `auditd` con las reglas de MITRE, SSH sin `root` y por otro puerto, política de contraseñas y parámetros del kernel aplicados; la máquina aparece como agente *Active* en el panel de Wazuh.

> *Qué mostrar:* dos capturas del mismo comando (`sudo nft list ruleset`, `sudo sshd -T | grep -E "^(port|permitrootlogin)"`):
> una con `srv02` vainilla y otra con `srv02` endurecida. Y `srv02` como agente *Active* en Wazuh.

---
## 5. Gestión de identidad y acceso (FreeIPA y Keycloak)

### Configuracion

Nuestra maqueta contiene **un único proveedor de identidad (IdP)**, con SSO con OAuth2/OIDC, RBAC, MFA y política de contraseñas.

| Pieza | Rol | Habla |
|---|---|---|
| **FreeIPA** (`ipa01`) | **Directorio y fuente de verdad**: usuarios, grupos, contraseñas, Kerberos, autoridad certificadora (CA), DNS interno, reglas de acceso (HBAC) y de `sudo` | LDAP/LDAPS, Kerberos |
| **Keycloak** (`kc01`) | **Proveedor de identidad para SSO**: autentica a la persona (contraseña de FreeIPA + TOTP) y entrega un *token* OIDC firmado | OpenID Connect (OAuth2) hacia las aplicaciones; LDAPS **solo** hacia FreeIPA |

```
                                                 ┌────────────────────────────────┐
 persona ──► aplicación (NetBird) ──OIDC──► Keycloak ──LDAPS──► FreeIPA (usuarios y grupos)
                                         │  contraseña + TOTP
                                         └─► token con el claim "groups" ─► la aplicación decide qué ve la persona
```

**La cadena de roles** (es lo que hace que `adm.infra` y `op.soc` vean cosas distintas):

1. En FreeIPA, la persona es miembro de un **grupo**: `grp-adm-infra` o `grp-op-soc`.
2. Keycloak lee esos grupos por LDAPS y los convierte en **roles del realm** (mapeador `role-ldap-mapper`, solo los grupos `grp-*`).
3. Al iniciar sesión, Keycloak entrega en el token un *claim* llamado `groups` con los roles de la persona.
4. La aplicación (NetBird) usa ese claim para armar sus grupos y aplicar sus políticas (sección 6.1).

En el resto de las piezas (JumpServer, Wazuh, SSH) las personas se validan contra FreeIPA directamente; ver sección 5.3.

---

### 5.1 FreeIPA (`ipa01`)

#### 5.1.1 Instalación del servidor (rol `freeipa_server`, playbook 04)

`ipa01` es la única máquina AlmaLinux 9. El rol comprueba los prerrequisitos y **se detiene si
alguno falla**: que el nombre de la máquina sea `ipa01.lab.cdg.uy`, que ese nombre
resuelva a la dirección de gestión (`10.10.10.11`, no a *loopback* ni a la de zona) y que el reenviador DNS (`dns01`) responda. Después ejecuta:

```bash
ipa-server-install \
  --realm=LAB.CDG.UY --domain=lab.cdg.uy \
  --hostname=ipa01.lab.cdg.uy --ip-address=10.10.10.11 \
  --setup-dns --forwarder=10.10.10.43 --forward-policy=only --no-dnssec-validation \
  --auto-reverse --no-ntp --unattended          # (+ las contraseñas de Directory Manager y de admin, desde Vault)
```

| Opción | Por qué |
|---|---|
| `--setup-dns` | FreeIPA es el DNS interno autoritativo de `lab.cdg.uy` |
| `--forwarder=10.10.10.43 --forward-policy=only` | Todo lo que no sea de `lab.cdg.uy` se reenvía a `dns01` (el recursivo de la DMZ). Nunca resuelve por su cuenta |
| `--no-dnssec-validation` | La validación DNSSEC la hace `dns01`, que es quien habla con internet (sección 4.8) |
| `--no-ntp` | La hora la da OPNsense con `chrony` (sección 4.1) |
| `--auto-reverse` | Crea las zonas inversas (PTR) |
| `--unattended` y contraseñas desde Vault | Sin preguntas y sin secretos en el repositorio |
| **CA integrada (Dogtag)** | Es la autoridad certificadora de toda la maqueta: emite los certificados de `kc01`, `nb01` y `bastion01` |

La instalación tarda varios minutos, corre en segundo plano (`async`) y, si falla, el rol rescata las líneas `ERROR` del registro del instalador para mostrarlas. Detalles de la implementación:

- La instalación corre con `umask 0022` porque el instalador rechaza la `027` que aplica el hardening.
- El respaldo de la CA (`/root/cacert.p12`) se deja con permisos `0600`.
- Tras instalar, el rol **fija en la dirección de gestión** los registros `ipa01` e `ipa-ca` (para evitar publicar la de la zona de servicio por defecto), y vuelve a fijar el reenviador y la política `only`.
- Al final verifica que los servicios estén `RUNNING` (`ipactl status`), que resuelva el nombre interno y que resuelva un nombre externo **a través de `dns01`**.

> *Qué mostrar:* `ipactl status` (todos los servicios `RUNNING`) y `dig @127.0.0.1 +short ipa01.lab.cdg.uy` en `ipa01`; o el resumen final del playbook 04.

#### 5.1.2 Enrolamiento de las máquinas (rol `freeipa_client`)

Entran al dominio `kc01`, `srv01`, `srv02`, `wazuh01`, `auto01` y `bastion01` (grupo `ipa_clientes` del inventario). **`dns01` y `nb01` quedan fuera a propósito**, y está declarado en el inventario con la variable (`sin_dominio`):

- `nb01` es el borde expuesto: no debe guardar secretos del dominio (un compromiso ahí no debería dar acceso al directorio).
- `dns01` es el resolver que FreeIPA necesita *para poder instalarse*; entrar al dominio crearía una dependencia circular.

Cómo se enrola cada máquina sin escribir una contraseña:

1. Ansible obtiene un ticket de administrador en `ipa01` y crea el objeto *host* con una **contraseña aleatoria de un solo uso** (`ipa host-add ... --random`).
2. En la máquina cliente ejecuta `ipa-client-install --domain=lab.cdg.uy --realm=LAB.CDG.UY --server=ipa01.lab.cdg.uy --password=<un solo uso> --mkhomedir --request-cert --no-ntp --force-join --unattended`. Esa contraseña solo sirve una vez para unir la máquina y no queda guardada.
3. `--mkhomedir` crea el directorio personal la primera vez que alguien entra, y `--request-cert` pide un certificado de máquina a la CA de FreeIPA.
4. El cliente queda configurado con **SSSD** (identidades, autenticación, reglas de acceso y `sudo` desde FreeIPA) y se le configura FreeIPA como DNS (`10.10.10.11`, dominio de búsqueda `lab.cdg.uy`).
5. Se comprueba que la máquina **resuelve usuarios del dominio** (`id adm.infra`) y que resuelve nombres externos.

#### 5.1.3 Usuarios y grupos (rol `freeipa_dominio`)

| Objeto | Detalle |
|---|---|
| Usuarios | `adm.infra` (administrador de infraestructura) y `op.soc` (operador del SOC). La contraseña inicial está en Vault y **solo se fija al crear el usuario** (`update_password: on_create`) |
| Grupos de usuarios | `grp-adm-infra` (contiene a `adm.infra`) y `grp-op-soc` (contiene a `op.soc`) |
| Grupo de máquinas | `hg-soc`: `wazuh01` y `auto01` |
| Shell | `/bin/bash` |

#### 5.1.4 Quién puede entrar a qué: HBAC y `sudo`

La regla que trae FreeIPA por defecto (`allow_all`: todos a todo) **se deshabilita**, y se definen solo estas:

| Regla | Quién | Dónde | Servicios |
|---|---|---|---|
| HBAC `adm-infra-todos` | `grp-adm-infra` | Todas las máquinas | `sshd` y el grupo de servicios `Sudo` |
| HBAC `op-soc-hosts-soc` | `grp-op-soc` | Solo `hg-soc` (`wazuh01`, `auto01`) | `sshd` |
| `sudo` `adm-infra-sudo` | `grp-adm-infra` | Todas las máquinas | Cualquier comando, **colocando contraseña** |

Resultado: `adm.infra` entra a todo y puede usar `sudo`. Sin embargo, `op.soc` entra solo a las máquinas del SOC y **no tiene `sudo`**. Cualquier otra cuenta no entra a ninguna parte.

Al terminar, el rol **prueba** las reglas con `ipa hbactest` y falla si el resultado no es el esperado:

| Prueba | Esperado |
|---|---|
| `adm.infra` → `srv01` por `sshd` | Permitido |
| `adm.infra` → `wazuh01` con `sudo` | Permitido |
| `op.soc` → `wazuh01` por `sshd` | Permitido |
| `op.soc` → `srv01` por `sshd` | **Denegado** |
| `op.soc` → `wazuh01` con `sudo` | **Denegado** |

> *Qué mostrar:* en la interfaz web de FreeIPA (entrando por la VPN como `adm.infra`): *Identity > Users* y *Groups*, y *Policy >
> Host-Based Access Control* con las dos reglas y `allow_all` deshabilitada; o la salida de `ipa hbacrule-find` y `ipa sudorule-show adm-infra-sudo`

> *Qué mostrar:* el fragmento del playbook 04 con las cinco pruebas de `hbactest` (permitido/denegado como corresponde), o
> `ipa hbactest --user=op.soc --host=srv01.lab.cdg.uy --service=sshd` con `Access granted: False`.

#### 5.1.5 Política de contraseñas y bloqueo del dominio

Aplica a todas las cuentas de FreeIPA (a diferencia de la sección 4.7, que es solo para cuentas locales):

| Parámetro | Valor |
|---|---|
| Longitud mínima | 15 |
| Vigencia máxima / mínima | 365 días / 24 horas (no se puede cambiar repetidamente para «saltear» el historial) |
| Historial | Recuerda las últimas 5 contraseñas |
| Repeticiones / secuencias | Máximo 3 caracteres iguales seguidos; máximo 4 consecutivos |
| Diccionario y nombre de usuario | Se rechazan contraseñas del diccionario y las que contienen el usuario |
| **Bloqueo de cuenta** | **5 intentos fallidos** dentro de una ventana de 60 segundos bloquean la cuenta **600 segundos** |

#### 5.1.6 DNS interno y cuentas de servicio

- **Registros.** Para cada máquina: un registro `A` con la dirección de gestión (y su `PTR`) y otro `<máquina>.zona` con la dirección de su zona. Y un alias `sso` → `kc01`, que es el nombre público de Keycloak (`sso.lab.cdg.uy`).
- **Cuentas de servicio** (en `cn=sysaccounts`, solo para que una aplicación pueda *buscar* usuarios; no son personas ni pueden iniciar sesión en máquinas): `uid=keycloak` (la usa Keycloak), `uid=jumpserver` (sección 6.2) y `uid=wazuh` (sección 7.6). Cada una con contraseña propia y guardada en Vault.

> *Qué mostrar:* `ipa dnsrecord-find lab.cdg.uy` (o la pantalla *Network Services > DNS*) con los registros de las máquinas y el CNAME `sso`.

#### 5.1.7 Cómo entran las personas por SSH

El SSH de las máquinas del dominio delega la contraseña a FreeIPA (PAM/SSSD): la persona escribe su contraseña del dominio, SSSD valida contra `ipa01`, y las reglas HBAC deciden si entra o no a **esa** máquina. Nadie tiene cuentas locales por máquina ni claves repartidas. La configuración de `sshd` que lo permite está en la sección 4.4 (`Match Group grp-adm-infra,grp-op-soc`).

---

### 5.2 Keycloak (`kc01`)

#### 5.2.1 Instalación (rol `keycloak`, playbook 06)

Keycloak **26.8.0** se instala desde la distribución oficial en `/opt/keycloak`, no desde un paquete de repositorio, para fijar la versión exacta:

- **Java.** Temurin 21 (JRE), también desde la distribución oficial. Los **checksums SHA-256** de Keycloak y de Java están en el inventario (`host_vars/kc01/keycloak.yml`) y el rol **se detiene si faltan o no coinciden**.
- **Base de datos.** PostgreSQL local en la misma máquina, con una base y un usuario propios (`keycloak`) para el servicio. La contraseña va en Vault.
- **Servicio.** Usuario del sistema `keycloak` sin shell (`/usr/sbin/nologin`); unidad de `systemd` con `NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome` y `PrivateTmp`, y solo la capacidad de abrir puertos bajos (para el 443); memoria de la JVM acotada (25 % inicial, 50 % máximo de la RAM); y los secretos en `/etc/keycloak/keycloak.env`, fuera de la configuración.
- **Solo HTTPS.** `http-enabled=false`, puerto 443, nombre público `https://sso.lab.cdg.uy`.
- **Certificado de la CA de FreeIPA.** El rol registra el servicio HTTP de `kc01` y el alias `sso` en FreeIPA y le pide el certificado a la CA por **`certmonger`**, que además lo renueva solo. La CA de FreeIPA se agrega al almacén de confianza de Keycloak (`truststore`) para que pueda conectarse por LDAPS a `ipa01`.
- **Verificación final.** Espera a que Keycloak responda **por su nombre público** y comprueba que el emisor (*issuer*) y el certificado sean los esperados.
- **Cuenta temporal.** En el primer arranque Keycloak crea una cuenta administradora temporal (`kcadmin`); la cual se reemplaza en el paso 5.2.5.

> *Qué mostrar:* el navegador en `https://sso.lab.cdg.uy` mostrando el candado y el certificado (emisor: la CA de FreeIPA), o `curl -v https://sso.lab.cdg.uy/realms/cdg/.well-known/openid-configuration` (el `issuer`).

#### 5.2.2 El realm `cdg` (rol `keycloak_realm`)

Todo se crea por la API de administración de Keycloak (módulos de Ansible):

| Aspecto | Configuración |
|---|---|
| Nombre | Realm `cdg` («Corporación de Generación») |
| Transporte | `ssl_required: all` (HTTPS obligatorio para todos) |
| Registro | Autoservicio de usuarios **desactivado**: solo existen las cuentas de FreeIPA |
| Vida del *access token* | 300 segundos (5 minutos) |
| **Protección contra fuerza bruta** | Activada: 5 fallos → bloqueo temporal (espera creciente hasta 900 s), sin bloqueo permanente |
| Registro de eventos | Eventos de usuario y de administración activados (con detalle), hacia el registro del sistema; **Wazuh los lee** (sección 7.3) |
| **MFA** | Política **TOTP** (HMAC-SHA1, 6 dígitos, 30 s) y acción obligatoria `CONFIGURE_TOTP` **por defecto**: cada persona configura su aplicación de autenticación (Google Authenticator, Microsoft Authenticator, etc.) en su primer ingreso y desde ahí se le pide en cada inicio de sesión |

> *Qué mostrar:* en la consola de Keycloak, realm `cdg`: *Realm settings > Security defenses > Brute force detection* (activado, 5 fallos) y *Authentication > Required actions* (*Configure OTP* como acción por defecto); *Realm settings > Events*.

#### 5.2.3 Federación con FreeIPA

Keycloak **no guarda contraseñas**: cuando alguien inicia sesión, Keycloak le pregunta a FreeIPA si la contraseña es correcta (*federación de usuarios*, proveedor `freeipa`):

| Parámetro | Valor |
|---|---|
| Servidor | `ldaps://ipa01.lab.cdg.uy:636` (cifrado, validando el certificado contra la CA de FreeIPA) |
| Cuenta de consulta | `uid=keycloak,cn=sysaccounts,cn=etc,dc=lab,dc=cdg,dc=uy` (cuenta de servicio, sección 5.1.6) |
| Dónde busca usuarios | `cn=users,cn=accounts,dc=lab,dc=cdg,dc=uy`; atributo de usuario `uid`, identificador único `ipaUniqueID` |
| Modo | **`READ_ONLY`**: Keycloak nunca modifica FreeIPA |
| Importación | Los usuarios se importan al primer inicio de sesión (o cuando se los busca) |

**Mapeador de grupos a roles** (`grupos-ipa-a-roles`, tipo `role-ldap-mapper`): lee los grupos de `cn=groups,cn=accounts`, **solo los que cumplen `(cn=grp-*)`** (así no se publican los grupos internos de FreeIPA), y los vuelve **roles del realm** con el mismo nombre. Es `READ_ONLY`: el rol de una persona lo decide su pertenencia al grupo en FreeIPA y **no se puede cambiar desde Keycloak**. Con eso FreeIPA sigue siendo la única fuente de verdad de quién pertenece a qué rol.

Al terminar el rol verifica que `adm.infra` y `op.soc` **existen en el realm** (los importa FreeIPA al buscarlos) y que cada uno **tiene el rol de su grupo** (`grp-adm-infra` y `grp-op-soc`).

> *Qué mostrar:* *User federation > freeipa* (URL `ldaps://...`, modo *Read only*) y la pestaña *Mappers* con `grupos-ipa-a-roles`; y *Realm roles* con `grp-adm-infra` y `grp-op-soc`.

> *Qué mostrar:* *Users > adm.infra > Role mapping* con `grp-adm-infra` asignado (y lo mismo para `op.soc`).

#### 5.2.4 Clientes OIDC (las aplicaciones que usan el SSO)

| Cliente | Para qué | Configuración clave |
|---|---|---|
| `netbird` | Inicio de sesión de la VPN (sección 6.1) | Confidencial (con secreto en Vault); **solo flujo de código de autorización** (sin *implicit* ni *direct grant*); URI de retorno exacta `https://vpn.lab.cdg.uy/oauth2/callback` y de cierre de sesión; mapeador `oidc-usermodel-realm-role-mapper` que publica los **roles del realm en el claim `groups`** |
| `wazuh-respuesta` | Cuenta de servicio de la respuesta activa de Wazuh (sección 7.5) | Sin inicio de sesión de personas; la cuenta de servicio solo puede ver usuarios y gestionarlos (para cerrar sus sesiones) |

Cada cliente se verifica por API al crearlo (que exista, que tenga el mapeador de `groups` y el *scope* completo).

#### 5.2.5 Administradores de Keycloak

- La cuenta temporal `kcadmin` (primer arranque) **se elimina** una vez creadas las permanentes (el rol solo actúa mientras esa cuenta existe, así que en corridas siguientes se omite).
- **Dos cuentas personales** (`santiago.cardozo`, `claudio.lorenzo`) con contraseña inicial temporal y **TOTP obligatorio** en el primer ingreso.
- **Una cuenta de automatización** (`ansible`) para que los playbooks usen la API. No lleva segundo factor porque el flujo de contraseña de la API de Keycloak no lo admite; su contraseña está en Vault y la cuenta solo se usa desde la estación de Ansible.

> *Qué mostrar:* realm `master` > *Users* (las cuentas personales y `ansible`, sin `kcadmin`), y realm `cdg` > *Clients* (`netbird`, `wazuh-respuesta`).

---

### 5.3 Qué usa SSO y qué usa FreeIPA directamente

| Acceso | Cómo se autentica la persona | ¿SSO por OIDC? |
|---|---|---|
| **VPN (NetBird)** | Keycloak por **OIDC/OAuth2**, con contraseña de FreeIPA + **TOTP**. Es la puerta de entrada de todo el acceso administrativo | **Sí** |
| **JumpServer (bastión)** | **LDAPS** contra FreeIPA con la cuenta de servicio `uid=jumpserver`. Se llega solo con la VPN activa | No (LDAPS) |
| **Panel de Wazuh** | **LDAPS** contra FreeIPA con la cuenta `uid=wazuh`; solo entra `grp-op-soc`. Se llega solo con la VPN activa | No (LDAPS) |
| **SSH a las máquinas** | PAM/SSSD contra FreeIPA (Kerberos/LDAP internos de SSSD), con reglas HBAC | No |
| **Consola de Keycloak y de FreeIPA** | Contraseña propia (y TOTP en Keycloak) | No |

La letra pide que el LDAP se use **con el proveedor de identidad** y no «hacia los servidores». En nuestra maqueta, Keycloak es el único que habla LDAP con FreeIPA como mecanismo de SSO. Dado a que JumpServer y el panel de Wazuh no integran OIDC con proveedores externos, consultan a FreeIPA por LDAPS con cuentas de servicio de solo lectura.

---
## 6. Acceso administrativo seguro (VPN y bastión)

Ninguna interfaz de administración se alcanza desde la red normal. El camino es:

```
persona ──► VPN (NetBird) ──► [ política por rol ] ──► bastión (JumpServer) ──► SSH a las máquinas
            login: Keycloak                              interfaz de Wazuh (solo op.soc)
            contraseña + TOTP                            interfaz de FreeIPA (solo adm.infra)
```

Tres controles encadenados: **quién sos** (Keycloak con contraseña de FreeIPA y TOTP), **a qué podes llegar** (política de la VPN según tu rol) y **qué podes hacer ahí** (JumpServer, HBAC y `sudo`).

### 6.1 VPN: NetBird

#### 6.1.1 Por qué NetBird

| Necesidad | NetBird | OpenVPN (edición comunitaria) |
|---|---|---|
| Inicio de sesión integrado al SSO (OIDC) con 2FA | **Nativo**: el login es contra Keycloak (contraseña de FreeIPA + TOTP). Una cuenta deshabilitada en FreeIPA no puede volver a iniciar sesión, y la sesión de cada dispositivo vence a las 8 horas | Autentica con certificado o usuario y contraseña; para OIDC hace falta un componente adicional |
| Acceso **granular por rol** | **Políticas por grupo**, y los grupos salen del token de Keycloak (los roles de FreeIPA). Cada persona recibe solo los pares a los que su política le da acceso | El control por usuario y red se arma con reglas o scripts del servidor, fuera del IdP |
| Sin administrar certificados por usuario | No hay PKI de clientes que emitir y revocar; el dispositivo se registra al iniciar sesión | Requiere una PKI propia de clientes |
| Caducidad y revocación | La sesión de cada dispositivo **vence a las 8 horas**; se puede dar de baja un dispositivo por API (lo usa la respuesta activa de Wazuh, sección 7.5) | La revocación es por certificado |
| Cifrado | WireGuard (ChaCha20-Poly1305), con claves por dispositivo | TLS |

En NetBird el plano de control (login, API, señalización) va por **HTTPS/TLS** con certificado emitido por la CA de FreeIPA, y el plano de datos va cifrado con WireGuard sobre UDP. No es una VPN SSL clásica pero se eligió porque resuelve de forma nativa el requisito central de acceso administrativo con 2FA, integrado al IdP y por rol.

#### 6.1.2 El servidor (`nb01`, rol `netbird_server`)

El servidor corre en **Docker** (red propia `172.31.250.0/24`) con tres contenedores, todas las imágenes **fijadas por resumen (`@sha256:...`)** en lugar de por etiqueta, para que un despliegue nuevo no cambie de versión sin avisar.

| Contenedor | Función | Cómo se publica |
|---|---|---|
| `netbird-server` | Gestión (API), señalización, relé y STUN en un solo proceso, con el **proveedor de identidad Dex embebido** (que es el que luego se federa con Keycloak). Base `sqlite` **cifrada** (`store.encryptionKey`) | Solo en `127.0.0.1:8081` y `3478/udp` (STUN) |
| `netbird-dashboard` | Interfaz web | Solo en `127.0.0.1:8080` |
| `netbird-caddy` | **Proxy inverso con TLS** en el 443 | Red del host |

Configuración relevante:

- **Dirección pública.** `https://vpn.lab.cdg.uy` (registro en el DNS de FreeIPA). El emisor de identidades es
  `https://vpn.lab.cdg.uy/oauth2`.
- **Certificado.** El rol lo pide a la **CA de FreeIPA** (`vpn.crt` y `vpn.key` en `/etc/netbird/tls`, con la clave de solo lectura para quien corresponde) y lo **renueva solo** cuando le quedan menos de 30 días.
- **Proxy Caddy.** `auto_https off` (el certificado lo emite la CA interna), cabecera `Strict-Transport-Security`, y rutas separadas: **gRPC** (`/management.*`, `/signalexchange.*`, por `h2c`), **WebSocket** (`/relay*`), **API y OAuth2** (`/api/*`, `/oauth2/*`) y el *dashboard* para el resto. El contenedor corre **sin privilegios**: sistema de archivos de solo lectura (`read_only`), `cap_drop: ALL` con solo `NET_BIND_SERVICE`, `no-new-privileges`, y la configuración montada de solo lectura.

- **Confianza en la CA.** El contenedor del servidor monta la CA de FreeIPA para poder validar a Keycloak (`sso.lab.cdg.uy`).
- **Sin geolocalización** (`NB_DISABLE_GEOLOCATION=true`).
- **Firewall.** `nb01` es el único host expuesto: 443/TCP y 3478/UDP (sección 4.3).
- **Verificación.** Al terminar comprueba que el servidor responda por HTTPS con el nombre y la CA de FreeIPA, que el certificado sea el esperado, que ningún contenedor se esté reiniciando y que el proxy deje pasar una llamada gRPC con flujo abierto.

> *Qué mostrar:* en `nb01`, `docker ps` (los tres contenedores, con las imágenes por resumen) y `docker inspect netbird-caddy --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}'`; y el certificado de `https://vpn.lab.cdg.uy` en el navegador.

#### 6.1.3 Configuración de la VPN por API, sin pasos manuales (rol `netbird_config`)

Configuramos el script `netbird-reconciliar` el cual lleva a NetBird **al estado declarado** en `roles/netbird_config/defaults/main.yml` (un archivo `deseado.json`). Además corre solo **cada 2 minutos** (`netbird-reconciliar.timer`) para completar las políticas que dependen de grupos que NetBird recién crea cuando entra la primera persona con cada rol. Orden de lo que hace:

1. **Inicializa la instancia** (`POST /api/setup`) y crea al dueño local `admin@lab.cdg.uy`. El servidor se arranca *sin* dueño en su configuración a propósito, puesto que si el dueño estuviera escrito en el archivo, no habría forma de obtener un token sin pasar por el navegador.
2. **Usuarios de servicio con token** de 365 días, renovados 30 días antes de vencer: `automatizacion` (la usa el propio script) y `wazuh-ra` (la usa la respuesta activa de Wazuh). Quedan en `/etc/netbird/automatizacion/` (solo `root`).
3. **Keycloak como IdP** (OIDC genérico): emisor `https://sso.lab.cdg.uy/realms/cdg`, cliente `netbird`, con el
   secreto de Vault.
4. **Ajustes de la cuenta:**
   - *Sincronización de grupos* con el claim `groups` del token de Keycloak.
   - *Grupos permitidos*: solo entran las personas con el rol `grp-adm-infra` o `grp-op-soc`; cualquier otra cuenta de FreeIPA no recibe acceso.
   - Sin aprobación manual de usuarios (la barrera son los grupos permitidos y las políticas).
   - **Vencimiento de la sesión de los dispositivos: 8 horas.**
   - Los miembros de `grp-adm-infra` pasan a ser administradores del panel.
5. **Grupos propios** `bastion`, `wazuh` e `ipa` (para los servidores) y **claves de configuración** (*setup keys*) reutilizables (5 usos, 30 días), una por servidor, que quedan en archivos de solo `root`.
6. **Elimina la política `Default`** (la que trae toda cuenta nueva y que permite todo con todo): la red parte de *negar todo*.
7. **Crea las políticas por rol** (siguiente tabla).
8. **Cierra el inicio de sesión con correo y contraseña** (`localAuthDisabled`): la pantalla de ingreso ofrece **solo Keycloak**. Lo hace *únicamente* cuando ya hay al menos una persona administradora que entró por Keycloak pero si todavía no hay, avisa y lo deja abierto, para no dejar el panel sin administrador.
9. **Comprueba que NetBird tenga una sola cuenta.** Con el dominio de cuenta por defecto, NetBird puede crear una segunda cuenta al entrar la primera persona por Keycloak; el rol corrige el dominio (`netbird.selfhosted`) y verifica.

**Políticas** (todas unidireccionales: la persona puede iniciar la conexión, el servidor no puede iniciar hacia la persona):

| Política | Origen | Destino | Puertos |
|---|---|---|---|
| `admins-al-bastion` | `grp-adm-infra` | `bastion` | TCP 443 (web) y 2222 (SSH) |
| `soc-al-bastion-web` | `grp-op-soc` | `bastion` | TCP 443 (solo web) |
| `soc-a-wazuh` | `grp-op-soc` | `wazuh` | TCP 443 |
| `admins-a-ipa` | `grp-adm-infra` | `ipa` | TCP 443 |

> *Qué mostrar:* en el panel de NetBird (`https://vpn.lab.cdg.uy`): *Access Control > Policies* (las cuatro políticas, sin `Default`), *Groups* (`bastion`, `wazuh`, `ipa`, `grp-adm-infra`, `grp-op-soc`) y *Settings > Authentication* (expiración de 8 horas, grupos permitidos).

> *Qué mostrar:* la pantalla de login de NetBird con el único botón «Keycloak» (sin correo y contraseña), y la pantalla de Keycloak pidiendo usuario, contraseña y luego el código TOTP.

#### 6.1.4 Los servidores se unen a la VPN (rol `netbird_agente`)

`bastion01`, `wazuh01` e `ipa01` instalan el cliente de NetBird desde el repositorio oficial (la clave del repositorio se verifica por huella) y se unen **automaticamente**, con la clave de configuración que generó el paso anterior (la lee de un archivo de solo `root` en `nb01`, así que no hay nada que copiar a mano). Quedan en su grupo (`bastion`, `wazuh`, `ipa`) y reciben una dirección de la red superpuesta `100.64.0.0/10`.

- Los servidores de otras zonas llegan a `nb01` **por la red de gestión**: el nombre `vpn.lab.cdg.uy` se resuelve a la dirección de gestión de `nb01` con una línea en `/etc/hosts` (`netbird_agente_ip_servidor`).
- En `ipa01` el agente **no toca el DNS** del servidor (`netbird_agente_deshabilitar_dns`): `ipa01` es el DNS interno de la maqueta y no puede cambiar su resolución por la de la VPN.
- **2 capas de control.** Además de la política de NetBird, el firewall local de cada servidor solo acepta esos puertos desde `100.64.0.0/10` (sección 4.3). La política decide **quién** llega; el firewall asegura que **nadie llegue por otro camino**, por ejemplo por la red de gestión.

> *Qué mostrar:* en el panel de NetBird, *Peers*: `bastion01`, `wazuh01`, `ipa01` (con su grupo y su dirección `100.x.x.x`) y el equipo de una persona; y `netbird status` en un servidor.

#### 6.1.5 Conexión de una persona (desde WSL)

1. **Confiar en la CA de FreeIPA en el almacén de la máquina** (`Cert:\LocalMachine\Root`; el servicio de NetBird corre como el sistema y no usa el almacén del usuario). La CA se baja directo de `ipa01` y se importa.
2. En el archivo `hosts` de Windows, apuntar `vpn.lab.cdg.uy` a la dirección de `nb01` y `sso.lab.cdg.uy` a la de `kc01`.
3. Conectar: `netbird up --management-url https://vpn.lab.cdg.uy`. Se abre el navegador → **Keycloak** → usuario y contraseña de FreeIPA → **código TOTP**. El equipo aparece en *Peers*.
4. A partir de ahí la persona ve **solo** los servidores que su política le permite (siguiente sección).

### 6.2 Bastión: JumpServer (`bastion01`)

JumpServer (edición gratuita) es el punto único de entrada a las máquinas; la persona no llega por SSH directo, entran al bastión y desde ahí a cada servidor, con permisos por rol y todo registrado.

#### 6.2.1 Instalación (rol `jumpserver`, playbook 09, sobre Docker)

- **Instalador oficial** `v4.10.19`, con **checksum SHA-256 fijado** en el inventario; el rol se detiene si no coincide.
- **Nombre y HTTPS.** `https://bastion.lab.cdg.uy`. El instalador deja un certificado autofirmado de relleno (`CN=localhost`); el rol lo **descarta** y pide uno a la CA de FreeIPA por `certmonger` (registra antes el servicio, el alias DNS y el *principal* en FreeIPA); espera a que el emisor sea la CA de FreeIPA y recarga el servidor web.
- **Puertos publicados**: 443 (web) y 2222 (SSH del bastión), **solo para `100.64.0.0/10`** (la VPN), en el firewall local del servidor (sección 4.3).
- El bastión se une a la VPN (sección 6.1.4).

#### 6.2.2 Integración con FreeIPA

JumpServer inicia sesión por **LDAPS contra FreeIPA** (`ldaps://ipa01.lab.cdg.uy:636`, validando la CA) con la cuenta de servicio `uid=jumpserver,cn=sysaccounts,...` (sección 5.1.6); busca personas en `cn=users,cn=accounts`. El rol prueba el enlace desde dentro del contenedor antes de continuar. No hay usuarios locales de personas en JumpServer, las personas son las de FreeIPA.

#### 6.2.3 Cuentas con las que el bastión entra a las máquinas (rol `cuentas_bastion`)

En **todas** las máquinas se crean 2 cuentas locales de servicio, a las que el bastión se conecta por SSH con clave:

| Cuenta | `sudo` | Para quién |
|---|---|---|
| `jms-admin` | Sí (`NOPASSWD`) | Se la presta a `grp-adm-infra` |
| `jms-operador` | No | Se la presta a `grp-op-soc` |

Cada clave pública se acepta **solo desde `bastion01`** (`from="10.10.10.42"`), sin reenvío de agente, de X11 ni de puertos. La persona nunca ve la clave privada: la guarda JumpServer. Estas cuentas son de servicio, no de persona: quién puede usar cuál, y en qué máquinas, lo decide JumpServer con los permisos de la sección 6.2.4.

#### 6.2.4 Máquinas, grupos y permisos

El rol aprovisiona JumpServer por su API:

- **Plataforma** `Linux` y **árbol de activos** con 2 nodos: `Infraestructura` y `SOC`.
- **Máquinas**: una por cada host del inventario, con SSH en su puerto (7664) y las dos cuentas (`jms-admin`, `jms-operador`). Las de la zona SOC (`wazuh01`, `auto01`, grupo `zona_soc` del inventario) van al nodo `SOC` y todas las demás al nodo `Infraestructura`.
- **Grupos de usuarios** `grp-adm-infra` y `grp-op-soc`, con las personas correspondientes.
- **Permisos:**

| Permiso | Quién | Dónde | Con qué cuenta | Acciones |
|---|---|---|---|---|
| `adm-infra-todo` | `grp-adm-infra` | Nodos `Infraestructura` y `SOC` (las 9 máquinas) | `jms-admin` (con `sudo`) | conectar, subir y bajar archivos, copiar y pegar |
| `op-soc-soc` | `grp-op-soc` | Solo el nodo `SOC` (`wazuh01`, `auto01`) | `jms-operador` (sin `sudo`) | **solo conectar** |

- **Verificación al terminar.** El rol inicia sesión *como cada persona* y cuenta las máquinas que ve: debe dar **9** para `adm.infra` y **2** para `op.soc`. Si no, el playbook falla.
- **Cuenta de emergencia.** `admin` (local de JumpServer) administra el bastión y no se usa en el día a día.

> *Qué mostrar:* dos capturas del *Espacio de trabajo* de JumpServer: una entrando como `adm.infra` (nodos `Infraestructura` y `SOC` con las 9 máquinas) y otra como `op.soc` (solo `wazuh01` y `auto01`). Y la pantalla *Autorización* con las 2

> *Qué mostrar:* una sesión abierta a una máquina desde JumpServer (por la web o con `ssh -p 2222 adm.infra@bastion.lab.cdg.uy`) y el registro de la sesión en *Auditoría*.

### 6.3 Qué ve cada rol

Con la VPN conectada:

| | `adm.infra` (`grp-adm-infra`) | `op.soc` (`grp-op-soc`) |
|---|---|---|
| Consola web del bastión (443) | Sí | Sí |
| SSH del bastión (2222) | **Sí** | No |
| Interfaz de Wazuh (SIEM) | **No** | **Sí** |
| Interfaz de FreeIPA | **Sí** | **No** |
| Máquinas en JumpServer | **9** (`Infraestructura` y `SOC`) | **2** (`SOC`) |
| Cuenta en las máquinas | `jms-admin`, con `sudo` | `jms-operador`, sin `sudo` |
| Archivos (subir y bajar) | Sí | No |

**Cómo se hace efectiva la diferencia.** NetBird entrega a cada dispositivo un *mapa de pares* con solo los que sus políticas permiten: lo que no está en el mapa **no tiene ruta ni túnel**. Y cada servidor aplica su propio firewall (sección 4.3). Sin VPN, ninguna de las interfaces responde.

> *Qué mostrar:* con `adm.infra` conectado, `https://ipa01.lab.cdg.uy` abre y `https://wazuh01.lab.cdg.uy` no responde; con `op.soc` conectado, al revés. Una captura de cada caso (o de `curl -k -m 5 https://<ip>` con `netbird status`).

### 6.4 Acceso por SSH de las personas y de la automatización

- **Personas**: Entran por el bastión o por SSH a una máquina, con su cuenta de FreeIPA (sección 5.1.7). `root` no entra.
- **Automatización (Ansible)**: desde WSL (`10.10.10.1`), por clave pública, puerto 7664 (el firewall solo admite esa dirección y el bastión).

---
## 7. Monitoreo, detección y respuesta (Wazuh)

### 7.1 Arquitectura

**Wazuh 4.14, todo en uno en `wazuh01`**: el *manager* (analiza y correlaciona), el *indexador* (guarda los eventos y los hallazgos de vulnerabilidades) y el *dashboard* (la interfaz web). Las demás máquinas llevan un **agente** que envía sus registros al manager:

```
 agentes (8 máquinas) ──1514/tcp (eventos)──►  wazuh01: manager ─► indexador ─► dashboard (443, solo por la VPN)
        └── 1515/tcp (enrolamiento, con contraseña)             │
                                                                ├─► respuestas activas ─► nft-bloquear (en el agente)
                                                                │                       ─► cerrar sesiones en Keycloak y NetBird
                                                                └─► módulo de vulnerabilidades ─► reporte priorizado (sección 8)
```

Qué llega al SIEM desde cada máquina (todo por el agente): el **journal** del sistema (`sshd`, PAM, `sudo`, los descartes de nftables con su prefijo, los eventos de Keycloak), el registro de **auditd** (las claves de MITRE de la sección 4.5), el **inventario de paquetes** (con el que Wazuh calcula vulnerabilidades) y la evaluación de configuración (SCA) que trae el agente. Además, en `ipa01` se lee el registro del KDC de Kerberos (`/var/log/krb5kdc.log`).

### 7.2 Instalación del servidor (rol `wazuh_server`)

1. Descarga el asistente oficial `wazuh-install.sh` de la serie 4.14 con **checksum SHA-256 fijado** en el inventario (el rol se detiene si no coincide).
2. Lo ejecuta en modo todo en uno (`-a`), con `umask 0022` acotado a ese comando (la `027` del hardening dejaría sin lectura archivos que los servicios de Wazuh necesitan). Tarda unos 10 minutos, corre en segundo plano y, si falla, el rol muestra las líneas `ERROR` y `WARNING` del registro del asistente.
3. El asistente imprime al final las **contraseñas que genera** (indexador y API): el rol deja el archivo con ellas
   (`wazuh-install-files.tar`) en modo `0600` y **enmascara las contraseñas** en el registro de la instalación. Quedan en `wazuh01` en vez del repositorio.
4. **Enrolamiento de agentes con contraseña.** Se escribe la contraseña de registro (secreto de Vault) en `authd.pass` y se cambia `use_password` a `yes` en `ossec.conf`: un agente que no conozca la contraseña no se puede registrar. El rol verifica el cambio.
5. **Grupos de agentes**: `linux-comun` (todos) y uno por servicio: `freeipa` (`ipa01`), `keycloak` (`kc01`) y `dns` (`dns01`).
6. Despliega los **decodificadores**, las **reglas** y las **respuestas activas** propias (secciones 7.4 y 7.5) y los **valida con `wazuh-analysisd -t` antes de reiniciar el manager**. Si la validación falla, se restaura el archivo anterior y el manager no se reinicia.
7. Al final verifica que los servicios estén activos y escuchando (1514 y 1515), que el indexador esté sano, que la API entregue un token y que el dashboard responda.

> *Qué mostrar:* en el dashboard, *Agents* con los 8 agentes *Active* (y sus grupos); o `/var/ossec/bin/agent_control -l` en `wazuh01`.

### 7.3 Agentes (rol `wazuh_agent`)

- Se instalan desde el repositorio oficial de Wazuh (la clave se verifica por **checksum**) y con la **misma versión que el manager** (el rol la consulta en `wazuh01`).
- Se enrolan con `agent-auth` contra `wazuh01` por la **red de gestión**, con la contraseña de registro y sus grupos.
- El grupo `freeipa` recibe una **configuración centralizada** del manager que agrega la lectura de `/var/log/krb5kdc.log`: el agente de `ipa01` envía los eventos de Kerberos sin tocar su configuración local.
- Los eventos de Keycloak (`org.keycloak.events`, listener `jboss-logging`) salen por el *journal* de `kc01` y los lee el agente por defecto.

### 7.4 Decodificadores y reglas propias

Wazuh trae reglas genéricas; para **Keycloak** y **Kerberos** no trae decodificadores, así que se escribieron: `cdg-keycloak` (separa tipo de evento, cliente, usuario, origen y error) y `cdg-krb5kdc` (resultado del KDC, usuario y origen). Las reglas propias usan los IDs desde 100100 y se generan desde la plantilla `cdg_rules.xml.j2` (con `template`, no `copy`, para que las variables —franja horaria, umbrales— se reemplacen). Los umbrales son variables (`wazuh_*`) en `roles/wazuh_server/defaults/main.yml`.

| ID | Nivel | Qué detecta |
|---|---|---|
| 100100 | 0 | Base: cualquier evento de Keycloak |
| 100101 | 3 | Keycloak: inicio de sesión exitoso |
| 100102 | 5 | Keycloak: fallo de inicio de sesión |
| 100103 | 7 | Keycloak: **cambio o baja del segundo factor** (`UPDATE_TOTP`, `REMOVE_TOTP`) |
| 100200 | 0 | Base: solicitud de ticket de Kerberos |
| 100201 | 3 | Kerberos: ticket inicial emitido |
| 100204 | 0 | Silencia el ruido de las cuentas de máquina (`host/...`), que renuevan tickets todo el tiempo |
| 100202 | 5 | Kerberos: fallo de preautenticación (contraseña incorrecta) |
| 100203 | 8 | Kerberos: **cuenta bloqueada** (`CLIENT_LOCKED_OUT`) |
| 100300 | 3 | nftables: paquete descartado por el firewall local (prefijo `nft-`), con origen, destino y puerto |
| **100400** | **10** | **Caso de uso 1**: ataque de credenciales entre servicios (ver abajo) |
| **100410** | **9** | **Caso de uso 2**: ingreso de una cuenta administrativa en la franja prohibida |
| 100411 | 9 | Igual, pero en fin de semana (opcional: `wazuh_horario_fin_de_semana`) |
| **100420** | **10** | Fuerza bruta contra Keycloak: dispara el **bloqueo automático** |
| 100430 | 7 | `sudo` **exitoso**: quién, en qué máquina, como quién y qué comando |
| 100431 | 9 | `sudo` con **contraseña incorrecta** |
| 100432 | 10 | `sudo` **no autorizado** (`NOT in sudoers` o comando no permitido) |
| 100433 | 3 | `sudo` de la cuenta de automatización (`vagrant`/Ansible), a nivel bajo para que no tape lo que hacen las personas |
| 100440 y 100441 | 3 | (Opcional, `wazuh_bastion_cuentas`) ingreso por el bastión: dice con qué cuenta (`jms-admin` o `jms-operador`) y, por tanto, con qué rol, entró a cada máquina |

Las 4 reglas de `sudo` son **mutuamente excluyentes** a propósito, ya que Wazuh no garantiza el orden entre reglas hermanas, por lo que ninguna línea de `sudo` puede coincidir con 2 de ellas.

> *Qué mostrar:* en el dashboard, *Management > Rules*, filtrando por el archivo `cdg_rules.xml` (o buscando `100400`), y `/var/ossec/bin/wazuh-analysisd -t` sin errores.

### 7.5 Casos de uso y respuestas activas

#### Caso de uso 1 — Ataque de credenciales entre servicios (regla 100400, nivel 10)

Una persona que prueba contraseñas contra la maqueta rara vez lo hace en un solo servicio. La regla **suma los fallos de autenticación de `sshd` (en cualquier máquina), Keycloak y el KDC de Kerberos** que vienen de **la misma dirección de origen**: 5 o más en menos de 2 minutos (`wazuh_fb_cruzada_intentos` y `wazuh_fb_cruzada_ventana`). La correlación de Wazuh es global, así que un atacante que va probando una máquina tras otra no se reparte entre contadores. Técnica de MITRE ATT&CK: **T1110** (fuerza bruta).

#### Caso de uso 2 — Cuenta administrativa en horario prohibido (regla 100410, nivel 9)

Detecta el ingreso **exitoso** de una cuenta administrativa (`adm.infra`, `santiago.cardozo`, `claudio.lorenzo`) entre las **00:00 y las 07:00** (hora de `wazuh01`), tanto en Keycloak (la VPN) como por Kerberos y por SSH, porque el usuario viene en el mismo campo en las 3 fuentes. Franja, cuentas y fin de semana son variables (`wazuh_horario_*`). Técnica: **T1078** (cuentas válidas).

#### Respuestas activas (propias, con scripts nuestros)

| Respuesta | Cuándo se dispara | Dónde corre | Qué hace |
|---|---|---|---|
| **`nft-bloquear`** | Regla **100420** (5 fallos de login en Keycloak desde la misma IP en 2 min) | En el agente donde ocurrió (`kc01`) | Agrega la IP atacante a un *set* de nftables con **expiración** (600 s) en una tabla propia, `cdg_bloqueo`, con prioridad menor que la del firewall del host. El propio kernel la quita al vencer el tiempo. **Nunca bloquea** estas direcciones: la estación del administrador (`10.10.10.1`), el bastión (`10.10.10.42`), el router (`10.10.10.254`), la red de la VPN (`100.64.0.0/10`, donde están las personas ya autenticadas con TOTP) ni las del propio host |
| **`keycloak-cerrar-sesiones`** | Regla **100410** (ingreso administrativo en horario prohibido) | En `wazuh01` (*server*) | Con una cuenta de servicio de Keycloak que solo puede ver y gestionar usuarios (`wazuh-respuesta`), **cierra todas las sesiones de esa persona**; para volver a entrar debe autenticarse de nuevo con TOTP |
| **`netbird-cerrar-sesiones`** | Regla **100410** | En `wazuh01` (*server*) | Con el token del usuario de servicio `wazuh-ra` de NetBird, **elimina los dispositivos que esa persona registró** al iniciar sesión: tienen que volver a conectarse por Keycloak. (No toca los pares de servidores, que entran por clave de configuración) |

Los scripts validan lo que reciben (usuario con formato válido, duración acotada), registran cada decisión en
`/var/ossec/logs/active-responses.log` y las credenciales que usan están en archivos de solo `root` en `wazuh01`. La declaración de los comandos se agrega a `ossec.conf` y se **valida antes de reiniciar**.

> *Qué mostrar:* la alerta de la regla `100400` en el dashboard (*Threat Hunting > Events*, filtro `rule.id: 100400`), con los eventos de fallo de `sshd`/Keycloak/Kerberos que la originaron y el origen.

> *Qué mostrar:* la alerta `100420`, `cat /var/ossec/logs/active-responses.log` en `kc01` y `sudo nft list set inet cdg_bloqueo bloqueados` con la IP bloqueada y su tiempo restante.

> *Qué mostrar:* la alerta `100410` (ingreso de `adm.infra` en la franja prohibida, con la franja cambiada para la prueba), el registro `active-responses.log` de `wazuh01` con `keycloak-cerrar-sesiones` y `netbird-cerrar-sesiones`, y el dispositivo desaparecido de *Peers* en NetBird.

### 7.6 Acceso al panel de Wazuh con cuentas nominadas (rol `wazuh_ldap`, playbook 13)

El panel no se usa con la cuenta `admin` genérica: el **indexador** valida usuario y contraseña contra **FreeIPA por LDAPS** (cuenta de servicio de solo lectura `uid=wazuh`), de modo que cada persona entra con su cuenta y **queda atribuida en los registros**.

- **Solo entra `grp-op-soc`.** Cualquier otra cuenta de FreeIPA es rechazada. Los miembros reciben un rol propio del indexador, `soc_operador`, con los mismos permisos que `all_access` (ese rol es reservado y no se puede reasignar).
- **Caché de autenticación del indexador: 1 minuto** (el valor por defecto es 60). Con 60, una cuenta deshabilitada en FreeIPA seguiría entrando durante una hora.
- La cuenta interna `admin` **no se toca**: queda como acceso de emergencia.
- **Autoverificación y marcha atrás.** Al terminar, el rol prueba que `op.soc` entra y que `adm.infra` **no** entra (y que sigue entrando `admin`). Si algo falla, restaura el `config.yml` original de seguridad del indexador, porque el indexador no puede quedar sin acceso.
- Solo se llega con la VPN conectada como `op.soc` (sección 6.3).

> *Qué mostrar:* el panel de Wazuh abierto como `op.soc` (el usuario aparece arriba a la derecha) y el rechazo al intentar con `adm.infra`; o la salida de verificación del playbook 13.

---

## 8. Gestión de vulnerabilidades (reporte priorizado, n8n y Ollama)

Se configura un reporte periódico de vulnerabilidades por máquina, **priorizado y accionable**.
Wazuh ya detecta las vulnerabilidades (cruza el inventario de paquetes de cada agente con las bases de CVE), pero una lista de miles de CVE no es accionable. La solución tiene 2 piezas:

| Pieza | Dónde | Qué hace | ¿Uso de IA? |
|---|---|---|---|
| **`vuln-prioridad`** | `wazuh01` | Baja los hallazgos del indexador, los **prioriza con una regla fija** y calcula las acciones por máquina | **No** (regla fija, explicable y reproducible) |
| **n8n + Ollama** | `auto01` | Recibe el resumen, **redacta en español un párrafo** con un modelo local y envía el correo | **Sí**, para redactar |

La clasificación es determinista: un modelo de lenguaje no debe decidir qué es crítico (podría equivocarse o inventar).

### 8.1 Cómo se prioriza

Para cada CVE se consultan 2 fuentes públicas, sin clave:

- **KEV** (catálogo de vulnerabilidades explotadas activamente, de CISA), que además indica si se usa en campañas de **ransomware**.
- **EPSS** (probabilidad de explotación en los próximos 30 días, de FIRST).

Ambas se guardan en caché 24 horas; sin salida a internet se usa la caché (y el reporte lo dice).

| Nivel | Criterio |
|---|---|
| **P1 — Crítica** | El CVE está en **KEV** (explotación activa). Primero los que además se usan en ransomware |
| **P2 — Alta** | EPSS ≥ 10 % |
| **P3 — Media** | EPSS ≥ 1 % **o** CVSS ≥ 7,0 |
| **P4 — Baja** | El resto |

Dentro de cada nivel se ordena por EPSS y por CVSS. El resultado **accionable por máquina** agrupa por paquete y propone el comando (`apt-get install --only-upgrade <paquete>`, `dnf update <paquete>`, o —para el kernel— actualizar, reiniciar y quitar los kernels viejos con el rol `actualizaciones`), ordenado por la prioridad más alta que resuelve cada paquete. Los umbrales son variables del rol (`vuln_umbral_*`).

### 8.2 La herramienta `vuln-prioridad` (rol `vuln_prioridad`, playbook 12)

- **Usuario de solo lectura en el indexador** (`vuln-lector`, rol `vuln_lector`, solo sobre los índices
  `wazuh-states-vulnerabilities-*`): la herramienta no tiene acceso de administración al SIEM.
- Corre como un **usuario de sistema sin privilegios** (`vulnprio`), como servicio de `systemd` de tipo *oneshot* endurecido (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, solo escribe en su directorio de datos).
- **Temporizador semanal** (`vuln-prioridad.timer`): Corre todos los lunes a las 07:00 (`Mon *-*-* 07:00:00`), con demora aleatoria de hasta 5 minutos y `Persistent=true` (si la máquina estaba apagada, lo corre al arrancar). Se conservan los últimos 8 reportes.
- **Salida** (en `/var/lib/vuln-prioridad/reportes/<fecha>/`): `reporte-wazuh.json/.csv` (los hallazgos tal como los entrega Wazuh), `ranking.csv/.json` (todos los CVE ordenados), `resumen.md` (legible) y `resumen-compacto.json` (lo que se manda a n8n).
- **Comandos útiles:** `vuln-prioridad exportar`, `priorizar`, `cve <CVE-ID>` (detalle de uno), `semanal` (todo junto, lo que corre el temporizador), `notificar` y `probar-n8n`.

> *Qué mostrar:* la salida de `sudo -u vulnprio vuln-prioridad priorizar` (tabla con PRIORIDAD, CVE, KEV, EPSS, CVSS, HOSTS) y el bloque de acciones por máquina; o el `resumen.md` generado.

> *Qué mostrar:* `systemctl list-timers vuln-prioridad.timer` y `systemctl cat vuln-prioridad.service` en `wazuh01`.

### 8.3 n8n y Ollama (`auto01`, rol `auto_ia`, playbook 11)

2 contenedores en una **red Docker privada** (`172.31.251.0/24`), con versiones exactas fijadas:

| Contenedor | Versión | Notas de seguridad |
|---|---|---|
| **n8n** | 2.39.8 | La interfaz y los webhooks (5678) se publican **solo hacia la red de gestión** (lo filtra el firewall local). Dueño declarado por variables de entorno con la contraseña como **hash bcrypt**. Nodos que ejecutan comandos deshabilitados (`NODES_EXCLUDE`: `executeCommand` y `ssh`) y acceso a variables de entorno bloqueado dentro de los nodos. Sin telemetría, sin avisos de versión, sin plantillas externas. `cap_drop: ALL` y `no-new-privileges`. Las credenciales que guarda se cifran con una clave de Vault |
| **Ollama** | 0.40.6, modelo `qwen2.5:3b` | **No se publica**: solo n8n lo alcanza, por la red interna. Un modelo cargado a la vez y se descarga de memoria a los 2 minutos de uso. `cap_drop: ALL` y `no-new-privileges`. Modelo local: **ningún dato sale de la maqueta** hacia un servicio de IA externo |

El modelo es chico a propósito (unos 2,4 GB de RAM, en CPU): alcanza para un párrafo semanal.

**El flujo** («Reporte de vulnerabilidades») se carga por la **CLI de n8n** (`import:credentials`, `import:workflow`, `publish:workflow`) con el JSON por la entrada estándar asi ningún secreto pasa por un archivo. No se configura nada a mano en la web.

```
Webhook (POST, con token) ─► Preparar ─► ¿es una prueba? ─ sí ─► Responder
                                │                         └ no ─► Ollama ─► Armar correo ─► ¿enviar? ─► SMTP ─► Responder
                                └─ valida y limpia la entrada        │
                                                                     └─ descarta el resumen de la IA si inventa algo
```

- **Webhook con token.** `vuln-prioridad` envía el resumen a `http://auto01:5678/webhook/vuln-reporte` con la cabecera `X-Token-Vuln` (secreto de Vault, 32 caracteres o más). Sin el token, no responde.
- **Preparar** valida el formato (fecha, CVE con la forma `CVE-AAAA-NNNN`, prioridades `P1`–`P4`) y **limpia** todo texto antes de armar el *prompt*: nada que venga de afuera llega al modelo sin filtrar (evita inyección de instrucciones).
- **Ollama** redacta 2 párrafos cortos en español (máximo 130 palabras): la situación general y qué conviene hacer primero. El *prompt* de sistema le indica usar únicamente los datos entregados, y se usa baja temperatura (0,2) y una semilla fija para que el resultado sea lo más repetible posible.
- **Armar correo** es la **barrera de calidad**: las cifras y las tablas salen siempre de los datos de `vuln-prioridad`; el resumen de la IA se **descarta** si menciona un CVE, un equipo, un paquete o una cifra que no estaban en los datos, si no está en español (o trae caracteres de otro alfabeto) o si tiene un largo irrazonable. Si se descarta, **el correo sale igual**, sin el párrafo, y lo dice. Si Ollama no responde en 5 minutos, ocurre lo mismo.
- **Correo.** SMTP por STARTTLS (`smtp.gmail.com:587`) con una contraseña de aplicación (secreto de Vault); es opcional (`auto_ia_correo_activo`). OPNsense debe permitir el 587 hacia internet desde la zona SOC. El envío directo desde `wazuh01` (`vuln_correo_*`) existe pero es excluyente con el de n8n.

El correo incluye: totales por prioridad, el resumen de la IA (si pasó la revisión), la tabla de **lo más crítico** (los 10 CVE de mayor prioridad) y **una acción por equipo** (el paquete que más pesa en cada uno y el comando para resolverlo).

> *Qué mostrar:* en `auto01`, `docker ps` (n8n y ollama), `docker exec ollama ollama list` (el modelo) y el flujo «Reporte de vulnerabilidades» publicado en la interfaz de n8n (`http://10.10.10.32:5678`).

> *Qué mostrar:* el correo «Vulnerabilidades priorizadas (fecha): N críticas, M altas», con el resumen de la IA, la tabla de lo más crítico y las acciones por máquina.

> *Qué mostrar:* *Executions* en n8n con la ejecución correcta, o el flujo con los nodos en verde.

---

## 9. Problemas enfrentados

Lista de problemas enfrentados y como los solucionamos, o descartamos:

Desarrollar

---

## 11. Conclusiones

Desarrollar

---

## 12. Uso de AI

Desarrollar

---
