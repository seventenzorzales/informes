# INFORME TÉCNICO: IMPLEMENTACIÓN Y VALIDACIÓN DE SEGURIDAD PERIMETRAL

* **Asignatura:** Seguridad en Redes (CI3062) — Unidad 3
* **Evaluación:** Evaluación Sumativa N.° 3 (Ponderación: 35%)
* **Caso de Estudio:** Logística Integral SpA
* **Docente:** Rubén Schnettler
* **Institución:** INACAP Sede Valparaíso — Ingeniería en Ciberseguridad
* **Integrante:** Oscar Ignacio Muñoz Carvajal
* **Fecha de Entrega:** 03 de diciembre de 2026

<div style="page-break-after: always;"></div>

## 1. Arquitectura de Seguridad Perimetral (Criterio 3.1.1)

### 1.1 Identificación de Zonas y Segmentos de Red (`3.1.1.G.1`)

La infraestructura de **Logística Integral SpA** se estructura bajo un modelo de defensa en profundidad que segmenta los dominios de confianza mediante zonas de seguridad en el firewall perimetral (`FW-LOG`) y redes virtuales de área local (`VLAN`) en la red interna (`R-LOG` y `SW-LOG`):

* **Zona Externa / Internet (`OUTSIDE` — Nivel de seguridad 0):** Comprende la red WAN del proveedor (`200.45.12.8/29` y `190.30.8.0/29`), los clientes externos no confiables (`PC-EXT` en `203.0.113.10/24`), la sede remota (`10.20.0.0/24`) y el segmento de tránsito/borde entre el router de frontera y el firewall (`172.16.0.0/30`). Se clasifica como territorio no confiable sin confianza implícita.
* **Zona Desmilitarizada (`DMZ` — Nivel de seguridad 50):** Subred aislada (`192.168.50.0/24`) conectada a la interfaz `GigabitEthernet1/3` de `FW-LOG`. Aloja los servicios públicos expuestos a Internet (`SRV-WEB`), impidiendo que un eventual compromiso del servidor web permita el desplazamiento lateral hacia la red corporativa interna.
* **Zona Interna y Red Operacional (`INSIDE` — Nivel de seguridad 100):** Subred de tránsito `192.168.1.0/30` hacia el router interno `R-LOG`, donde se segmentan cuatro dominios funcionales mediante enlace troncal IEEE 802.1Q (`GigabitEthernet0/1` de `SW-LOG`):
  * **Red Operacional (`VLAN 10` — `192.168.10.0/24`):** Segmento crítico de operación logística donde residen las estaciones de operadores (`PC-OPER`) y el sistema de gestión de bodegas (`SRV-WMS`).
  * **Red de Monitoreo y Seguridad (`VLAN 30` — `192.168.30.0/24`):** Segmento dedicado a la recolección centralizada de eventos, sincronización horaria y respaldos de configuración (`SRV-SIEM`).
  * **Red de Invitados (`VLAN 60` — `192.168.60.0/24`):** Segmento de acceso restringido (`PC-INV`) con salida exclusiva hacia Internet y aislamiento total frente a cualquier subred corporativa (`192.168.0.0/16`).
  * **Red de Administración TI (`VLAN 99` — `192.168.99.0/24`):** Plano de gestión fuera de banda (*out-of-band*) reservado para el equipo de infraestructura (`PC-ADMIN` e interfaz virtual `Vlan99` de `SW-LOG`).

### 1.2 Registro de Activos Críticos (`3.1.1.G.2`)

A continuación se registran los activos críticos de la organización, su ubicación lógica, direccionamiento IP, servicio asociado y relación con los segmentos identificados:

| Activo Crítico | Dispositivo / Host | Segmento / Zona | Dirección IP / Máscara | Servicio Asociado | Relación con Segmentos Identificados |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Sistema de Gestión de Bodegas (WMS)** | `SRV-WMS` | `INSIDE` / `VLAN 10` (Operaciones) | `192.168.10.30/24` | Aplicación Web Interna (`HTTP TCP/80`) | Consumido localmente por `PC-OPER` (`VLAN 10`) y remotamente por `PC-SUC` (`10.20.0.0/24`) exclusivamente a través del túnel VPN IPsec y reglas de `OUTSIDE_IN`. |
| **Portal Web Corporativo Público** | `SRV-WEB` | `DMZ` (Nivel 50) | `192.168.50.10/24` (NAT público `200.45.12.11`) | Servidor Web Seguro (`HTTPS TCP/443`) y cliente Syslog (`UDP/514`) | Publicado hacia `OUTSIDE` mediante NAT estático en `R-BORDE`; solo recibe peticiones `TCP/443` y envía trazas al SIEM en `VLAN 30`. |
| **Servidor SIEM, NTP y Respaldos** | `SRV-SIEM` | `INSIDE` / `VLAN 30` (Monitoreo) | `192.168.30.10/24` | `Syslog (UDP/514)`, `NTP (UDP/123)`, `TFTP (UDP/69)` | Recibe eventos con estampa de tiempo sincronizada y respaldos de configuración desde `R-BORDE`, `R-LOG` y `FW-LOG`; inaccesible desde `VLAN 60` e Internet. |
| **Firewall Perimetral Corporativo** | `FW-LOG` (Cisco ASA 5506-X) | Frontera `OUTSIDE` / `INSIDE` / `DMZ` | `172.16.0.2/30`, `192.168.1.2/30`, `192.168.50.1/24` | Filtrado *Stateful*, Inspección de Protocolos y Control de Zonas | Actúa como punto único de interconexión y aplicación de políticas entre Internet, la DMZ y la red interna de casa matriz. |
| **Router de Borde y Concentrador VPN** | `R-BORDE` (Cisco 2911) | Frontera WAN / `OUTSIDE` | `200.45.12.10/29` y `172.16.0.1/30` | Traducción `NAT/PAT` y Túnel `VPN IPsec Site-to-Site` | Gestiona el direccionamiento público hacia el ISP, publica `SRV-WEB` y cifra el tráfico entre casa matriz y la sucursal (`R-SUC`). |
| **Router Interno y Sensor IPS** | `R-LOG` (Cisco 2911) | Frontera `INSIDE` / `VLANs 10, 30, 60, 99` | `192.168.1.1/30` y Gateways `.1` por VLAN | Enrutamiento Inter-VLAN, `IPS-LOG` y ACL `INVITADOS` | Inspecciona en línea el tráfico entrante desde el firewall, bloquea reconocimientos ICMP y aísla la red de invitados. |

### 1.3 Importancia de la Seguridad Perimetral (`3.1.1.G.3`)

La seguridad perimetral constituye la primera línea de defensa arquitectónica de **Logística Integral SpA**, articulándose sobre tres pilares operativos fundamentales:

1. **Protección de Activos Críticos:** Al ubicar `SRV-WEB` en una `DMZ` independiente (`nivel 50`) y resguardar `SRV-WMS` (`VLAN 10`) y `SRV-SIEM` (`VLAN 30`) detrás del firewall `FW-LOG` (`nivel 100`), se elimina la exposición directa de los servidores internos frente a Internet. Incluso ante un compromiso del portal web público, las políticas restrictivas en `DMZ_IN` impiden cualquier conexión saliente hacia la red operacional o de administración.
2. **Control Granular del Tráfico:** La combinación de filtrado *stateful* en `FW-LOG`, prevención de intrusiones en línea (`IPS-LOG`) en `R-LOG` y listas de control de acceso extendidas (`INVITADOS`) garantiza que cada flujo responda al principio de mínimo privilegio: los usuarios externos solo consumen `HTTPS`, la sucursal accede únicamente al servicio `HTTP` del WMS sobre un canal cifrado, y los invitados navegan sin visibilidad sobre la red interna.
3. **Continuidad Operacional del Negocio:** El cifrado IPsec (`AES-256` / `SHA`) entre `R-BORDE` y `R-SUC` protege la confidencialidad e integridad de las transacciones logísticas entre sedes, mientras que el bloqueo preventivo de tráfico de reconocimiento (`ICMP` hacia `SRV-WMS` mediante la firma IPS `2004:0`) y la disponibilidad de respaldos centralizados (`TFTP`) y auditoría horaria (`NTP` + `Syslog`) reducen el tiempo medio de detección y recuperación ante incidentes.

### 1.4 Esquema de Arquitectura y Puntos de Control Perimetral (`3.1.1.G.4`)

Sobre la arquitectura zonificada se despliegan **cuatro puntos de control perimetral** estratégicos:

* **Punto de Control 1 — Túnel VPN IPsec Site-to-Site (`R-BORDE` `Gig0/0`** $\leftrightarrow$ **`R-SUC` `Gig0/0`):** Protege el flujo de datos operacionales entre la subred remota de sucursal (`10.20.0.0/24`) y la red operacional de casa matriz (`192.168.10.0/24`) al atravesar la red pública del ISP (`R-ISP`), asegurando confidencialidad, integridad y autenticación mutua.
* **Punto de Control 2 — NAT Estático y PAT Overload (`R-BORDE` `Gig0/0` y `Gig0/1`):** Traduce la IP pública `200.45.12.11` hacia la IP privada de `SRV-WEB` (`192.168.50.10`) ocultando la estructura interna, y enmascara mediante PAT las conexiones salientes de los segmentos internos (`192.168.0.0/16`), excluyendo explícitamente el tráfico destinado al túnel VPN (`ACL 100`).
* **Punto de Control 3 — Firewall Perimetral `FW-LOG` (`Gig1/1 OUTSIDE`, `Gig1/3 DMZ`, `Gig1/2 INSIDE`):** Controla el paso entre zonas mediante niveles de seguridad (`0`, `50`, `100`), inspección dinámica de estado (`global_policy`) y las ACLs `OUTSIDE_IN` y `DMZ_IN`, protegiendo `SRV-WEB`, `SRV-WMS` y `SRV-SIEM` contra accesos no autorizados.
* **Punto de Control 4 — Sensor IPS `IPS-LOG` y ACL `INVITADOS` (`R-LOG` `Gig0/0` y `Gig0/1.60`):** Inspecciona el tráfico entrante en `Gig0/0` para bloquear en línea ataques o escaneos ICMP (`firma 2004:0`) dirigidos a `SRV-WMS`, y aplica filtrado en `Gig0/1.60` para impedir que los dispositivos de `VLAN 60` (`PC-INV`) alcancen cualquier red corporativa interna.

![Figura 1: Topología Zonificada y Puntos de Control](01_topologia.png)
* **Figura 1 (`01_topologia.png`):** Demuestra la topología completa zonificada con convergencia física y lógica en todos los enlaces y la delimitación clara de dominios y puntos de control perimetral, respaldando los indicadores **`3.1.1.G.1`** y **`3.1.1.G.4`**.

<div style="page-break-after: always;"></div>

## 2. Funcionalidades de Firewall, IPS y VPN (Criterio 3.1.2)

### 2.1 Matriz de Funcionalidades y Puntos de Conexión (`3.1.2.G.5`)

| Tecnología de Seguridad | Dispositivo Asignado | Interfaz / Punto de Conexión | Segmentos Involucrados | Política / Instancia Aplicada |
| :--- | :--- | :--- | :--- | :--- |
| **Firewall Perimetral (ASA)** | `FW-LOG` | `Gig1/1` (`OUTSIDE`), `Gig1/2` (`INSIDE`), `Gig1/3` (`DMZ`) | WAN tránsito (`172.16.0.0/30`), DMZ (`192.168.50.0/24`) y LAN interna (`192.168.0.0/16`) | `OUTSIDE_IN` (in), `DMZ_IN` (in) y `global_policy` |
| **Sistema de Prevención de Intrusiones (IPS)** | `R-LOG` | `GigabitEthernet0/0` (dirección `in`) | Enlace desde `FW-LOG` (`192.168.1.0/30`) hacia `VLANs 10, 30, 60, 99` | `ip ips IPS-LOG in` (`ios_ips basic`, firma `2004:0`) |
| **Red Privada Virtual (VPN IPsec)** | `R-BORDE` $\leftrightarrow$ `R-SUC` | `GigabitEthernet0/0` en ambos routers | Red operacional matriz (`192.168.10.0/24`) $\leftrightarrow$ Red sucursal (`10.20.0.0/24`) | `crypto map MAPA-VPN` (ISAKMP Policy 10 + `TS-SUC` + `ACL 110`) |

### 2.2 Función Básica de Firewall, IPS y VPN (`3.1.2.G.6`)

* **Firewall Perimetral (`FW-LOG`):** Ejecuta el control de acceso entre zonas de distinto nivel de confianza (`OUTSIDE=0`, `DMZ=50`, `INSIDE=100`). Bloquea por defecto todo tráfico entrante desde redes no confiables (`deny ip any any`), permitiendo únicamente peticiones `HTTPS (TCP/443)` hacia `SRV-WEB`, tráfico operacional `HTTP (TCP/80)` proveniente de la sucursal hacia `SRV-WMS`, y flujos administrativos (`Syslog`, `TFTP`, `NTP`) desde `R-BORDE` hacia `SRV-SIEM`, mitigando accesos no autorizados y movimientos laterales desde la DMZ.
* **Sensor IPS (`R-LOG`):** Monitorea el tráfico de red que atraviesa el enlace troncal interno (`Gig0/0`) comparando los paquetes contra firmas de comportamiento malicioso o anómalo. Controla amenazas de reconocimiento activo y sondeo de red (como barridos `ICMP Echo Request`) dirigidos hacia los servidores internos, descartando el paquete antes de que alcance la `VLAN 10`.
* **Túnel VPN IPsec Site-to-Site (`R-BORDE`** $\leftrightarrow$ **`R-SUC`):** Establece un canal lógico cifrado sobre la infraestructura pública de Internet para interconectar de forma segura la sucursal remota (`10.20.0.0/24`) con la red operacional de casa matriz (`192.168.10.0/24`). Controla el riesgo de interceptación (*sniffing*), manipulación de datos en tránsito (*man-in-the-middle*) y suplantación de origen en las comunicaciones remotas.

### 2.3 Función Avanzada de Firewall, IPS y VPN (`3.1.2.G.7`)

* **Función Avanzada en Firewall (`FW-LOG`):** Implementa **inspección profunda de estado (*Stateful Packet Inspection*)** mediante `class-map inspection_default` y `policy-map global_policy` (incorporando `inspect icmp`, `inspect dns`, `inspect ftp` e `inspect tftp`). A diferencia de un filtro estático sin estado, el motor *stateful* rastrea dinámicamente las sesiones originadas desde zonas de mayor seguridad (`INSIDE`) hacia zonas de menor seguridad (`OUTSIDE`), habilitando automáticamente el retorno de paquetes de respuesta (como los `Echo Reply` de `PC-OPER` hacia `172.16.0.1`) sin abrir reglas estáticas permanentes en la interfaz externa.
* **Función Avanzada en IPS (`R-LOG`):** Opera en **modo preventivo en línea (*Inline Prevention Mode*)** apoyado en la categoría `ios_ips basic` almacenada en memoria flash (`flash:ipsdir`). Para la firma `2004:0` (*ICMP Echo Request*), el motor ejecuta simultáneamente dos acciones avanzadas: `deny-packet-inline` (descarte inmediato en tiempo real del datagrama infractor sin degradar el tráfico legítimo `TCP/80` hacia el mismo destino) y `produce-alert` (generación de alertas estructuradas `%IPS-4-SIGNATURE` enviadas por Syslog al servidor `SRV-SIEM`).
* **Función Avanzada en VPN (`R-BORDE` y `R-SUC`):** Implementa una arquitectura criptográfica de doble fase bajo el estándar **IPsec en modo túnel**. En **Fase 1 (ISAKMP/IKE)** negocia un canal de gestión seguro utilizando cifrado simétrico `AES-256`, integridad `SHA-1`, intercambio de claves `Diffie-Hellman Grupo 5` y autenticación mutua mediante clave precompartida (`Vpn.Suc.2026`). En **Fase 2 (IPsec)** encapsula el paquete IP original completo bajo el protocolo **ESP (*Encapsulating Security Payload*)** con `esp-aes 256` y `esp-sha-hmac`, restringiendo el cifrado selectivo (*crypto ACL 110*) exclusivamente al tráfico entre `192.168.10.0/24` y `10.20.0.0/24`.

### 2.4 Registro de Ajustes Respecto de la Configuración Formativa (`3.1.2.G.8`)

Durante la transición desde la topología base formativa hacia el entorno endurecido de la evaluación sumativa, se diagnosticaron y corrigieron las siguientes brechas técnicas:

| Componente / Equipo | Problema Detectado en Config. Formativa | Ajuste Técnico Implementado en Sumativa | Impacto en Seguridad y Operación |
| :--- | :--- | :--- | :--- |
| **`FW-LOG` (`DMZ_IN`)** | La ACL `DMZ_IN` bloqueaba el retorno de sesiones establecidas desde la DMZ, provocando *Request Timeout* al acceder a `SRV-WEB` desde `PC-EXT`. | Se incorporó `permit tcp host 192.168.50.10 eq 443 any` y `permit udp host 192.168.50.10 host 192.168.30.10 eq 514` antes del `deny ip any any` explícito en `DMZ_IN`. | Permite la respuesta HTTPS del portal público y el envío de logs al SIEM, manteniendo bloqueada cualquier conexión iniciada desde la DMZ hacia la LAN. |
| **`FW-LOG` (`OUTSIDE_IN` y `global_policy`)** | Ausencia de inspección `ICMP` en `global_policy` y falta de permisos granulares para el tráfico VPN de la sucursal y gestión hacia `SRV-SIEM`. | Se activó `inspect icmp` en `global_policy` y se definieron las 6 reglas específicas en `OUTSIDE_IN` (`443` a DMZ, `80/ICMP` de `10.20.0.0/24` a `192.168.10.30`, y `514/69/123` de `172.16.0.1` a `192.168.30.10`). | Garantiza trazabilidad *stateful* del ICMP interno y habilita el flujo controlado de servicios VPN y monitoreo sin exponer otras subredes. |
| **`R-BORDE` (`NAT / PAT`)** | La regla `PAT overload` traducía todo el tráfico `192.168.0.0/16` antes de evaluar la VPN, impidiendo que los paquetes hacia `10.20.0.0/24` coincidieran con el `crypto map`. | Se antepuso `access-list 100 deny ip 192.168.10.0 0.0.0.255 10.20.0.0 0.0.0.255` antes de `permit ip 192.168.0.0 0.0.255.255 any` y se configuró NAT estático `192.168.50.10` $\leftrightarrow$ `200.45.12.11`. | Evita el traslape NAT-VPN (*NAT exemption*), permitiendo que el túnel IPsec encapsule el tráfico de sucursal mientras mantiene salida a Internet para el resto de la red. |
| **`R-BORDE` y `R-SUC` (`Túnel VPN`)** | El túnel IPsec no negociaba Fase 2 (`No SAs found`) debido a inconsistencias en la aplicación del `crypto map` y resolución DNS accidental en consola. | Se deshabilitó `ip domain-lookup`, se aplicó `crypto map MAPA-VPN` en `GigabitEthernet0/0` de ambos routers y se alinearon simétricamente `Policy 10`, `TS-SUC` y `ACL 110`. | Establece el túnel en estado `QM_IDLE` (`ACTIVE`) únicamente entre `192.168.10.0/24` y `10.20.0.0/24`, dejando fuera la `VLAN 99`. |
| **`R-LOG` (`IPS` y `ACL INVITADOS`)** | El tráfico ICMP de diagnóstico cruzaba libremente hacia `SRV-WMS` y `VLAN 60` (`Invitados`) tenía conectividad sin restricciones hacia los servidores internos. | Se inicializó `flash:ipsdir`, se activó `IPS-LOG` (`firma 2004:0` con `deny-packet-inline` y `produce-alert`) en `Gig0/0 in` y se aplicó `INVITADOS` en `Gig0/1.60 in` bloqueando `192.168.0.0/16`. | Detiene reconocimientos ICMP hacia `SRV-WMS` sin afectar el servicio web HTTP y aísla completamente a los invitados de la infraestructura interna. |
| **`SW-LOG` (`Hardening L2`)** | El enlace troncal transportaba todas las VLAN por defecto y `VLAN 1` permanecía activa. | Se restringió el troncal `Gig0/1` con `switchport trunk allowed vlan 10,30,60,99`, se deshabilitó `interface Vlan1` (`shutdown`) y se movió la gestión a `Vlan99` (`192.168.99.2`). | Mitiga ataques de salto de VLAN (*VLAN hopping*) y asegura la administración del switch dentro del plano `VLAN 99`. |

<div style="page-break-after: always;"></div>

## 3. Configuraciones y Validación en Laboratorio (Criterio 3.1.3)

### 3.1 Zonas, Interfaces y Enrutamiento del Firewall `FW-LOG` (`3.1.3.G.9`)

Se configuraron las tres interfaces activas del Cisco ASA 5506-X asignando sus nombres lógicos (`nameif`), niveles de seguridad jerárquicos, direccionamiento IP y rutas estáticas hacia Internet (`172.16.0.1`) y las subredes internas (`192.168.1.1`), manteniendo en estado administrativo `shutdown` los puertos físicos no utilizados:

```text
interface GigabitEthernet1/1
 nameif OUTSIDE
 security-level 0
 ip address 172.16.0.2 255.255.255.252
interface GigabitEthernet1/2
 nameif INSIDE
 security-level 100
 ip address 192.168.1.2 255.255.255.252
interface GigabitEthernet1/3
 nameif DMZ
 security-level 50
 ip address 192.168.50.1 255.255.255.0
route OUTSIDE 0.0.0.0 0.0.0.0 172.16.0.1 1
route INSIDE 192.168.10.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.30.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.60.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.99.0 255.255.255.0 192.168.1.1 1
```

![Figura 2a: Interfaces y Rutas en FW-LOG](02-1_fw_zonas_rutas.png)
* **Figura 2a (`02-1_fw_zonas_rutas.png`):** Demuestra que las interfaces `GigabitEthernet1/1`, `1/2` y `1/3` se encuentran operativas (`up/up`) y que la tabla de enrutamiento dirige correctamente el tráfico externo e interno, respaldando el indicador **`3.1.3.G.9`**.

![Figura 2b: Configuración de Zonas en FW-LOG](02-2_fw_zonas_rutas.png)
* **Figura 2b (`02-2_fw_zonas_rutas.png`):** Demuestra la correspondencia exacta entre zonas (`OUTSIDE=0`, `INSIDE=100`, `DMZ=50`), direcciones IP asignadas y el bloqueo administrativo de puertos sin uso, respaldando el indicador **`3.1.3.G.9`**.

### 3.2 Reglas de Firewall, Inspección y NAT/PAT (`3.1.3.G.10`)

En `FW-LOG` se implementaron las listas de acceso extendidas `OUTSIDE_IN` y `DMZ_IN` junto con la política global de inspección (`global_policy`). Simultáneamente, en `R-BORDE` se configuró la traducción estática hacia `SRV-WEB` y la traducción dinámica `PAT` con exclusión del segmento VPN:

```text
! --- Políticas en FW-LOG ---
access-list OUTSIDE_IN extended permit tcp any host 192.168.50.10 eq 443
access-list OUTSIDE_IN extended permit tcp 10.20.0.0 255.255.255.0 host 192.168.10.30 eq www
access-list OUTSIDE_IN extended permit icmp 10.20.0.0 255.255.255.0 host 192.168.10.30
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq 514
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq tftp
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq 123
access-list OUTSIDE_IN extended deny ip any any
access-list DMZ_IN extended permit udp host 192.168.50.10 host 192.168.30.10 eq 514
access-list DMZ_IN extended permit tcp host 192.168.50.10 eq 443 any
access-list DMZ_IN extended deny ip any any
access-group OUTSIDE_IN in interface OUTSIDE
access-group DMZ_IN in interface DMZ

! --- NAT Estático y PAT en R-BORDE ---
ip nat inside source static 192.168.50.10 200.45.12.11
access-list 100 deny ip 192.168.10.0 0.0.0.255 10.20.0.0 0.0.0.255
access-list 100 permit ip 192.168.0.0 0.0.255.255 any
ip nat inside source list 100 interface GigabitEthernet0/0 overload
```

![Figura 3: Traducciones NAT en R-BORDE](06_nat_translations.png)
* **Figura 3 (`06_nat_translations.png`):** Demuestra la traducción NAT estática activa en `R-BORDE` (`Inside global 200.45.12.11` $\leftrightarrow$ `Inside local 192.168.50.10`) que publica el servidor web de la DMZ hacia el exterior, respaldando el indicador **`3.1.3.G.10`**.

### 3.3 Configuración del Túnel VPN IPsec Site-to-Site (`3.1.3.G.11`)

Se configuró el túnel IPsec simétrico entre `R-BORDE` (`200.45.12.10`) y `R-SUC` (`190.30.8.4`) cifrando exclusivamente el tráfico operacional entre la red local de casa matriz (`192.168.10.0/24`) y la red remota de sucursal (`10.20.0.0/24`):

```text
! --- Configuración en R-BORDE (espejo en R-SUC hacia peer 200.45.12.10) ---
crypto isakmp policy 10
 encr aes 256
 hash sha
 authentication pre-share
 group 5
 lifetime 86400
crypto isakmp key Vpn.Suc.2026 address 190.30.8.4
crypto ipsec transform-set TS-SUC esp-aes 256 esp-sha-hmac
access-list 110 permit ip 192.168.10.0 0.0.0.255 10.20.0.0 0.0.0.255
crypto map MAPA-VPN 10 ipsec-isakmp
 set peer 190.30.8.4
 set transform-set TS-SUC
 match address 110
interface GigabitEthernet0/0
 crypto map MAPA-VPN
```

![Figura 4: Estado de Asociaciones de Seguridad VPN en R-BORDE](08_vpn_sa_rborde.png)
* **Figura 4 (`08_vpn_sa_rborde.png`):** Demuestra la asociación de seguridad ISAKMP Fase 1 en estado `QM_IDLE` (`ACTIVE`) y el túnel IPsec Fase 2 encapsulando y desencapsulando paquetes (`#pkts encaps: 4, #pkts decaps: 7, 0 errors`) entre `192.168.10.0/24` y `10.20.0.0/24`, respaldando el indicador **`3.1.3.G.11`**.

### 3.4 Validación de Conectividad, Bloqueos y Control de Tráfico (`3.1.3.G.12`)

Se ejecutaron pruebas positivas (tráfico autorizado) y negativas (tráfico bloqueado por política) desde los distintos segmentos de la topología:

![Figura 5: Prueba ICMP desde PC-OPER](03_fw_icmp_pcoper.png)
* **Figura 5 (`03_fw_icmp_pcoper.png`):** Demuestra conectividad ICMP exitosa (`4/4` paquetes recibidos, `0% loss`) desde `PC-OPER` (`INSIDE`) hacia `172.16.0.1` (`OUTSIDE`) gracias a la inspección *stateful* del firewall, respaldando el indicador **`3.1.3.G.12`**.

![Figura 6: Acceso HTTPS desde PC-EXT a SRV-WEB](04_nat_web_pcext.png)
* **Figura 6 (`04_nat_web_pcext.png`):** Demuestra el acceso web seguro (`https://200.45.12.11`) desde el cliente externo `PC-EXT` hacia el servidor `SRV-WEB` ubicado en la DMZ, respaldando los indicadores **`3.1.3.G.10`** y **`3.1.3.G.12`**.

![Figura 7: Bloqueo de Tráfico Externo hacia SRV-WMS](05_bloqueo_pcext.png)
* **Figura 7 (`05_bloqueo_pcext.png`):** Demuestra el bloqueo efectivo (`100% loss`, *Request timed out*) de todo intento de acceso directo desde `PC-EXT` (`OUTSIDE`) hacia el servidor interno `SRV-WMS` (`192.168.10.30`), respaldando el indicador **`3.1.3.G.12`**.

![Figura 8: Pruebas VPN desde PC-SUC](07_vpn_pruebas_pcsuc.png)
* **Figura 8 (`07_vpn_pruebas_pcsuc.png`):** Demuestra desde `PC-SUC` (`10.20.0.10`) la conectividad cifrada hacia `SRV-WMS` (`192.168.10.30`, `0% loss`) y el bloqueo hacia la red de administración (`192.168.99.20`, `100% loss`), validando el alcance selectivo del túnel VPN bajo los indicadores **`3.1.3.G.11`** y **`3.1.3.G.12`**.

![Figura 9a: Bloqueo ICMP por IPS desde PC-SUC](10-1_ips_bloqueo_pcsuc.png)
* **Figura 9a (`10-1_ips_bloqueo_pcsuc.png`):** Demuestra que, tras activar el sensor IPS en `R-LOG`, el tráfico de reconocimiento ICMP desde `PC-SUC` hacia `192.168.10.30` es descartado en línea (`100% loss`), respaldando los indicadores **`3.1.3.G.12`** y **`3.1.4.G.13`**.

![Figura 9b: Continuidad del Servicio Web WMS desde PC-SUC](10-2_web_pcsuc.png)
* **Figura 9b (`10-2_web_pcsuc.png`):** Demuestra que la aplicación operacional `http://192.168.10.30` (`SRV-WMS`) continúa accesible desde `PC-SUC`, comprobando que el IPS bloquea únicamente el tráfico ICMP anómalo sin afectar el servicio de negocio, respaldando el indicador **`3.1.3.G.12`**.

![Figura 10: Aislamiento de VLAN 60 y Salida a Internet desde PC-INV](11_invitados_pruebas_pcinv.png)
* **Figura 10 (`11_invitados_pruebas_pcinv.png`):** Demuestra desde `PC-INV` (`VLAN 60`) el bloqueo inmediato hacia la red interna (`192.168.30.10` con respuesta *Destination host unreachable* desde `192.168.60.1`) y la conectividad permitida hacia Internet (`203.0.113.10`, `0% loss`), respaldando el indicador **`3.1.3.G.12`**.

<div style="page-break-after: always;"></div>

## 4. Monitoreo, Respaldo y Estado Operativo (Criterio 3.1.4)

### 4.1 Activación de Registros Horarios NTP y Syslog (`3.1.4.G.13`)

Para garantizar trazabilidad forense y correlación cronológica exacta en `SRV-SIEM` (`192.168.30.10`), se configuró la sincronización horaria mediante `NTP` y el envío centralizado de bitácoras con marcas de tiempo de milisegundos (`service timestamps log datetime msec`) en los enrutadores perimetrales e internos:

```text
service timestamps log datetime msec
ntp server 192.168.30.10
logging host 192.168.30.10
logging trap informational
```

![Figura 11a: Estado NTP en R-LOG](09-1_ntp_status.png)
* **Figura 11a (`09-1_ntp_status.png`):** Demuestra que el reloj del sistema en `R-LOG` se encuentra sincronizado (`Clock is synchronized, stratum 2`) contra `192.168.30.10`, respaldando el indicador **`3.1.4.G.13`**.

![Figura 11b: Estado NTP en R-BORDE](09-2_ntp_status.png)
* **Figura 11b (`09-2_ntp_status.png`):** Demuestra la sincronización horaria activa en `R-BORDE` (`stratum 2`, referencia `192.168.30.10`), asegurando consistencia temporal entre los registros perimetrales e internos bajo el indicador **`3.1.4.G.13`**.

![Figura 12: Estado del Motor IPS y Contadores ACL INVITADOS en R-LOG](12_ips_y_acl_rlog.png)
* **Figura 12 (`12_ips_y_acl_rlog.png`):** Demuestra la habilitación de notificación Syslog en `IPS-LOG` (`Event notification through syslog is enabled`, `Total Active Signatures: 1`) junto con los contadores activos de coincidencia en la ACL `INVITADOS` (`4 match(es)` en `deny` y `permit`), respaldando los indicadores **`3.1.4.G.13`** y **`3.1.4.G.16`**.

### 4.2 Monitoreo y Análisis de Eventos Relevantes en SIEM (`3.1.4.G.14`)

A partir de la consola centralizada de `SRV-SIEM`, se auditaron los siguientes eventos registrados con fecha y hora sincronizada:

| N.° | Fecha y Hora (`Time`) | Origen (`Source`) | Destino (`Destination`) | Servicio / Protocolo | Mensaje y Acción Aplicada |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | `12.03.2026 01:38:46.480 AM` | `172.16.0.1` (`R-BORDE`) | `192.168.30.10` (`SRV-SIEM`) | Syslog (`UDP/514`) | `%SYS-5-CONFIG_I: Configured from console by console` — **Registrado y auditado** como cambio de configuración en el router de borde tras cruzar `FW-LOG` (`OUTSIDE_IN`). |
| **2** | `12.03.2026 01:42:07.595 AM` | `192.168.30.1` (`R-LOG`) | `192.168.30.10` (`SRV-SIEM`) | Syslog (`UDP/514`) | `%SYS-5-CONFIG_I: Configured from console by console` — **Registrado y auditado** como evento administrativo de actualización de política en el router interno. |
| **3** | `12.03.2026 01:43:24.820 AM` *(ráfaga hasta `01:44:02.980 AM`)* | `10.20.0.10` (`PC-SUC`, reportado por sensor `192.168.30.1`) | `192.168.10.30` (`SRV-WMS`) | `ICMP Echo Request` (Firma IPS `2004:0`) | `%IPS-4-SIGNATURE: Sig:2004 ...` — **Bloqueado en línea (`deny-packet-inline`) y alertado (`produce-alert`)** por `IPS-LOG` al detectar sondeo ICMP sobre la red operacional. |

![Figura 13: Registros Syslog en SRV-SIEM](13_syslog_siem.png)
* **Figura 13 (`13_syslog_siem.png`):** Demuestra la recepción efectiva de múltiples eventos con estampa horaria sincronizada provenientes tanto de `R-BORDE` (`172.16.0.1`) como de `R-LOG` (`192.168.30.1`), incluyendo alertas activas de bloqueo del IPS (`Sig:2004`), respaldando los indicadores **`3.1.4.G.13`** y **`3.1.4.G.14`**.

### 4.3 Respaldo Verificable de Configuraciones (`3.1.4.G.15`)

Se ejecutaron respaldos de continuidad operacional tanto mediante exportación remota por `TFTP` hacia el servidor `SRV-SIEM` como mediante almacenamiento local en memoria no volátil (`NVRAM` / `Flash`):

* **Dispositivo `R-BORDE`:** Configuración activa exportada vía `copy running-config tftp:` hacia `192.168.30.10` bajo el identificador `R-BORDE_2026-12-03.cfg` (fecha: `03 de diciembre de 2026`), atravesando la regla permitida `UDP/69` en `FW-LOG`.
* **Dispositivo `FW-LOG`:** Configuración perimetral consolidada mediante `write memory` (`2287 bytes`, checksum `5fd44179 053d0a71 6e0841e2 52bb47c3`, fecha: `03 de diciembre de 2026`) y respaldada documentalmente en el **Anexo A**.

![Figura 14: Respaldo TFTP de R-BORDE en SRV-SIEM](16_respaldo_tftp_siem.png)
* **Figura 14 (`16_respaldo_tftp_siem.png`):** Demuestra el servicio TFTP activo en `SRV-SIEM` (`192.168.30.10`) y el almacenamiento exitoso del archivo de respaldo `R-BORDE_2026-12-03.cfg`, respaldando el indicador **`3.1.4.G.15`**.

![Figura 15: Respaldo Local y Running-Config en FW-LOG](17_respaldo_fwlog.png)
* **Figura 15 (`17_respaldo_fwlog.png`):** Demuestra la persistencia de la configuración de seguridad de `FW-LOG` (`[OK]`) junto con su encabezado de versión y parámetros base, respaldando el indicador **`3.1.4.G.15`**.

### 4.4 Verificación de Estado Operativo (`3.1.4.G.16`)

Se auditó el estado final de las interfaces, los contadores de coincidencia (`hitcnt`) de las reglas de acceso y la vigencia de las asociaciones de seguridad criptográficas:

![Figura 16: Estado Operativo y Contadores de ACL en FW-LOG](14_estado_fwlog.png)
* **Figura 16 (`14_estado_fwlog.png`):** Demuestra el estado operativo `up/up` de las zonas `OUTSIDE`, `INSIDE` y `DMZ` en `FW-LOG` y el procesamiento activo de reglas en `OUTSIDE_IN` (`eq www hitcnt=3`, `eq 123 hitcnt=1`), respaldando el indicador **`3.1.4.G.16`**.

![Figura 17: Estado Operativo de Interfaces y VPN en R-BORDE](15_estado_rborde.png)
* **Figura 17 (`15_estado_rborde.png`):** Demuestra la operatividad de las interfaces `GigabitEthernet0/0` (`200.45.12.10`) y `GigabitEthernet0/1` (`172.16.0.1`) en `R-BORDE`, el cierre administrativo de `Gig0/2` y la vigencia activa del túnel VPN (`QM_IDLE`, `ACTIVE`), respaldando el indicador **`3.1.4.G.16`**.

<div style="page-break-after: always;"></div>

## 5. Política de Control de Acceso Perimetral (Criterio 3.1.5)

### 5.1 Definición de Perfiles de Acceso (`3.1.5.G.17`)

Con base en las funciones operativas de **Logística Integral SpA**, se definen cinco perfiles de acceso diferenciados:

1. **Administración TI (`PC-ADMIN` — `VLAN 99`):** Ingenieros y administradores responsables de la configuración, mantenimiento, sincronización horaria y monitoreo de seguridad de routers, switches, firewall y servidores.
2. **Operadores Internos Casa Matriz (`PC-OPER` — `VLAN 10`):** Personal operativo de bodega y logística en sede central que requiere consultar y actualizar inventario en `SRV-WMS` y validar conectividad hacia el perímetro.
3. **Operadores Sucursal Remota (`PC-SUC` — Red `10.20.0.0/24`):** Personal operativo de la sucursal que accede de forma remota al sistema central `SRV-WMS` mediante enlaces WAN protegidos por VPN.
4. **Invitados y Visitantes (`PC-INV` — `VLAN 60`):** Terceros, auditores externos de paso o visitas en sede central que requieren únicamente navegación hacia Internet sin acceso a recursos corporativos.
5. **Usuarios Externos / Clientes Web (`PC-EXT` — Zona `OUTSIDE`):** Clientes, transportistas o público general en Internet que consumen exclusivamente el portal web institucional publicado en la DMZ.

### 5.2 Matriz de Control de Acceso por Perfil (`3.1.5.G.18`)

| Perfil de Acceso | Segmento de Origen | Segmentos Permitidos | Servicios Autorizados | Restricciones y Controles Aplicados |
| :--- | :--- | :--- | :--- | :--- |
| **Administración TI** | `VLAN 99` (`192.168.99.0/24`) | `VLAN 99`, `VLAN 30`, `VLAN 10`, `DMZ` e interfaces de gestión | Gestión de infraestructura (`Vlan99` en `SW-LOG`), consulta de logs en `SRV-SIEM` (`192.168.30.10`) y pruebas administrativas | Segmento excluido de la `crypto ACL 110` (inaccesible desde sucursal remota) y bloqueado para `VLAN 60` e Internet. |
| **Operadores Internos** | `VLAN 10` (`192.168.10.0/24`) | `VLAN 10` (`SRV-WMS`), `DMZ` y salida `OUTSIDE` vía PAT | `HTTP (TCP/80)` hacia `192.168.10.30`, navegación web y `ICMP` diagnosticado por `inspect icmp` | Sin acceso administrativo a planos de control de equipos de red; tráfico saliente enmascarado por `PAT` en `R-BORDE`. |
| **Operadores Sucursal** | Red Sucursal (`10.20.0.0/24`) | Exclusivamente `192.168.10.30` (`SRV-WMS`) vía VPN IPsec | `HTTP (TCP/80)` sobre túnel cifrado `AES-256 / SHA` | Bloqueado hacia `VLAN 30`, `VLAN 60`, `VLAN 99` y `DMZ`; tráfico `ICMP` descartado en línea por `IPS-LOG` (`firma 2004:0`). |
| **Invitados / Visitantes** | `VLAN 60` (`192.168.60.0/24`) | Exclusivamente salida a Internet (`OUTSIDE`) vía PAT | Navegación `HTTP/HTTPS` y `ICMP` hacia redes públicas externas | Bloqueo estricto mediante ACL `INVITADOS` hacia todo el bloque privado `192.168.0.0/16` (`VLANs 10, 30, 50, 99`). |
| **Usuarios Externos** | Internet / `OUTSIDE` (`any`) | Exclusivamente `192.168.50.10` (`SRV-WEB` en `DMZ`) | `HTTPS (TCP/443)` mediante NAT estático `200.45.12.11` | Denegación por defecto (`deny ip any any` en `OUTSIDE_IN`) hacia cualquier otro puerto o segmento interno. |

### 5.3 Aplicación del Principio de Mínimo Privilegio (`3.1.5.G.19`)

El diseño de controles aplica estrictamente el **principio de mínimo privilegio** en cada frontera de red:

* **Hacia Activos Críticos (`SRV-WMS` y `SRV-SIEM`):** Ningún host externo puede iniciar sesiones hacia `192.168.10.30` ni `192.168.30.10`. El acceso remoto al WMS se restringe a un único par origen-destino (`10.20.0.0/24` $\rightarrow$ `192.168.10.30`) y a un único puerto (`TCP/80`), mientras que el servidor SIEM acepta exclusivamente paquetes UDP de `Syslog (514)`, `TFTP (69)` y `NTP (123)` procedentes de las direcciones específicas de los equipos autorizados (`172.16.0.1`, `192.168.30.1` y `192.168.50.10`).
* **En la Zona Desmilitarizada (`DMZ`):** `SRV-WEB` expone únicamente el puerto cifrado `TCP/443` hacia Internet (`OUTSIDE_IN`). A la salida (`DMZ_IN`), se prohíbe al servidor iniciar conexiones hacia la red interna, autorizando únicamente las respuestas de sesiones `TCP/443` ya establecidas y el envío de registros `UDP/514` hacia `SRV-SIEM`.
* **En Redes Internas y de Invitados (`VLAN 60` y `VLAN 99`):** La red de invitados opera bajo aislamiento completo frente al direccionamiento interno (`deny ip 192.168.60.0/24 192.168.0.0/16`), y la red de administración (`VLAN 99`) queda excluida de la matriz de enrutamiento cifrado de la VPN para evitar su exposición desde sedes periféricas.

### 5.4 Documento Formal de Política de Control de Acceso (`3.1.5.G.20`)

* **Código de Documento:** `POL-SEC-PER-2026-01`
* **Ámbito de Aplicación:** Infraestructura perimetral, enlaces WAN/VPN, DMZ y redes segmentadas de **Logística Integral SpA**.
* **Reglas Normativas Obligatorias:**
  1. **Denegación por Defecto:** Todo tráfico que cruce fronteras de seguridad (`OUTSIDE`, `DMZ`, `VLAN 60`) y no coincida con una regla explícitamente autorizada debe ser descartado (`deny ip any any`).
  2. **Cifrado de Tráfico Inter-Sede:** Toda comunicación entre sucursales y casa matriz debe cursar obligatoriamente sobre túneles IPsec con algoritmos aprobados (`AES-256`, `SHA`, `DH Grupo 5`).
  3. **Inspección Activa y Prevención:** Todo flujo entrante hacia la red interna debe ser inspeccionado por el motor *stateful* del firewall (`FW-LOG`) y analizado en línea por el sensor IPS (`R-LOG`).
  4. **Trazabilidad y Respaldo:** Todo dispositivo de borde e interno debe mantener sincronización horaria `NTP`, remitir eventos de configuración y seguridad a `SRV-SIEM` y contar con respaldo vigente de su configuración.
* **Roles y Responsables:**
  * **Administrador de Seguridad Perimetral (Área TI — `VLAN 99`):** Responsable de implementar, auditar y mantener actualizadas las ACLs del firewall, políticas criptográficas VPN y firmas del sensor IPS, además de ejecutar respaldos periódicos por TFTP.
  * **Analista de Monitoreo / SOC (`SRV-SIEM` — `VLAN 30`):** Responsable de revisar diariamente las alertas generadas en el servidor SIEM, correlacionar incidentes de bloqueo IPS y verificar la integridad horaria NTP.
  * **Encargado de Operaciones Logísticas (`VLAN 10` y Sucursal):** Responsable de reportar anomalías de disponibilidad en el servicio WMS y velar por el uso adecuado de las estaciones operacionales.
* **Excepciones Técnicas Documentadas y Justificadas:**
  1. **Excepción de Sincronización NTP y Syslog en `R-SUC`:** El tráfico administrativo generado por `R-SUC` (`190.30.8.4`) hacia `SRV-SIEM` (`192.168.30.10`) queda fuera del túnel VPN porque la política criptográfica (`ACL 110`) restringe el cifrado exclusivamente al segmento operacional `10.20.0.0/24` $\leftrightarrow$ `192.168.10.0/24`. Se mantiene esta restricción para preservar el principio de mínimo privilegio sobre la `VLAN 30` desde la sede remota, documentándose como excepción controlada.
  2. **Regla Explícita de Retorno `TCP/443` en `DMZ_IN` (`FW-LOG`):** Debido al comportamiento de evaluación de ACLs de entrada en interfaces DMZ de Cisco ASA en entorno de simulación, se autoriza explícitamente `permit tcp host 192.168.50.10 eq 443 any` en `DMZ_IN` para garantizar la entrega de respuestas HTTPS hacia clientes externos sin comprometer el bloqueo de conexiones iniciadas desde la DMZ.
* **Evidencia de Validación en Laboratorio:** La eficacia de esta política queda acreditada mediante las pruebas funcionales y de bloqueo documentadas en las **Figuras 1 a 17** (`01_topologia.png` a `17_respaldo_fwlog.png`), verificando tanto la continuidad de los servicios autorizados (`HTTPS` en DMZ, `HTTP` sobre VPN, salida a Internet en `VLAN 60`) como el rechazo efectivo de accesos no permitidos y el registro centralizado de alertas en `SRV-SIEM`.

<div style="page-break-after: always;"></div>

## Anexo A: Configuraciones Completas de Dispositivos

### A.1 Firewall Perimetral `FW-LOG` (Cisco ASA 5506-X)

```text
ASA Version 9.6(1)
!
hostname FW-LOG
enable password FiMe3gZSULzGC.8b encrypted
names
!
interface GigabitEthernet1/1
 nameif OUTSIDE
 security-level 0
 ip address 172.16.0.2 255.255.255.252
!
interface GigabitEthernet1/2
 nameif INSIDE
 security-level 100
 ip address 192.168.1.2 255.255.255.252
!
interface GigabitEthernet1/3
 nameif DMZ
 security-level 50
 ip address 192.168.50.1 255.255.255.0
!
interface GigabitEthernet1/4
 no nameif
 no security-level
 no ip address
 shutdown
!
interface GigabitEthernet1/5
 no nameif
 no security-level
 no ip address
 shutdown
!
interface GigabitEthernet1/6
 no nameif
 no security-level
 no ip address
 shutdown
!
interface GigabitEthernet1/7
 no nameif
 no security-level
 no ip address
 shutdown
!
interface GigabitEthernet1/8
 no nameif
 no security-level
 no ip address
 shutdown
!
interface Management1/1
 management-only
 no nameif
 no security-level
 no ip address
 shutdown
!
route OUTSIDE 0.0.0.0 0.0.0.0 172.16.0.1 1
route INSIDE 192.168.10.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.30.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.60.0 255.255.255.0 192.168.1.1 1
route INSIDE 192.168.99.0 255.255.255.0 192.168.1.1 1
!
access-list OUTSIDE_IN extended permit tcp any host 192.168.50.10 eq 443
access-list OUTSIDE_IN extended permit tcp 10.20.0.0 255.255.255.0 host 192.168.10.30 eq www
access-list OUTSIDE_IN extended permit icmp 10.20.0.0 255.255.255.0 host 192.168.10.30
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq 514
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq tftp
access-list OUTSIDE_IN extended permit udp host 172.16.0.1 host 192.168.30.10 eq 123
access-list OUTSIDE_IN extended deny ip any any
access-list DMZ_IN extended permit udp host 192.168.50.10 host 192.168.30.10 eq 514
access-list DMZ_IN extended permit tcp host 192.168.50.10 eq 443 any
access-list DMZ_IN extended deny ip any any
!
access-group OUTSIDE_IN in interface OUTSIDE
access-group DMZ_IN in interface DMZ
!
class-map inspection_default
 match default-inspection-traffic
!
policy-map type inspect dns preset_dns_map
 parameters
  message-length maximum 512
policy-map global_policy
 class inspection_default
  inspect dns preset_dns_map
  inspect ftp 
  inspect icmp 
  inspect tftp 
!
service-policy global_policy global
!
telnet timeout 5
ssh timeout 5
```

### A.2 Router de Borde y Concentrador VPN `R-BORDE` (Cisco 2911)

```text
version 15.1
service timestamps log datetime msec
no service timestamps debug datetime msec
no service password-encryption
!
hostname R-BORDE
!
no ip cef
no ipv6 cef
!
license udi pid CISCO2911/K9 sn FTX15246F70-
license boot module c2900 technology-package securityk9
!
crypto isakmp policy 10
 encr aes 256
 authentication pre-share
 group 5
!
crypto isakmp key Vpn.Suc.2026 address 190.30.8.4
!
crypto ipsec transform-set TS-SUC esp-aes 256 esp-sha-hmac
!
crypto map MAPA-VPN 10 ipsec-isakmp 
 set peer 190.30.8.4
 set transform-set TS-SUC 
 match address 110
!
no ip domain-lookup
spanning-tree mode pvst
!
interface GigabitEthernet0/0
 ip address 200.45.12.10 255.255.255.248
 ip nat outside
 duplex auto
 speed auto
 crypto map MAPA-VPN
!
interface GigabitEthernet0/1
 ip address 172.16.0.1 255.255.255.252
 ip nat inside
 duplex auto
 speed auto
!
interface GigabitEthernet0/2
 no ip address
 duplex auto
 speed auto
 shutdown
!
interface Vlan1
 no ip address
 shutdown
!
ip nat inside source list 100 interface GigabitEthernet0/0 overload
ip nat inside source static 192.168.50.10 200.45.12.11 
ip classless
ip route 0.0.0.0 0.0.0.0 200.45.12.9 
ip route 192.168.0.0 255.255.0.0 172.16.0.2 
!
ip flow-export version 9
!
access-list 100 deny ip 192.168.10.0 0.0.0.255 10.20.0.0 0.0.0.255
access-list 100 permit ip 192.168.0.0 0.0.255.255 any
access-list 110 permit ip 192.168.10.0 0.0.0.255 10.20.0.0 0.0.0.255
!
logging 192.168.30.10
line con 0
line aux 0
line vty 0 4
 login
!
ntp server 192.168.30.10
!
end
```

### A.3 Router Interno y Sensor IPS `R-LOG` (Cisco 2911)

```text
version 15.1
service timestamps log datetime msec
no service timestamps debug datetime msec
no service password-encryption
!
hostname R-LOG
!
no ip cef
no ipv6 cef
!
license udi pid CISCO2911/K9 sn FTX1524020S-
license boot module c2900 technology-package securityk9
!
spanning-tree mode pvst
!
ip ips config location flash:ipsdir retries 1
ip ips name IPS-LOG
ip ips signature-category
  category all
   retired true
  category ios_ips basic
   retired false
!
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.252
 ip ips IPS-LOG in
 duplex auto
 speed auto
!
interface GigabitEthernet0/1
 no ip address
 duplex auto
 speed auto
!
interface GigabitEthernet0/1.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
!
interface GigabitEthernet0/1.30
 encapsulation dot1Q 30
 ip address 192.168.30.1 255.255.255.0
!
interface GigabitEthernet0/1.60
 encapsulation dot1Q 60
 ip address 192.168.60.1 255.255.255.0
 ip access-group INVITADOS in
!
interface GigabitEthernet0/1.99
 encapsulation dot1Q 99
 ip address 192.168.99.1 255.255.255.0
!
interface GigabitEthernet0/2
 no ip address
 duplex auto
 speed auto
 shutdown
!
interface Vlan1
 no ip address
 shutdown
!
ip classless
ip route 0.0.0.0 0.0.0.0 192.168.1.2 
!
ip flow-export version 9
!
ip access-list extended INVITADOS
 deny ip 192.168.60.0 0.0.0.255 192.168.0.0 0.0.255.255
 permit ip 192.168.60.0 0.0.0.255 any
!
logging 192.168.30.10
line con 0
line aux 0
line vty 0 4
 login
!
ntp server 192.168.30.10
!
end
```

### A.4 Router de Sucursal Remota `R-SUC` (Cisco 1941)

```text
version 15.1
service timestamps log datetime msec
no service timestamps debug datetime msec
no service password-encryption
!
hostname R-SUC
!
ip cef
no ipv6 cef
!
license udi pid CISCO1941/K9 sn FTX1524XMS4-
license boot module c1900 technology-package securityk9
!
crypto isakmp policy 10
 encr aes 256
 authentication pre-share
 group 5
!
crypto isakmp key Vpn.Suc.2026 address 200.45.12.10
!
crypto ipsec transform-set TS-SUC esp-aes 256 esp-sha-hmac
!
crypto map MAPA-VPN 10 ipsec-isakmp 
 set peer 200.45.12.10
 set transform-set TS-SUC 
 match address 110
!
no ip domain-lookup
spanning-tree mode pvst
!
interface GigabitEthernet0/0
 ip address 190.30.8.4 255.255.255.248
 duplex auto
 speed auto
 crypto map MAPA-VPN
!
interface GigabitEthernet0/1
 ip address 10.20.0.1 255.255.255.0
 duplex auto
 speed auto
!
interface Vlan1
 no ip address
 shutdown
!
ip classless
ip route 0.0.0.0 0.0.0.0 190.30.8.1 
!
ip flow-export version 9
!
access-list 110 permit ip 10.20.0.0 0.0.0.255 192.168.10.0 0.0.0.255
!
logging 192.168.30.10
line con 0
line aux 0
line vty 0 4
 login
!
ntp server 192.168.30.10
!
end
```

### A.5 Switch de Acceso Interno `SW-LOG` (Cisco 2960-24TT)

```text
version 15.0
no service timestamps log datetime msec
no service timestamps debug datetime msec
no service password-encryption
!
hostname SW-LOG
!
spanning-tree mode pvst
spanning-tree extend system-id
!
interface FastEthernet0/1
 switchport access vlan 10
 switchport mode access
!
interface FastEthernet0/2
 switchport access vlan 10
 switchport mode access
!
interface FastEthernet0/10
 switchport access vlan 30
 switchport mode access
!
interface FastEthernet0/15
 switchport access vlan 60
 switchport mode access
!
interface FastEthernet0/20
 switchport access vlan 99
 switchport mode access
!
interface GigabitEthernet0/1
 switchport trunk allowed vlan 10,30,60,99
 switchport mode trunk
!
interface Vlan1
 no ip address
 shutdown
!
interface Vlan99
 ip address 192.168.99.2 255.255.255.0
!
ip default-gateway 192.168.99.1
!
line con 0
line vty 0 4
 login
line vty 5 15
 login
!
end
```