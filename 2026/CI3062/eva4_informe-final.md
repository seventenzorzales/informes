# Informe final · Auditoría y política de seguridad de la red de Logística Integral SpA

**CI3062 · Seguridad en Redes · Evaluación Sumativa N.º 4 · Unidad 4**

| Campo | Detalle |
| :--- | :--- |
| **Integrante** | Oscar Ignacio Muñoz Carvajal |
| **Docente** | Prof. Rubén Schnettler |
| **Institución** | INACAP Sede Valparaíso — Ingeniería en Ciberseguridad |
| **Caso de Estudio** | Logística Integral SpA |
| **Fecha de entrega** | Jueves 17 de diciembre de 2026 |

<div style="page-break-after: always;"></div>

## 1. Brechas de seguridad (4.1.1 · G.1 a G.4)

A partir de la auditoría inicial realizada sobre el archivo `.pkt` de **Logística Integral SpA** al cierre de la Unidad 3, se identificaron **ocho brechas de seguridad reales** distribuidas en los **cinco ámbitos** de evaluación: administración de dispositivos, segmentación y control de acceso, seguridad de switches, monitoreo y acceso remoto.

### 1.1 Brechas identificadas (G.1, G.2 y G.3)

| N.º | Brecha | Ámbito | Activo crítico | Requerimiento de la gerencia | Evidencia observable | Principio (C, I o D) | Riesgo (alto, medio o bajo) |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| **1** | Acceso remoto administrativo por Telnet sin SSH v2 ni autenticación local | Administración de dispositivos | `R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC` | Administrar los dispositivos de red únicamente mediante canales cifrados y cuentas nominales | En `show running-config` de la U3, `line vty 0 4` solo presenta `login`, sin `transport input ssh`, sin `username` local ni claves RSA | **C** (Confidencialidad) | **Alto** |
| **2** | Líneas VTY y consola sin restricción de origen (`VLAN 99`), sin `exec-timeout` y sin cifrado de contraseñas | Administración de dispositivos | `R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC`, `FW-LOG` | Restringir la administración exclusivamente a la `VLAN 99` y proteger credenciales en configuración | Ausencia de `access-class 99 in`, `exec-timeout 5 0`, `enable secret` y presencia de `no service password-encryption` en los equipos IOS | **C** (Confidencialidad) | **Alto** |
| **3** | Tráfico lateral sin restringir desde `VLAN 10` (Operaciones) hacia `VLAN 99` (Admin) y `VLAN 30` (SIEM) | Segmentación y control de acceso | `SRV-SIEM` (`192.168.30.10`), `SW-LOG` (`192.168.99.2`) | Aplicar principio de mínimo privilegio entre segmentos internos sin afectar el servicio WMS | Desde `PC-OPER` (`192.168.10.10`), `ping 192.168.99.2` y `ping 192.168.30.10` responden exitosamente (`u4_01_brecha_pcoper.png`); `G0/1.10` carece de ACL | **I** (Integridad) | **Alto** |
| **4** | Puertos de acceso activos en `SW-LOG` sin seguridad de puerto (*Port Security*) | Seguridad de switches | `SW-LOG` (`Fa0/1, 2, 10, 15, 20`) | Impedir la conexión de dispositivos no autorizados y ataques de suplantación MAC en la LAN | `show port-security` en `SW-LOG` no arroja interfaces protegidas; los puertos de acceso no limitan direcciones MAC ni definen acción ante violación | **I** (Integridad) | **Alto** |
| **5** | Puertos físicos sin uso de `SW-LOG` encendidos y asignados por defecto a `VLAN 1` | Seguridad de switches | `SW-LOG` (`Fa0/3-9`, `11-14`, `16-19`, `21-24`, `G0/2`) | Deshabilitar toda superficie física innecesaria en los switches de acceso | En `show ip interface brief` (`u4_02_brecha_swlog.png`), los 20 puertos FastEthernet sin uso y `G0/2` figuran en estado `down` en vez de `administratively down` | **C** (Confidencialidad) | **Medio** |
| **6** | Ausencia de envío de eventos Syslog y marcas de tiempo en `SW-LOG` y `FW-LOG` | Monitoreo | `SRV-SIEM` (`192.168.30.10`), `SW-LOG`, `FW-LOG` | Centralizar la trazabilidad de cambios y eventos de seguridad de toda la infraestructura | `SW-LOG` presentaba `no service timestamps log datetime msec` y carecía de `logging 192.168.30.10`; `FW-LOG` no enviaba registros al SIEM | **D** (Disponibilidad) | **Medio** |
| **7** | Falta de respaldo centralizado en `SRV-SIEM` (TFTP) para equipos internos | Monitoreo | `R-LOG`, `SW-LOG`, `SRV-SIEM` | Mantener respaldos actualizados y verificables de la configuración de red para recuperación | En la pestaña TFTP de `SRV-SIEM` al cierre de la U3 únicamente existía el archivo `R-BORDE_2026-12-03.cfg` | **D** (Disponibilidad) | **Medio** |
| **8** | Clave precompartida VPN expuesta en texto claro y administración remota de `FW-LOG` sin SSH restringido | Acceso remoto | `R-BORDE`, `R-SUC`, `FW-LOG` | Proteger las credenciales de acceso remoto y los parámetros criptográficos del túnel VPN | `no service password-encryption` exponía la configuración de `R-BORDE`/`R-SUC`, y `FW-LOG` no tenía configurado `aaa authentication ssh` ni `ssh 192.168.99.0` | **C** (Confidencialidad) | **Medio** |

![Evidencia inicial Brecha 3 en PC-OPER](u4_01_brecha_pcoper.png)

* **Figura 1 (`u4_01_brecha_pcoper.png`):** Evidencia observable inicial de la **Brecha 3** (`G.1`, `G.2`). Muestra cómo la estación operativa `PC-OPER` (`VLAN 10`) alcanza libremente tanto la interfaz de gestión de `SW-LOG` (`192.168.99.2`) como el servidor `SRV-SIEM` (`192.168.30.10`).

![Evidencia inicial Brechas 4 y 5 en SW-LOG](u4_02_brecha_swlog.png)

* **Figura 2 (`u4_02_brecha_swlog.png`):** Evidencia observable inicial de las **Brechas 4 y 5** (`G.1`, `G.2`). Muestra en `SW-LOG#` que las interfaces sin uso permanecen habilitadas (`down/down` en lugar de `administratively down`).

### 1.2 Priorización (G.4)

Se priorizan las **cinco brechas de mayor impacto** ordenadas según la criticidad del activo expuesto, el nivel de riesgo y su efecto directo sobre la continuidad operacional de **Logística Integral SpA**:

| Prioridad | N.º de brecha | Criticidad del activo | Riesgo | Efecto sobre la continuidad | Justificación del orden |
| :---: | :---: | :--- | :---: | :--- | :--- |
| **1** | **Brecha 1** (Telnet habilitado sin SSH ni usuario local) | **Muy alta** (`R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC`) | **Alto** | **Crítico:** La captura de credenciales en texto claro permite tomar control total de routers y switch, deteniendo el WMS y la VPN | Se ubica primera porque compromete el plano de control completo de la red; un atacante con acceso administrativo puede alterar rutas, abrir el firewall o deshabilitar el servicio operacional. |
| **2** | **Brecha 2** (VTY/Consola sin restricción a `VLAN 99` ni timeout) | **Muy alta** (`R-LOG`, `SW-LOG`, `R-BORDE`, `FW-LOG`) | **Alto** | **Alto:** Permite intentos de acceso administrativo desde segmentos no confiables o sesiones abandonadas abiertas | Complementa directamente la Brecha 1; cifrar con SSH no basta si cualquier estación de `VLAN 10` o `VLAN 60` puede alcanzar los puertos de gestión sin límite de inactividad. |
| **3** | **Brecha 3** (Tráfico lateral libre desde `VLAN 10` a `VLAN 99` y `VLAN 30`) | **Alta** (`SRV-SIEM`, `SW-LOG`, plano de gestión) | **Alto** | **Alto:** Un equipo operativo comprometido en bodega podría atacar el SIEM o los equipos de gestión y borrar trazas de auditoría | Se prioriza tercera porque viola el principio de mínimo privilegio interno y expone directamente la integridad del servidor de monitoreo y la red de administración TI. |
| **4** | **Brecha 4** (Ausencia de *Port Security* y puertos sin uso activos — ligada a Brecha 5) | **Alta** (`SW-LOG` — núcleo de acceso LAN) | **Alto** | **Medio-Alto:** La conexión física de un equipo no autorizado puede saturar la tabla CAM o inyectar tráfico en la `VLAN 10` u otras VLAN | Se posiciona cuarta porque cierra el vector de acceso físico en capa 2; restringir MACs y apagar puertos sin uso evita intrusiones directas en las instalaciones de bodega. |
| **5** | **Brecha 6** (Falta de Syslog en `SW-LOG` y respaldos TFTP internos — ligada a Brecha 7) | **Media-Alta** (`SRV-SIEM`, `R-LOG`, `SW-LOG`) | **Medio** | **Medio:** Sin alertas de capa 2 ni respaldos vigentes, la detección de incidentes y la recuperación ante fallas se retrasan gravemente | Se ubica quinta porque, una vez cerrados los vectores preventivos de acceso y segmentación, garantiza visibilidad centralizada y capacidad de recuperación rápida ante incidentes. |

<div style="page-break-after: always;"></div>

## 2. Política y procedimientos (4.1.2 · G.5 a G.8)

### 2.1 Política general de seguridad en redes (G.5)

| Elemento | Contenido |
| :--- | :--- |
| **Propósito** | Establecer los lineamientos obligatorios de protección, segmentación, administración segura, monitoreo y auditoría sobre la infraestructura de red de **Logística Integral SpA**, garantizando la continuidad del sistema de gestión de bodegas (`SRV-WMS`), la operación de la sucursal remota y la seguridad del portal público (`SRV-WEB`). |
| **Alcance** | Aplica a todos los dispositivos de infraestructura (`FW-LOG`, `R-BORDE`, `R-LOG`, `R-SUC`, `SW-LOG`), servidores críticos (`SRV-WMS`, `SRV-WEB`, `SRV-SIEM`), segmentos de red (`OUTSIDE`, `DMZ`, `VLAN 10`, `VLAN 30`, `VLAN 60`, `VLAN 99`, red sucursal `10.20.0.0/24`) y a todo el personal interno, administradores TI, operadores e invitados. |
| **Principios de confidencialidad, integridad y disponibilidad** | **Confidencialidad:** Todo acceso administrativo y comunicación inter-sede debe cursar cifrado (`SSH v2`, `IPsec AES-256`, `HTTPS`) y restringido por mínimo privilegio. **Integridad:** La segmentación inter-VLAN, el firewall *stateful*, el sensor IPS en línea y *Port Security* impiden alteraciones no autorizadas de configuraciones o flujos. **Disponibilidad:** La sincronización horaria (`NTP`), el registro centralizado (`Syslog`), los respaldos periódicos (`TFTP`) y el control de cambios aseguran la operación continua de los servicios críticos. |
| **Roles y responsabilidades** | **Gerencia TI:** Aprueba la política, valida excepciones documentadas y asigna recursos. **Administrador de Red:** Ejecuta configuraciones endurecidas, gestiona el registro de cambios y realiza respaldos TFTP. **Analista de Seguridad / Auditor:** Monitorea alertas en `SRV-SIEM`, ejecuta pruebas periódicas de cumplimiento y verifica remediaciones. **Usuarios y Operadores:** Cumplen las restricciones de acceso y reportan anomalías sin intentar evadir controles. |
| **Criterios de cumplimiento** | Todo control técnico implementado debe contar con verificación reproducible (comandos `show`, pruebas positivas y de bloqueo) y registro en `SRV-SIEM`. El cumplimiento se clasifica en tres niveles: **Cumple** (resultado obtenido coincide al 100% con el esperado), **Cumple parcialmente** (funciona con restricciones documentadas o limitaciones del entorno) y **No cumple** (brecha abierta que exige corrección inmediata y repetición de prueba). |

### 2.2 Procedimientos (G.6, G.7 y G.8)

#### P1 · Control de acceso y segmentación (`G.6`, `G.8`)

| Campo | Contenido |
| :--- | :--- |
| **Objetivo** | Garantizar el aislamiento efectivo entre zonas de seguridad y VLANs corporativas bajo el principio de mínimo privilegio, preservando la continuidad operacional del WMS y la DMZ. |
| **Alcance** | Tráfico inter-VLAN en sede central (`VLAN 10, 30, 60, 99`), zona `DMZ` (`192.168.50.0/24`), tráfico proveniente de sucursal (`10.20.0.0/24`) y acceso externo (`OUTSIDE`). |
| **Responsables** | Administrador de Red (implementación de ACLs y VLANs) y Analista de Seguridad (validación de bloqueos). |
| **Actividades** | 1\. Revisar flujos autorizados por perfil. 2. Configurar ACLs extendidas en `R-LOG` (`OPERACIONES_IN`, `INVITADOS`) y `FW-LOG` (`OUTSIDE_IN`, `DMZ_IN`). 3. Restringir enlaces troncales 802.1Q en `SW-LOG` solo a VLANs activas (`10,30,60,99`). 4. Ejecutar pruebas de acceso permitido y denegado desde cada segmento. |
| **Dispositivos o segmentos** | `R-LOG` (`G0/1.10`, `G0/1.60`), `FW-LOG` (`OUTSIDE`, `DMZ`, `INSIDE`), `SW-LOG` (`G0/1`), `VLAN 10`, `VLAN 30`, `VLAN 60`, `VLAN 99`. |
| **Evidencia requerida** | Salida de `show access-lists` con contadores de coincidencias (`matches`), capturas de pruebas `ping` bloqueadas (`Destination host unreachable` / `Request timed out`) y acceso operativo a `SRV-WMS` y `SRV-WEB`. |
| **Frecuencia de aplicación** | En cada alta/modificación de segmento o servicio y revisión trimestral obligatoria. |
| **Acciones ante incumplimientos** | Si una prueba revela tráfico lateral no autorizado, se bloquea el flujo mediante actualización inmediata de la ACL correspondiente, se registra el cambio y se repite la prueba hasta obtener 100% de bloqueo. |

#### P2 · Administración segura de dispositivos (`G.6`, `G.8`)

| Campo | Contenido |
| :--- | :--- |
| **Objetivo** | Eliminar protocolos de gestión en texto claro (`Telnet`) y restringir el acceso administrativo cifrado (`SSH v2`) exclusivamente a estaciones autorizadas de la `VLAN 99`. |
| **Alcance** | Todas las interfaces de gestión, líneas de consola (`con 0`) y líneas virtuales (`vty`) de routers, switches y firewall perimetral. |
| **Responsables** | Administrador de Red (configuración y rotación de credenciales) y Gerencia TI (autorización de cuentas). |
| **Actividades** | 1\. Configurar `service password-encryption`, `enable secret` y usuario local `admin` con clave cifrada. 2. Generar claves RSA de 1024 bits y habilitar `ip ssh version 2`. 3. Aplicar `access-list 99` (`192.168.99.0/24`), `transport input ssh` y `exec-timeout 5 0` en todas las líneas VTY y consola. 4. Configurar `aaa authentication ssh console LOCAL` y `ssh 192.168.99.0 255.255.255.0 INSIDE` en `FW-LOG`. |
| **Dispositivos o segmentos** | `R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC`, `FW-LOG` y segmento de gestión `VLAN 99` (`192.168.99.0/24`). |
| **Evidencia requerida** | Salida de `show ip ssh` / `show ssh`, captura de inicio de sesión SSH exitoso desde `PC-ADMIN` y captura de rechazo (`Connection refused`) para Telnet y SSH desde `PC-OPER`. |
| **Frecuencia de aplicación** | En la puesta en marcha de todo equipo, tras cualquier actualización de firmware y auditoría mensual de accesos. |
| **Acciones ante incumplimientos** | Deshabilitar inmediatamente `Telnet`, revocar sesiones VTY activas no autorizadas, regenerar claves RSA/credenciales y escalar incidente a Gerencia TI. |

#### P3 · Monitoreo y gestión de configuraciones (`G.6`, `G.8`)

| Campo | Contenido |
| :--- | :--- |
| **Objetivo** | Centralizar el registro cronológico de eventos de seguridad y cambios de configuración en `SRV-SIEM`, asegurando respaldos actualizados y endurecimiento de puertos de acceso en capa 2. |
| **Alcance** | Servicios `Syslog`, `NTP` y `TFTP` en `SRV-SIEM`, puertos de acceso/sin uso en `SW-LOG`, sensor `IPS-LOG` en `R-LOG` y respaldos de configuración de la red. |
| **Responsables** | Administrador de Red (respaldos y endurecimiento de puertos) y Analista de Seguridad (monitoreo de eventos SIEM). |
| **Actividades** | 1\. Configurar `ntp server 192.168.30.10`, `logging 192.168.30.10` y `service timestamps log datetime msec`. 2. Activar `port-security` (`maximum 1`, `mac-address sticky`, `violation restrict`) en puertos activos de `SW-LOG` y apagar (`shutdown` en `VLAN 999`) puertos sin uso. 3. Exportar respaldos `running-config` por TFTP hacia `SRV-SIEM` con nomenclatura `EQUIPO_AAAA-MM-DD.cfg`. |
| **Dispositivos o segmentos** | `SRV-SIEM` (`VLAN 30`), `SW-LOG`, `R-LOG`, `R-BORDE`, `FW-LOG`. |
| **Evidencia requerida** | Captura de consola `SYSLOG` en `SRV-SIEM` con eventos de múltiples equipos, captura de `TFTP` con archivos `.cfg` vigentes y salida de `show port-security` + `show ip interface brief` en `SW-LOG`. |
| **Frecuencia de aplicación** | Monitoreo diario de alertas SIEM; respaldo TFTP después de cada cambio aprobado y semanalmente de forma programada. |
| **Acciones ante incumplimientos** | Si un equipo deja de reportar logs o falla un respaldo, verificar conectividad hacia `192.168.30.10` y reglas en `FW-LOG`, restablecer el servicio y documentar cualquier limitación técnica en el registro de auditoría. |

#### P4 · Auditoría de los controles (`G.6`, `G.8`)

| Campo | Contenido |
| :--- | :--- |
| **Objetivo** | Verificar periódicamente mediante pruebas reproducibles que los controles técnicos y administrativos implementados cumplen con la política de seguridad y mantienen los servicios críticos operativos. |
| **Alcance** | Todos los controles desplegados en `FW-LOG`, `R-BORDE`, `R-LOG`, `R-SUC`, `SW-LOG` y `SRV-SIEM`, incluyendo continuidad del WMS, DMZ y túnel VPN. |
| **Responsables** | Analista de Seguridad / Auditor (ejecución de matriz y pruebas) y Administrador de Red (aplicación de correcciones). |
| **Actividades** | 1\. Elaborar la matriz de auditoría vinculando cada control con su brecha, procedimiento y criterio de cumplimiento. 2. Ejecutar pruebas de conectividad permitida, bloqueos, SSH, VPN, IPS y SIEM. 3. Comparar configuraciones inicial vs. final. 4. Clasificar resultados (`Cumple`, `Cumple parcialmente`, `No cumple`) y emitir informe de hallazgos. |
| **Dispositivos o segmentos** | Infraestructura completa de **Logística Integral SpA** (`PC-ADMIN`, `PC-OPER`, `PC-INV`, `PC-SUC`, `PC-EXT`, `SRV-WMS`, `SRV-WEB`, `SRV-SIEM` y dispositivos Cisco). |
| **Evidencia requerida** | Matriz de auditoría completa, capturas de consola con prompt del equipo para cada prueba positiva/negativa y extracto comparativo de configuración inicial vs. final. |
| **Frecuencia de aplicación** | Semestral de forma ordinaria y extraordinaria tras incidentes de seguridad o cambios mayores de arquitectura. |
| **Acciones ante incumplimientos** | Abrir hallazgo formal en la tabla de correcciones, aplicar remediación técnica según `P5`, repetir la prueba de auditoría para validar el cierre y documentar recomendaciones para controles no soportados por la plataforma. |

#### P5 · Respuesta ante incumplimientos y control de acceso remoto seguro (`G.7`, `G.8`)

> **Vinculación con brecha priorizada y requerimiento de la gerencia (`G.7`):** Este procedimiento adicional responde directamente a la **Brecha Priorizada 1 y 2** (administración remota insegura sin SSH/restricción `VLAN 99`) y a la **Brecha Priorizada 3** (tráfico lateral no autorizado desde `VLAN 10`), dando cumplimiento al requerimiento gerencial de **proteger el plano de control, asegurar el acceso remoto (SSH y VPN) y remediar de forma trazable cualquier desviación detectada en auditoría**.

| Campo | Contenido |
| :--- | :--- |
| **Objetivo** | Estandarizar la respuesta técnica inmediata frente a incumplimientos de control de acceso detectados en auditoría o monitoreo, así como el resguardo del acceso remoto administrativo y de sucursal. |
| **Alcance** | Incumplimientos de segmentación, intentos de acceso remoto no autorizado (`Telnet`/`SSH` fuera de `VLAN 99`), alertas IPS (`%IPS-4-SIGNATURE`) y parámetros criptográficos del túnel VPN (`R-BORDE` $\leftrightarrow$ `R-SUC`). |
| **Responsables** | Analista de Seguridad (detección y apertura de hallazgo) y Administrador de Red (remediación, reversión y nueva prueba). |
| **Actividades** | 1\. Identificar y aislar el incumplimiento (ej. tráfico lateral desde `VLAN 10` o acceso VTY abierto). 2. Registrar el cambio correctivo en el registro de cambios con plan de reversión. 3. Aplicar el control técnico (ACL, `transport input ssh`, `service password-encryption` o ajuste de firma IPS). 4. Repetir la prueba fallida hasta validar cumplimiento y respaldar la configuración final por TFTP. |
| **Dispositivos o segmentos** | `R-LOG`, `R-BORDE`, `R-SUC`, `FW-LOG`, `SW-LOG`, túnel VPN (`10.20.0.0/24` $\leftrightarrow$ `192.168.10.0/24`) y `VLAN 99`. |
| **Evidencia requerida** | Registro de cambio aprobado, captura del estado previo (`No cumple`), comandos correctivos aplicados, captura de la prueba repetida (`Cumple`) y alerta o evento asociado en `SRV-SIEM`. |
| **Frecuencia de aplicación** | Activación inmediata (por evento) ante cualquier hallazgo de auditoría o alerta crítica en `SRV-SIEM`. |
| **Acciones ante incumplimientos** | Si la remediación afecta la continuidad del WMS o la VPN, ejecutar el plan de reversión documentado, implementar una mitigación compensatoria temporal y escalar a Gerencia TI en un plazo máximo de 2 horas. |

<div style="page-break-after: always;"></div>

## 3. Implementación (4.1.3 · G.9 a G.12)

### 3.1 Control por brecha priorizada (G.9 y G.10)

| Brecha priorizada | Control (técnico o administrativo) | Procedimiento que lo sustenta | Activo protegido | Resultado esperado |
| :--- | :--- | :---: | :--- | :--- |
| **Prioridad 1 · Brecha 1:** Telnet habilitado sin SSH ni usuario local | **Técnico:** Habilitación de `SSH v2`, claves RSA 1024 bits, usuario local cifrado (`admin`), `transport input ssh` en VTY y `service password-encryption`. **Administrativo:** Prohibición formal de Telnet. | `P2`, `P5` | `R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC`, `FW-LOG` | Todo intento de conexión Telnet es rechazado (`Connection refused`) y la gestión remota opera únicamente sobre SSH cifrado con autenticación local. |
| **Prioridad 2 · Brecha 2:** VTY/Consola sin restricción a `VLAN 99` ni timeout | **Técnico:** Creación de `access-list 99 permit 192.168.99.0 0.0.0.255`, aplicación de `access-class 99 in`, `exec-timeout 5 0` en consola/VTY y `ssh 192.168.99.0 255.255.255.0 INSIDE` en `FW-LOG`. | `P2`, `P5` | Plano de gestión de `R-LOG`, `SW-LOG`, `R-BORDE`, `R-SUC` y `FW-LOG` | Solo `PC-ADMIN` (`VLAN 99`) logra abrir sesión SSH; conexiones SSH desde `PC-OPER` u otras VLAN son rechazadas y las sesiones inactivas cierran a los 5 minutos. |
| **Prioridad 3 · Brecha 3:** Tráfico lateral libre desde `VLAN 10` hacia `VLAN 99` y `VLAN 30` | **Técnico:** Implementación de ACL extendida `OPERACIONES_IN` en `R-LOG` (`G0/1.10 in`) bloqueando origen `192.168.10.0/24` hacia `VLAN 99`, `30` y `60`, permitiendo tráfico `established`/`echo-reply` de retorno. | `P1`, `P5` | `SRV-SIEM` (`192.168.30.10`), `SW-LOG` (`192.168.99.2`) y `PC-ADMIN` | `PC-OPER` recibe `Destination host unreachable` hacia `192.168.99.2` y `192.168.30.10`, manteniendo salida hacia `172.16.0.1` y continuidad de `SRV-WMS`. |
| **Prioridad 4 · Brecha 4 y 5:** Falta de *Port Security* y puertos sin uso encendidos | **Técnico:** Activación de `port-security` (`maximum 1`, `mac-address sticky`, `violation restrict`) en `Fa0/1, 2, 10, 15, 20` y asignación de puertos sin uso a `VLAN 999` (`SIN_USO`) en estado `shutdown`. | `P3`, `P1` | `SW-LOG` y red LAN interna (`VLANs 10, 30, 60, 99`) | Los 5 puertos activos fijan la MAC legítima de cada host y los 21 puertos restantes figuran `administratively down`. |
| **Prioridad 5 · Brecha 6 y 7:** Falta de Syslog en `SW-LOG` y respaldos TFTP internos | **Técnico:** Activación de `logging 192.168.30.10` y `service timestamps log datetime msec` en `SW-LOG`, más exportación TFTP de `R-LOG`, `SW-LOG` y `R-BORDE` hacia `SRV-SIEM`. | `P3`, `P4` | `SRV-SIEM`, `SW-LOG`, `R-LOG`, `R-BORDE` | `SRV-SIEM` recibe eventos de los tres dispositivos (`192.168.30.1`, `192.168.99.2`, `172.16.0.1`) y almacena los 3 archivos `*_2026-12-17.cfg`. |

### 3.2 Registro de cambios (G.11)

| Fecha | Responsable | Dispositivo o segmento | Propósito | Configuración aplicada | Resultado obtenido | Reversión |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `17-12-2026` | Administrador de Red (O. Muñoz) | `R-LOG`, `R-BORDE`, `R-SUC` | Corregir Brechas 1, 2 y 8 (eliminar Telnet, activar SSH v2, cifrar contraseñas y restringir VTY a `VLAN 99`) | `service password-encryption`, `enable secret`, `username admin privilege 15 secret ...`, `crypto key generate rsa` (1024), `ip ssh version 2`, `access-list 99 permit 192.168.99.0 0.0.0.255`, `transport input ssh`, `access-class 99 in`, `exec-timeout 5 0` | SSH v2 operativo solo desde `PC-ADMIN`; Telnet y SSH rechazados desde `PC-OPER` | Restaurar respaldo `*_2026-12-03.cfg` o revertir `no access-class 99 in` / `transport input all` (no recomendado en producción) |
| `17-12-2026` | Administrador de Red (O. Muñoz) | `SW-LOG` (Capa 2 LAN) | Corregir Brechas 1, 2, 4, 5 y 6 (SSH v2, *Port Security*, apagado de puertos sin uso y envío Syslog) | `ip ssh version 2`, `access-class 99 in`, `vlan 999 name SIN_USO`, `shutdown` en 21 puertos sin uso, `switchport port-security` (`sticky`, `restrict`) en 5 puertos activos, `logging 192.168.30.10`, `service timestamps log datetime msec` | 5 puertos con MAC `sticky` aprendidas, 21 puertos `administratively down`, SSH operativo desde `VLAN 99` y eventos llegando a `SRV-SIEM` | Ejecutar `no switchport port-security`, `no shutdown` en puertos requeridos o restaurar `startup-config` previo de U3 |
| `17-12-2026` | Administrador de Red (O. Muñoz) | `FW-LOG` (ASA 5506-X) | Corregir Brechas 2 y 8 (habilitar SSH autenticado restringido a `VLAN 99`) | `domain-name logistica.local`, `crypto key generate rsa modulus 1024`, `username admin password ...`, `aaa authentication ssh console LOCAL`, `ssh 192.168.99.0 255.255.255.0 INSIDE`, `ssh timeout 5` | SSH restringido a `192.168.99.0/24` guardado en flash (`write memory [OK]`); `ssh version 2` y `logging host` rechazados por limitación del ASA en Packet Tracer | Ejecutar `no ssh 192.168.99.0 255.255.255.0 INSIDE` y `no aaa authentication ssh console LOCAL` |
| `17-12-2026` | Administrador de Red (O. Muñoz) | `R-LOG` (`G0/1.10` — `VLAN 10`) | Corregir Brecha 3 (bloquear tráfico lateral desde Operaciones hacia `VLAN 99`, `30` y `60`) | `ip access-list extended OPERACIONES_IN` (permite `established`/`echo-reply` hacia `VLAN 99`, deniega `VLAN 99, 30, 60`, permite `any`) aplicada en `interface g0/1.10` (`ip access-group OPERACIONES_IN in`) | `PC-OPER` bloqueado hacia `192.168.99.2` y `192.168.30.10` (`Destination host unreachable`); `172.16.0.1` y `SRV-WMS` siguen operativos | Ejecutar `no ip access-group OPERACIONES_IN in` en `interface GigabitEthernet0/1.10` |
| `17-12-2026` | Administrador de Red (O. Muñoz) | `SRV-SIEM`, `R-LOG`, `SW-LOG`, `R-BORDE` | Corregir Brecha 7 (respaldo centralizado TFTP de configuraciones endurecidas) | `copy running-config tftp:` hacia `192.168.30.10` generando `R-LOG_2026-12-17.cfg`, `SW-LOG_2026-12-17.cfg` y `R-BORDE_2026-12-17.cfg` | Los 3 archivos `.cfg` verificados en `SRV-SIEM > Services > TFTP` | Eliminar archivo obsoleto con `Remove File` en TFTP y conservar respaldo previo `R-BORDE_2026-12-03.cfg` |

### 3.3 Comprobación de los requerimientos operacionales (G.12)

| Requerimiento | Cómo se comprobó | Resultado |
| :--- | :--- | :--- |
| **Continuidad del WMS** | Acceso web desde `PC-SUC` (`10.20.0.10`) a `http://192.168.10.30` a través del túnel VPN IPsec y verificación de bloqueo ICMP por IPS (`u4_09-1_continuidad_vpn_pcsuc.png` y `u4_09-2_continuidad_vpn_pcsuc.png`). | **Cumple:** El portal de `SRV-WMS` carga normalmente desde la sucursal sin interrupciones tras aplicar los controles. |
| **Mínimo privilegio** | Pruebas de `ping` desde `PC-OPER` (`VLAN 10`) hacia `192.168.99.2` (`SW-LOG`), `192.168.30.10` (`SRV-SIEM`) y `172.16.0.1` (`R-BORDE`), más verificación de `matches` en `R-LOG#show access-lists` (`u4_05_segmentacion_pcoper.png` y `u4_06_verificacion_rlog.png`). | **Cumple:** Tráfico lateral hacia `VLAN 99` y `VLAN 30` bloqueado al 100% (`4 matches` cada regla), manteniendo conectividad autorizada. |
| **Separación de la DMZ** | Verificación de políticas `OUTSIDE_IN` y `DMZ_IN` en `FW-LOG` (`u4_08_verificacion_fwlog.png`), autorizando únicamente `TCP/443` público hacia `192.168.50.10` y `UDP/514` hacia `SRV-SIEM`, con `deny ip any any` hacia la LAN. | **Cumple:** `SRV-WEB` permanece aislado en `DMZ (nivel 50)` sin capacidad de iniciar sesiones hacia la red interna. |
| **Aislamiento de la VLAN de invitados** | Ejecución de `ping 192.168.30.10` (interno) y `ping 203.0.113.10` (Internet) desde `PC-INV` (`VLAN 60`) (`u4_10_dmz_e_invitados.png`). | **Cumple:** Acceso a `192.168.30.10` rechazado por `192.168.60.1` (`Destination host unreachable`, `12 matches` en ACL `INVITADOS`) y salida a Internet operativa. |
| **Administración solo desde la VLAN de gestión** | Conexión `ssh -l admin` exitosa desde `PC-ADMIN` (`192.168.99.20`) a `192.168.99.1` y `192.168.99.2` (`u4_03_ssh_ok_pcadmin.png`), frente a rechazo de `telnet` y `ssh` desde `PC-OPER` (`u4_04_ssh_telnet_bloqueo_pcoper.png`). | **Cumple:** Solo `VLAN 99` administra los equipos por SSH; cualquier intento por Telnet o desde otras VLAN es rechazado. |

<div style="page-break-after: always;"></div>

## 4. Configuración de los dispositivos (4.1.4 · G.13 a G.16)

### 4.1 Administración segura (G.13)

Comandos aplicados en **`R-LOG`**, **`R-BORDE`**, **`R-SUC`** y **`SW-LOG`** (en `SW-LOG` se aplica en `line vty 0 15`):

```cisco
service password-encryption
enable secret Adm.Log.2026
ip domain-name logistica.local
username admin privilege 15 secret Adm.Ssh.2026
crypto key generate rsa
! (Modulus: 1024 bits)
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
access-list 99 permit 192.168.99.0 0.0.0.255
line console 0
 login local
 exec-timeout 5 0
 logging synchronous
line vty 0 4
 login local
 transport input ssh
 access-class 99 in
 exec-timeout 5 0
```

Comandos aplicados en **`FW-LOG` (Cisco ASA 5506-X)**:

```cisco
domain-name logistica.local
crypto key generate rsa modulus 1024
username admin password Adm.Ssh.2026
aaa authentication ssh console LOCAL
ssh 192.168.99.0 255.255.255.0 INSIDE
ssh timeout 5
```

### 4.2 Segmentación y control de acceso (G.14)

Comandos aplicados en **`R-LOG`** para restringir `VLAN 10` (`OPERACIONES_IN`) manteniendo la ACL `INVITADOS` en `VLAN 60` y el enrutamiento inter-VLAN:

```cisco
ip access-list extended OPERACIONES_IN
 permit tcp 192.168.10.0 0.0.0.255 192.168.99.0 0.0.0.255 established
 permit icmp 192.168.10.0 0.0.0.255 192.168.99.0 0.0.0.255 echo-reply
 deny ip 192.168.10.0 0.0.0.255 192.168.99.0 0.0.0.255
 deny ip 192.168.10.0 0.0.0.255 192.168.30.0 0.0.0.255
 deny ip 192.168.10.0 0.0.0.255 192.168.60.0 0.0.0.255
 permit ip 192.168.10.0 0.0.0.255 any
interface GigabitEthernet0/1.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
 ip access-group OPERACIONES_IN in
interface GigabitEthernet0/1.60
 encapsulation dot1Q 60
 ip address 192.168.60.1 255.255.255.0
 ip access-group INVITADOS in
```

### 4.3 Seguridad y monitoreo (G.15)

Comandos aplicados en **`SW-LOG`** (seguridad de puertos, apagado de interfaces sin uso en `VLAN 999` y envío de eventos Syslog):

```cisco
service timestamps log datetime msec
vlan 999
 name SIN_USO
interface range fa0/3 - 9, fa0/11 - 14, fa0/16 - 19, fa0/21 - 24
 switchport mode access
 switchport access vlan 999
 shutdown
interface g0/2
 switchport mode access
 switchport access vlan 999
 shutdown
interface range fa0/1 - 2, fa0/10, fa0/15, fa0/20
 switchport mode access
 switchport port-security
 switchport port-security maximum 1
 switchport port-security mac-address sticky
 switchport port-security violation restrict
logging 192.168.30.10
```

Comandos de respaldo centralizado ejecutados en **`R-LOG`**, **`SW-LOG`** y **`R-BORDE`** hacia `SRV-SIEM` (`192.168.30.10`):

```cisco
copy running-config tftp:
! Address or name of remote host: 192.168.30.10
! Destination filename: R-LOG_2026-12-17.cfg / SW-LOG_2026-12-17.cfg / R-BORDE_2026-12-17.cfg
```

### 4.4 Verificación técnica (G.16)

| Comando o prueba | Dispositivo | Salida obtenida (extracto) | Qué demuestra |
| :--- | :---: | :--- | :--- |
| `show ip ssh` y `show access-lists` | `R-LOG` | `SSH Enabled - version 2.0`, `Standard IP access list 99 (8 matches)`, `OPERACIONES_IN` (`deny ... 99.0` 4 matches, `deny ... 30.0` 4 matches, `permit any` 6 matches), `INVITADOS` (`12 matches`) | Confirma SSH v2 activo, filtro VTY funcionando y bloqueo efectivo de tráfico lateral desde `VLAN 10` y `VLAN 60` (`u4_06_verificacion_rlog.png`). |
| `show port-security` y `show ip interface brief` | `SW-LOG` | `Fa0/1, 2, 10, 15, 20`: `MaxSecureAddr: 1`, `Security Action: Restrict`; 21 puertos sin uso y `Vlan1` en `administratively down` | Confirma endurecimiento de capa 2 completo y eliminación de puertos físicos expuestos (`u4_07_verificacion_swlog.png`). |
| `show running-config` y `show ssh` | `FW-LOG` | `aaa authentication ssh console LOCAL`, `username admin password ... encrypted`, `ssh 192.168.99.0 255.255.255.0 INSIDE`, `Timeout: 5 minutes` | Confirma gestión SSH restringida exclusivamente a `VLAN 99` sobre la interfaz `INSIDE` (`u4_08_verificacion_fwlog.png`). |
| Revisión `Services > TFTP` | `SRV-SIEM` | `R-BORDE_2026-12-17.cfg`, `R-LOG_2026-12-17.cfg`, `SW-LOG_2026-12-17.cfg` | Demuestra respaldo centralizado vigente y recuperable de la configuración endurecida (`u4_12_respaldos_tftp_siem.png`). |

![Verificación SSH y ACLs en R-LOG](u4_06_verificacion_rlog.png)

* **Figura 3 (`u4_06_verificacion_rlog.png`):** Verificación técnica en `R-LOG#` (`G.13`, `G.14`, `G.16`) mostrando SSH v2 habilitado y contadores activos en `INVITADOS`, `ACL 99` y `OPERACIONES_IN`.

![Verificación Port Security y puertos apagados en SW-LOG](u4_07_verificacion_swlog.png)

* **Figura 4 (`u4_07_verificacion_swlog.png`):** Verificación técnica en `SW-LOG#` (`G.15`, `G.16`) confirmando *Port Security* en modo `Restrict` y los 21 puertos sin uso en `administratively down`.

![Verificación SSH y políticas en FW-LOG](u4_08_verificacion_fwlog.png)

* **Figura 5 (`u4_08_verificacion_fwlog.png`):** Verificación técnica en `FW-LOG#` (`G.13`, `G.16`) acreditando `aaa authentication ssh console LOCAL`, `ssh 192.168.99.0 255.255.255.0 INSIDE` y `show ssh`.

![Respaldos TFTP actualizados en SRV-SIEM](u4_12_respaldos_tftp_siem.png)

* **Figura 6 (`u4_12_respaldos_tftp_siem.png`):** Verificación de respaldos TFTP del 17 de diciembre de 2026 almacenados en `SRV-SIEM` (`G.15`, `G.16`).

#### Comparación de configuración inicial vs. final (`SW-LOG` y `R-LOG` — `G.16`)

| Parámetro auditado | Configuración Inicial (Cierre U3) | Configuración Final (Endurecida U4) |
| :--- | :--- | :--- |
| **Tamaño y cifrado (`SW-LOG`)** | `1493 bytes`; `no service password-encryption`; sin `enable secret` ni `username` | `4020 bytes`; `service password-encryption`; `enable secret 5 ...`; `username admin secret 5 ...` |
| **Acceso VTY y consola (`SW-LOG` / `R-LOG`)** | `line vty 0 4` solo con `login` (Telnet permitido, sin `access-class`, sin `exec-timeout`) | `ip ssh version 2`, `access-class 99 in`, `exec-timeout 5 0`, `login local`, `transport input ssh` |
| **Seguridad de puertos (`SW-LOG`)** | `Fa0/1, 2, 10, 15, 20` solo con `switchport mode access`; 21 puertos sin uso en `VLAN 1` encendidos | `port-security` + `mac-address sticky` (5 MACs fijadas) + `violation restrict`; 21 puertos en `VLAN 999` con `shutdown` |
| **Segmentación `VLAN 10` (`R-LOG`)** | `interface GigabitEthernet0/1.10` sin ninguna ACL aplicada | `ip access-group OPERACIONES_IN in` bloqueando `VLAN 99`, `VLAN 30` y `VLAN 60` |
| **Monitoreo (`SW-LOG`)** | `no service timestamps log datetime msec`; sin servidor `logging` | `service timestamps log datetime msec`; `logging 192.168.30.10` enviando eventos a `SRV-SIEM` |

<div style="page-break-after: always;"></div>

## 5. Auditoría (4.1.5 · G.17 a G.20)

### 5.1 Matriz de auditoría (G.17)

| Control | Requerimiento | Brecha | Procedimiento | Prueba | Resultado esperado | Criterio de cumplimiento |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **SSH v2 restringido a `VLAN 99`** | Administración cifrada solo desde gestión | 1, 2 | `P2` | `ssh -l admin 192.168.99.1` y `192.168.99.2` desde `PC-ADMIN` | Acceso exitoso a `R-LOG#` y `SW-LOG#` | Autenticación SSH exitosa en ambos equipos desde `VLAN 99` |
| **Bloqueo Telnet y SSH fuera de `VLAN 99`** | Eliminar Telnet e impedir gestión desde LAN | 1, 2 | `P2`, `P5` | `telnet 192.168.10.1` y `ssh -l admin 192.168.10.1` desde `PC-OPER` | `% Connection refused by remote host` | 100% de rechazos en ambos protocolos desde `VLAN 10` |
| **ACL `OPERACIONES_IN` en `R-LOG`** | Mínimo privilegio en `VLAN 10` | 3 | `P1`, `P5` | `ping 192.168.99.2`, `ping 192.168.30.10` y `ping 172.16.0.1` desde `PC-OPER` | Bloqueo a `VLAN 99` y `30`; respuesta desde `172.16.0.1` | 100% pérdida hacia `99.2` y `30.10`; conectividad a `172.16.0.1` |
| **ACL `INVITADOS` en `R-LOG`** | Aislar visitas de la red interna | 3 | `P1` | `ping 192.168.30.10` y `ping 203.0.113.10` desde `PC-INV` | Bloqueo interno; respuesta desde Internet | `Destination host unreachable` hacia LAN y respuesta desde `203.0.113.10` |
| **Continuidad WMS + IPS sobre VPN** | Operación segura de sucursal remota | 8 | `P1`, `P4` | Navegador `http://192.168.10.30` y `ping 192.168.10.30` desde `PC-SUC` | Web WMS operativa; ICMP bloqueado por IPS | Carga página WMS y `100% loss` en ICMP con alerta `Sig:2004` |
| ***Port Security*** **y puertos apagados** | Protección física capa 2 | 4, 5 | `P3` | `show port-security` y `show ip interface brief` en `SW-LOG` | 5 puertos en `Restrict` y 21 puertos `administratively down` | 100% de puertos activos protegidos y sin uso apagados |
| **Monitoreo Syslog y Respaldo TFTP** | Trazabilidad y recuperación | 6, 7 | `P3`, `P4` | Revisión de `SYSLOG` y `TFTP` en `SRV-SIEM` | Eventos de `R-LOG`, `SW-LOG`, `R-BORDE` y 3 archivos `.cfg` | Recepción multi-equipo con alertas IPS y 3 respaldos del `17-12-2026` |
| **SSH y Syslog en `FW-LOG`** | Gestión segura y logs del firewall | 2, 6, 8 | `P2`, `P3` | `show ssh` y `show running-config` en `FW-LOG` | SSH v2 restringido a `VLAN 99` y Syslog al SIEM | SSH restringido activo; limitaciones del simulador documentadas |

### 5.2 Pruebas y evaluación del desempeño (G.18 y G.19)

| Prueba | Resultado esperado | Resultado obtenido | Clasificación | Efecto en C, I y D |
| :--- | :--- | :--- | :---: | :--- |
| **1. Acceso SSH desde `PC-ADMIN` (`u4_03_ssh_ok_pcadmin.png`)** | Sesión cifrada exitosa en `R-LOG#` y `SW-LOG#` | Acceso exitoso a `192.168.99.1` (`R-LOG#`) y `192.168.99.2` (`SW-LOG#`) solicitando contraseña local | **Cumple** | **C (+):** Cifra credenciales. **I (+):** Autenticación nominal. **D (0):** Gestión disponible. |
| **2. Bloqueo Telnet/SSH desde `PC-OPER` (`u4_04_ssh_telnet_bloqueo_pcoper.png`)** | Rechazo inmediato de Telnet y SSH | `% Connection refused by remote host` en ambos comandos hacia `192.168.10.1` | **Cumple** | **C (+):** Elimina texto claro. **I (+):** Impide acceso no autorizado al plano de control. |
| **3. Segmentación `VLAN 10` (`u4_05_segmentacion_pcoper.png`)** | Bloqueo a `99.2` y `30.10`; paso a `172.16.0.1` | `100% loss` (`Destination host unreachable`) hacia `99.2` y `30.10`; respuesta desde `172.16.0.1` | **Cumple** | **I (+):** Evita movimiento lateral hacia SIEM y gestión. **D (+):** Mantiene operación normal. |
| **4. Continuidad WMS y bloqueo IPS desde `PC-SUC` (`u4_09-1` y `u4_09-2`)** | `http://192.168.10.30` abre; `ping` bloqueado | Portal WMS carga correctamente; `ping 192.168.10.30` da `100% loss` generando alertas `Sig:2004` | **Cumple** | **C (+):** Tráfico sobre VPN AES-256. **I (+):** Bloquea reconocimiento. **D (+):** WMS continuo. |
| **5. Aislamiento `VLAN 60` e Internet (`u4_10_dmz_e_invitados.png`)** | Bloqueo a `192.168.30.10`; salida a `203.0.113.10` | `100% loss` (`Destination host unreachable`) hacia `30.10`; respuesta recibida desde `203.0.113.10` | **Cumple** | **C (+):** Aísla red corporativa. **D (+):** Mantiene Internet para visitantes. |
| **6. Separación DMZ (`FW-LOG` `u4_08_verificacion_fwlog.png`)** | Solo `TCP/443` entrante y `UDP/514` al SIEM | Reglas `OUTSIDE_IN` y `DMZ_IN` vigentes con `deny ip any any` al final | **Cumple** | **C/I (+):** Contiene eventual compromiso web dentro de la DMZ. |
| **7. *Port Security* y puertos apagados (`u4_07_verificacion_swlog.png`)** | 5 puertos en `Restrict` y 21 en `administratively down` | 5 puertos protegidos con MACs `sticky` y 21 puertos + `Vlan1` en `administratively down` | **Cumple** | **C/I (+):** Mitiga intrusión física y suplantación MAC en capa 2. |
| **8. Monitoreo Syslog en `SRV-SIEM` (`u4_11_syslog_siem_u4.png`)** | Eventos de todos los equipos con hora sincronizada | 13 eventos recibidos de `R-LOG`, `R-BORDE` (con fecha `12.17/19.2026`) y `SW-LOG` (`03.02.1993`, sin cliente NTP en 2960 de PT); `FW-LOG` no soporta `logging host` en PT | **Cumple parcialmente** | **I/D (Media):** Correlación activa en routers e IPS, pero desfase horario en `SW-LOG` y ausencia de logs nativos del ASA por limitación del simulador. |
| **9. Endurecimiento SSH en `FW-LOG` (`u4_08_verificacion_fwlog.png`)** | SSH v2 exclusivo desde `192.168.99.0/24` | SSH restringido a `192.168.99.0/24` activo, pero `show ssh` muestra `Versions allowed: 1 and 2` (`ssh version 2` no soportado en PT) | **Cumple parcialmente** | **C (Media):** Restringe origen a `VLAN 99`, pero mantiene compatibilidad SSHv1 por limitación del emulador ASA. |

![Prueba SSH exitoso desde PC-ADMIN](u4_03_ssh_ok_pcadmin.png)

* **Figura 7 (`u4_03_ssh_ok_pcadmin.png`):** Evidencia de acceso SSH exitoso desde `PC-ADMIN` (`VLAN 99`) hacia `R-LOG` y `SW-LOG` (`G.12`, `G.18`).

![Prueba rechazo Telnet y SSH desde PC-OPER](u4_04_ssh_telnet_bloqueo_pcoper.png)

* **Figura 8 (`u4_04_ssh_telnet_bloqueo_pcoper.png`):** Evidencia de bloqueo de `Telnet` y `SSH` desde `PC-OPER` (`VLAN 10`) (`G.12`, `G.18`).

![Prueba segmentación corregida en PC-OPER](u4_05_segmentacion_pcoper.png)

* **Figura 9 (`u4_05_segmentacion_pcoper.png`):** Evidencia posterior a la corrección de la Brecha 3 en `PC-OPER` (`G.12`, `G.18`, `G.20`).

![Continuidad WMS por VPN desde PC-SUC](u4_09-1_continuidad_vpn_pcsuc.png)

* **Figura 10a (`u4_09-1_continuidad_vpn_pcsuc.png`):** Continuidad operacional del servicio `SRV-WMS` (`http://192.168.10.30`) desde la sucursal remota (`G.12`, `G.18`).

![Bloqueo IPS ICMP desde PC-SUC](u4_09-2_continuidad_vpn_pcsuc.png)

* **Figura 10b (`u4_09-2_continuidad_vpn_pcsuc.png`):** Bloqueo en línea de `ICMP` por `IPS-LOG` desde `PC-SUC` sin afectar el servicio HTTP (`G.18`).

![Aislamiento de invitados en PC-INV](u4_10_dmz_e_invitados.png)

* **Figura 11 (`u4_10_dmz_e_invitados.png`):** Aislamiento de `PC-INV` (`VLAN 60`) frente a `SRV-SIEM` con salida a Internet operativa (`G.12`, `G.18`).

![Eventos Syslog centralizados en SRV-SIEM](u4_11_syslog_siem_u4.png)

* **Figura 12 (`u4_11_syslog_siem_u4.png`):** Recepción de 13 eventos en `SRV-SIEM` provenientes de `R-LOG` (`192.168.30.1`), `SW-LOG` (`192.168.99.2`) y `R-BORDE` (`172.16.0.1`), incluyendo 4 alertas `%IPS-4-SIGNATURE: Sig:2004` (`G.15`, `G.18`).

### 5.3 Correcciones y recomendaciones (G.20)

| Incumplimiento detectado | Corrección aplicada | Resultado de la prueba repetida |
| :--- | :--- | :--- |
| **1. Acceso lateral no autorizado desde `VLAN 10` (`PC-OPER`) hacia `VLAN 99` y `VLAN 30` (Brecha 3 — `No cumple` inicial en `u4_01_brecha_pcoper.png`)** | Se creó y aplicó la ACL extendida `OPERACIONES_IN` en `R-LOG` (`interface GigabitEthernet0/1.10 in`) denegando `192.168.10.0/24` hacia `VLAN 99`, `30` y `60` y permitiendo retornos `established`/`echo-reply`. | **Cumple (`u4_05_segmentacion_pcoper.png`):** `ping 192.168.99.2` y `ping 192.168.30.10` ahora arrojan `100% loss` (`Destination host unreachable`), mientras `172.16.0.1` y `SRV-WMS` continúan operativos. |
| **2. Gestión remota abierta sin SSH/restricción y puertos físicos sin protección en `SW-LOG` (`u4_02_brecha_swlog.png`)** | Se habilitó `SSH v2` con `access-class 99 in` en `R-LOG`, `SW-LOG`, `R-BORDE` y `R-SUC`; se activó `port-security` en 5 puertos y `shutdown` en 21 puertos de `SW-LOG`. | **Cumple (`u4_03`, `u4_04`, `u4_07`):** SSH exclusivo desde `PC-ADMIN`, Telnet rechazado, 5 MACs `sticky` fijadas y 21 puertos en `administratively down`. |

#### Recomendaciones técnicas para controles que no pueden implementarse por completo en Packet Tracer

1. **Forzar SSH v2 exclusivo y Syslog seguro en `FW-LOG` (ASA físico / Firepower):** Dado que la emulación del ASA 5506-X en Packet Tracer rechazó `ssh version 2` y `logging host INSIDE 192.168.30.10`, en un entorno productivo se recomienda aplicar `ssh version 2` (eliminando SSHv1), activar `logging enable` con transporte **Syslog sobre TLS (TCP/6514)** hacia el SIEM y habilitar autenticación centralizada vía **TACACS+ / RADIUS** con MFA.
2. **Sincronización NTP autenticada en switches de capa 2 (`SW-LOG`):** Los eventos recibidos desde `192.168.99.2` en `SRV-SIEM` mostraron fecha de fábrica (`03.02.1993`) porque el Catalyst 2960 de Packet Tracer no soporta cliente NTP. En producción debe configurarse `ntp server 192.168.30.10` con autenticación MD5/SHA y `clock timezone` homologado para evitar desfases forenses.
3. **Respaldos cifrados (SCP/SFTP) en reemplazo de TFTP:** El protocolo `TFTP` utilizado en laboratorio transmite las configuraciones en texto claro sobre UDP/69. En producción se recomienda migrar a respaldos automatizados mediante **SCP/SFTP** o herramientas de gestión de configuración (Ansible/Oxidized) con control de versiones.
4. **Endurecimiento avanzado de capa 2 y firewall de próxima generación (NGFW):** Implementar **DHCP Snooping**, **Dynamic ARP Inspection (DAI)**, **BPDU Guard** en `SW-LOG` y migrar el IPS basado en firmas básicas de IOS hacia un **NGFW con inspección TLS/SSL** y actualización automática de firmas.

<div style="page-break-after: always;"></div>

## 6. Conclusiones

La auditoría integral ejecutada sobre la red de **Logística Integral SpA** demostró que contar con un perímetro funcional al cierre de la Unidad 3 no equivale a disponer de una infraestructura endurecida: el diagnóstico inicial evidenció ocho brechas críticas en administración de dispositivos, segmentación lateral interna, seguridad física de switches, monitoreo y respaldos.

Mediante la formalización de la política general, los cinco procedimientos estandarizados (`P1` a `P5`) y la implementación controlada de cambios en Packet Tracer, se logró eliminar Telnet, restringir la administración cifrada por SSH exclusivamente a la `VLAN 99`, bloquear el tráfico lateral desde `VLAN 10` hacia `VLAN 99` y `VLAN 30`, proteger los puertos de acceso de `SW-LOG` con *Port Security* y centralizar eventos y respaldos en `SRV-SIEM`, todo ello preservando al 100% la continuidad operacional del sistema `SRV-WMS` y del túnel VPN IPsec hacia la sucursal. Finalmente, la identificación transparente de los dos cumplimientos parciales derivados de limitaciones del simulador permitió formular recomendaciones técnicas concretas y accionables para un despliegue en producción.

---

## Referencias

* Cisco Systems. (2023). *Cisco ASA 5500-X Series Configuration Guide using the CLI* (Version 9.6). Cisco Press. https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/products-installation-and-configuration-guides-list.html
* Cisco Systems. (2024). *Cisco IOS Security Configuration Guide: Securing User Services and Device Management* (Release 15M&T). Cisco Press. https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_cfg/configuration/15-mt/sec-usr-cfg-15-mt-book.html
* International Organization for Standardization. (2022). *Information security, cybersecurity and privacy protection — Information security controls* (ISO/IEC Standard No. 27002:2022). https://www.iso.org/standard/75652.html
* National Institute of Standards and Technology. (2020). *Security and Privacy Controls for Information Systems and Organizations* (NIST Special Publication 800-53, Revision 5). U.S. Department of Commerce. https://doi.org/10.6028/NIST.SP.800-53r5
* Scarfone, K., & Mell, P. (2007). *Guide to Intrusion Detection and Prevention Systems (IDPS)* (NIST Special Publication 800-94). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-94

---

## Anexo: Declaración de uso de Inteligencia Artificial

En cumplimiento con los requisitos de entrega de la Evaluación Sumativa N.º 4, se declara el uso de herramientas de Inteligencia Artificial generativa en el desarrollo de este informe:

* **Herramienta utilizada:** Google Gemini (modelo Gemini 4 Neon).
* **Propósito de uso:** Apoyo en la revisión diagnóstica de los archivos `running-config` de la Unidad 3 para estructurar las brechas iniciales, validación de sintaxis de comandos Cisco IOS/ASA compatibles con Cisco Packet Tracer y apoyo en la redacción y formateo técnico del informe en Markdown según la plantilla oficial de la asignatura.
* **Cómo se verificó el trabajo:** Todos los comandos sugeridos fueron aplicados, probados y validados directamente en el archivo `.pkt` en **Cisco Packet Tracer**, verificando en consola los resultados reales de `show ip ssh`, `show access-lists`, `show port-security`, `show ip interface brief`, `show ssh`, pruebas de conectividad y bloqueo desde los hosts (`PC-ADMIN`, `PC-OPER`, `PC-INV`, `PC-SUC`) y la recepción efectiva de eventos `Syslog` y respaldos `TFTP` en `SRV-SIEM`. Las limitaciones encontradas en el simulador (`ssh version 2` y `logging host` en ASA, y ausencia de NTP en `SW-LOG`) fueron constatadas empíricamente y documentadas con transparencia en la sección 5.3.
