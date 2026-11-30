# Informe de Análisis Forense de Red: Nematodos

**Plataforma:** The Hackers Labs  
**Archivo analizado:** `nematodos.pcap`  
**Herramienta principal:** Wireshark  

---

## Resumen de la Investigación

Análisis forense de tráfico de red sobre la captura `Nematodos.pcap` para identificar un equipo comprometido dentro de un entorno corporativo Windows, reconstruir la cadena de infección (sitio comprometido $\rightarrow$ campaña *FakeUpdate/ZPHP*) y localizar la infraestructura de Comando y Control (C2) del malware **NetSupport RAT**.

---

## Resolución de Preguntas

### 1. ¿Cuál es la dirección IP del host infectado?
* **Filtro utilizado:** `http or dns`
* **Análisis:** Al filtrar el tráfico HTTP y DNS se observa que todo el flujo de consultas externas y respuestas del servidor DNS interno (`10.11.26.3`) converge en un único equipo cliente dentro de la red local.
* **Respuesta:** `10.11.26.183`

![Identificación de la IP del host infectado](./media/nematodos_1.png)

---

### 2. ¿Cuál es la dirección MAC del host infectado?
* **Filtro utilizado:** `http or dns`
* **Análisis:** Seleccionando un paquete dirigido a la víctima (por ejemplo, el paquete `Frame 2` con destino `10.11.26.183`) y desplegando la capa **Ethernet II**, se obtiene la dirección física asignada a la interfaz de red Intel del equipo.
* **Respuesta:** `d0:57:7b:ce:fc:8b`

![Identificación de la dirección MAC](./media/nematodos_2.png)

---

### 3. ¿Cuál es el HostName del equipo de la víctima?
* **Filtro utilizado:** `nbns or llmnr`
* **Análisis:** Al inspeccionar los paquetes de registro del protocolo **NetBIOS Name Service (NBNS)** emitidos por `10.11.26.183` hacia la dirección de broadcast (`10.11.26.255`), en el paquete `Frame 69` dentro de la sección **Queries** se identifica el nombre del equipo.
* **Respuesta:** `DESKTOP-B8TQK49`

![Identificación del Hostname mediante NBNS](./media/nematodos_3.png)

---

### 4. ¿Cuál es el nombre de la cuenta del usuario de Windows infectado?
* **Filtro utilizado:** `kerberos.CNameString`
* **Análisis:** Filtrando los tickets de autenticación Kerberos intercambiados entre el Controlador de Dominio (`10.11.26.3`) y la víctima (`10.11.26.183`), se selecciona el paquete `Frame 235` (`TGS-REP`). Al desplegar `Kerberos > tgs-rep > cname > cname-string` aparece el nombre de usuario en texto claro.
* **Respuesta:** `oboomwald`

![Identificación del usuario mediante Kerberos TGS-REP](./media/nematodos_4.png)

---

### 5. ¿Cuál es el dominio malicioso usado en la infección (FakeUpdate/ZPHP)?
* **Filtro utilizado:** `ip.addr == 10.11.26.183 && dns.qry.name`
* **Análisis:** Ordenando cronológicamente las consultas DNS de la víctima, en los paquetes `Frame 1332` y `1333` (`t = 35.68s`) se detecta la resolución del dominio malicioso asociado a la campaña **FakeUpdate/ZPHP**, resuelto a la IP `193.42.38.139`.
* **Respuesta:** `modandcrackedapk.com`

![Detección del dominio malicioso FakeUpdate/ZPHP](./media/nematodos_5.png)

---

### 6. ¿Cuál es el sitio probablemente comprometido?
* **Filtro utilizado:** `ip.addr == 10.11.26.183 && dns.qry.name`
* **Análisis:** Revisando el tráfico DNS inmediatamente anterior a la redirección maliciosa (`t = 32.83s`, paquetes `Frame 1173` y `1174`), se identifica el dominio legítimo que el usuario visitó inicialmente y que actuó como intermediario (*redirector*) hacia `modandcrackedapk.com` casi 3 segundos después.
* **Respuesta:** `classicgrand.com`

![Detección del sitio web comprometido](./media/nematodos_6.png)

---

### 7. ¿Cuál es la IP (URL completa del C2) del malware?
* **Filtro utilizado:** `ip.src == 10.11.26.183 && http.request`
* **Análisis:** A partir del paquete `Frame 20340` (`t = 67.39s`), el equipo comprometido inicia peticiones `POST` periódicas cada 60 segundos (*beaconing*) mediante HTTP sin cifrar sobre el puerto `443`. Al inspeccionar la capa **Hypertext Transfer Protocol**, se confirma el `User-Agent: NetSupport Manager/1.3` (característico de **NetSupport RAT**) y la URL completa del servidor de Comando y Control.
* **Respuesta:** `http://194.180.191.64/fakeurl.htm`

![Identificación de la URL del C2 de NetSupport RAT](./media/nematodos_7.png)

---

## Conclusión y Evidencia de Finalización

Se reconstruyó la cadena de compromiso desde la visita inicial al sitio vulnerado (`classicgrand.com`), la redirección hacia el dominio malicioso de la campaña FakeUpdate/ZPHP (`modandcrackedapk.com`) y la posterior infección del equipo `DESKTOP-B8TQK49` (`10.11.26.183`, usuario `oboomwald`) con **NetSupport RAT**, estableciendo comunicación C2 con `http://194.180.191.64/fakeurl.htm`.

![Reto Nematodos completado](./media/nematodos_fin.png)
