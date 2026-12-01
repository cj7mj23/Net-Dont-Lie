# Net Don't Lie (NDL)

Herramienta **portable** de diagnóstico y análisis de red para Windows 10/11.
Un único `NetDontLie.exe` (~7,3 MB), sin instalación ni dependencias: usa .NET Framework 4.8,
que ya viene con Windows. Sin empaquetadores ni ofuscadores, con datos de versión y manifiesto
`asInvoker` (no pide administrador al arrancar).

## Descarga

Descarga el zip de la última versión en **[Releases](../../releases/latest)**, extráelo y abre `NetDontLie.exe`.
Cada versión publica el SHA-256 del ejecutable para que puedas comprobar que no se ha alterado
(en PowerShell: `Get-FileHash NetDontLie.exe`).

## Qué incluye

| Parte | Qué hace |
|---|---|
| **Panel principal** (siempre visible) | Bajada/subida en tiempo real y gráfica de 2 min (adaptador automático o a elegir), picos; latencia cada segundo a puerta de enlace, DNS, 1.1.1.1 y 8.8.8.8 (configurable) con media, pérdida y minigráfica; IP pública de salida con proveedor y ubicación (avisa si cambia); IP local, GW y DNS. |
| **Adaptadores** | Todos los adaptadores con IPv4, GW, DNS, DHCP, MAC, velocidad; detalle completo (servidor DHCP, concesión, IPv6, MTU…). Cambiar a DHCP o IP estática (con IP adicionales), puerta de enlace y DNS; renovar/liberar DHCP, vaciar caché DNS, activar/desactivar adaptador. Muestra los comandos `netsh` y pide confirmación antes de aplicar. |
| **Escáner** | Escaneo por rangos (`192.168.1.0/24`, `192.168.1.1-254`, `10.0.0.10-10.0.0.50`, varios separados por comas; botón *Mi red*). Descubre equipos por ping y ARP (en la red local encuentra también los que no responden a ping) y obtiene **IP, MAC, fabricante** (registro OUI del IEEE incluido en el .exe, funciona sin Internet), **nombre DNS**, **nombre NetBIOS y grupo/dominio**, sistema probable por TTL y **puertos abiertos**. Perfiles de puertos (básicos, web, gestión de red, Windows, impresoras, cámaras, bases de datos, 1-1024) o personalizados (`22,80,8000-8100`). Exporta a **CSV** (Excel) e **informe HTML**. Clic derecho en un equipo: ping, traza, abrir web, SSH/Telnet, RDP, carpetas compartidas, analizar 1-1024 o todos sus puertos, copiar IP/MAC. |
| **Ping** | Continuo o N paquetes; intervalo, tamaño, timeout, TTL, no fragmentar, IPv6. Mín/med/máx, pérdida, jitter y gráfica. Exporta a CSV. |
| **Traza (MTR)** | Al estilo WinMTR: un hilo por salto, estadísticas por salto al instante (pérdida, última, mín/med/máx, desviación, jitter), detecta saltos con varias IP, gráfica del salto seleccionado, copiar como texto o CSV. Solo IPv4. |
| **Puerto TCP (paping)** | Conexión TCP continua a host:puerto con tiempo de handshake, distingue rechazado / filtrado / inalcanzable, estadísticas y gráfica. |
| **nslookup** | Consulta A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, SRV, CAA o ANY contra el DNS del sistema u otro servidor (UDP, o TCP si se trunca o se pide). Una IP hace búsqueda inversa. «Comparar servidores» lanza la consulta contra tu DNS y varios públicos y avisa si no coinciden. |
| **Captura** | Analizador al estilo Wireshark. Con **Npcap** instalado: captura completa (Ethernet, ARP, IPv6, promiscuo, filtro BPF). Sin Npcap: modo básico con sockets de Windows (administrador, solo IPv4). Decodifica Ethernet/VLAN, ARP, IPv4/IPv6, ICMP/ICMPv6, IGMP, TCP, UDP, DNS/mDNS/LLMNR/NBNS, DHCP, NTP, HTTP, TLS (con SNI), SSDP, QUIC, SSH, SMB, RDP y protocolos de texto. Árbol de detalle con resaltado de bytes en el volcado hexadecimal, filtro de visualización estilo Wireshark, seguir flujo TCP, resumen (protocolos, equipos, conversaciones) y abrir/guardar `.pcap`. |
| **Terminal** | Conexiones **SSH**, **Telnet** y **puerto serie** en pestañas, con terminal compatible xterm (colores, top, nano, mc, menús de equipos de red). Sesiones guardadas como PuTTY (contraseña opcional cifrada con DPAPI para tu usuario de Windows), importación de sesiones de PuTTY, huella del servidor SSH comprobada en cada conexión (aviso si cambia). Lista de **puertos COM detectados** con su nombre (p. ej. «USB-SERIAL CH340»), que se actualiza sola al conectar o quitar adaptadores. Serie: velocidad, bits, paridad, parada, control de flujo, eco local, Enter CR/LF/CRLF y *Enviar Break*. Botón **Administrador de dispositivos**. Seleccionar copia, clic derecho pega, Mayús+RePág/AvPág recorre el historial, *Guardar registro*. |
| **Apariencia** | Temas Claro, Oscuro y Azul noche (menú *Ver → Tema*, botón *Ajustes…* del panel o barra inferior) y editor de tema con todos los colores personalizables. |

Atajos: doble clic en un recuadro de latencia → traza a ese destino; clic derecho → ping.
En Adaptadores, clic derecho → ping o traza a la puerta de enlace.

## Primeros pasos

1. Copia `NetDontLie.exe` a cualquier carpeta (escritorio, USB…) y ábrelo con doble clic.
   - Si lo has descargado de Internet o del correo y SmartScreen avisa: *Más información → Ejecutar de todas formas*,
     o antes *clic derecho → Propiedades → Desbloquear*. Por USB o red interna no suele avisar.
2. **Panel principal**: en unos segundos deben moverse las cifras de ↓/↑ (abre un vídeo para verlo subir),
   los cuatro recuadros de latencia deben ponerse en verde con su valor en ms, y debe salir tu IP pública.
3. **Adaptadores**: selecciona tu adaptador y comprueba IP, GW y DNS. Prueba un cambio inocuo, por ejemplo
   en un adaptador secundario o poniendo DNS 1.1.1.1 / 8.8.8.8 → *Aplicar cambios…* → confirmar → aceptar el aviso UAC.
   Después vuelve a *DNS automáticos* y aplica de nuevo.
4. **Ping**: `8.8.8.8`, Enter. Prueba también un destino que no responda para ver la pérdida en rojo.
5. **Traza (MTR)**: `google.es`, Enter. Los saltos deben aparecer en 1–2 s y sus cifras actualizarse cada segundo.
6. **Puerto TCP**: `google.es:443` (conecta, en verde) y `google.es:23` (tiempo agotado).
7. **nslookup**: `google.com` tipo MX; luego *Comparar servidores*.
8. **Captura**: elige tu adaptador → *Iniciar captura*, navega un poco y prueba los filtros `dns`, `tls.sni contains google`, `!arp`.
   Selecciona un paquete HTTP o TCP → *Seguir flujo TCP*. Guarda en `.pcap` y ábrelo en Wireshark si quieres comparar.
9. **Terminal**: *Conexión rápida* `usuario@equipo` (SSH) y acepta la huella. Conecta un cable USB‑serie: debe aparecer
   solo en *Puertos COM detectados* (en verde). Doble clic → elige fabricante (p. ej. Aruba AOS-CX 115200) o velocidad → *Conectar* → pulsa Enter. Clic derecho en el puerto: «Conectar como Cisco/Aruba/…» directo.
10. **Escáner**: pulsa *Mi red* → *Escanear*. Comprueba MAC, fabricante y puertos; prueba *Exportar CSV* e *Informe HTML*,
    y clic derecho en un equipo → *Abrir en el navegador* o *Analizar puertos 1-1024*.
11. **Apariencia**: menú *Ver → Tema* (o botón *Ajustes…* del panel) para cambiar a oscuro; *Ver → Editar tema…* (Ctrl+T) para personalizar colores.

Si algo falla, abre una [incidencia](../../issues) con una captura de pantalla del mensaje.

## Notas

- **Ajustes** (botón *Ajustes…* del panel): destinos de latencia (`{gateway}` y `{dns}` se detectan solos) y
  servicio de IP pública. Se guardan en `NetDontLie.ini` junto al exe; si esa carpeta no es escribible,
  en `%APPDATA%\NetDontLie`. Si no se toca nada, no escribe ningún fichero.
- **IP pública**: una petición GET a `ipinfo.io` (alternativas: `api.ipify.org`, `icanhazip.com`). No se envía ningún dato del equipo.
  Se puede desactivar en Ajustes.
- **Elevación**: la app arranca como usuario normal. Al aplicar un cambio de red se relanza a sí misma con
  UAC solo para ejecutar esos `netsh`/`ipconfig` (lista cerrada de comandos permitidos) y se cierra.
  Desde la barra inferior se puede reiniciar entera como administrador.
- **Antivirus**: binario .NET normal, sin empaquetar ni ofuscar, sin descargas de código ni scripts ocultos.
  Las librerías de SSH (SSH.NET 2026.0.0 y BouncyCastle) van incrustadas tal cual como recursos del .exe y se cargan al usarse.
  Para eliminar del todo los avisos de SmartScreen hace falta firmarlo con un certificado de firma de código
  (se puede hacer desde Linux con `osslsigncode`).

## Compilar desde el código

**En Windows** (con el [SDK de .NET 10](https://dotnet.microsoft.com/download)):

```bash
dotnet build src/NetDontLie -c Release -o out
```

**En Linux o macOS** (solo hace falta Docker):

```bash
./build.sh
```

Ambos generan `out/NetDontLie.exe`. Las librerías de SSH se descargan de NuGet y se incrustan en el exe al compilar.
El icono se regenera con `python3 tools/make_icon.py src/NetDontLie/ndl.ico` y la base de fabricantes con
`python3 tools/update_oui.py oui.csv mam.csv oui36.csv` (CSV oficiales del registro OUI del IEEE).

Cada versión etiquetada (`v1.3.1`…) se compila automáticamente en GitHub Actions y se adjunta a Releases.

## Hoja de ruta

- ✅ Panel principal, adaptadores, ping, traza MTR, TCPing.
- ✅ 1.1: captura de paquetes, nslookup, temas (claro/oscuro/editable).
- ✅ 1.2: terminal SSH/Telnet/serie con sesiones guardadas y puertos COM.
- ✅ 1.3: escáner de red (IP, MAC, fabricante, nombre, NetBIOS, puertos) con exportación CSV/HTML.
- Editor de hosts y known_hosts (incluye claves de PuTTY).
- Radar Wi‑Fi (redes, señal, canales, BSSID y roaming, diagnóstico).
- Extras: conexiones activas por proceso, tablas ARP/rutas, calculadora de subredes, Wake‑on‑LAN, TLS, whois.

## Licencia

[MIT](LICENSE) © 2026 Maverick. Componentes de terceros y sus licencias en [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Úsala solo en redes que administres o en las que tengas permiso: escanear o capturar tráfico de redes ajenas puede ser ilegal.
