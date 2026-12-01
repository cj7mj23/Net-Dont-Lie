<p align="center"><img src="docs/icono.png" width="128" alt="Logo de Net Don't Lie"></p>

<h1 align="center">Net Don't Lie</h1>

<p align="center">
<b>La navaja suiza de red para Windows, en un solo .exe.</b><br>
Escáner, ping, traza MTR, captura de paquetes, SSH/Telnet/serie y mucho más, sin instalar nada.
</p>

<p align="center">
<a href="https://github.com/cj7mj23/Net-Dont-Lie/releases/latest"><img src="https://img.shields.io/github/v/release/cj7mj23/Net-Dont-Lie?label=descargar&color=13895c" alt="Última versión"></a>
<a href="https://github.com/cj7mj23/Net-Dont-Lie/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/cj7mj23/Net-Dont-Lie/build.yml?label=compilaci%C3%B3n" alt="Compilación"></a>
<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4" alt="Windows 10 y 11">
<a href="LICENSE"><img src="https://img.shields.io/github/license/cj7mj23/Net-Dont-Lie?label=licencia" alt="Licencia MIT"></a>
</p>

## ¿Por qué Net Don't Lie?

Cuando algo falla en la red, sueles acabar abriendo cinco programas distintos: un escáner de IP, WinMTR,
PuTTY, Wireshark, `nslookup` en una consola… **NDL los reúne en una sola ventana**, con datos en vivo y sin instalación.

- **Portable de verdad:** un único `NetDontLie.exe`. Cópialo a un USB y úsalo en cualquier equipo con Windows 10/11.
- **Sin dependencias:** usa .NET Framework 4.8, que ya viene con Windows.
- **Limpio:** sin empaquetadores, ofuscadores ni descargas ocultas. El código está aquí y GitHub compila cada versión.
- **Sin administrador para arrancar:** solo pide permiso (UAC) cuando cambias la configuración de red.
- **Funciona sin Internet:** la base de fabricantes de tarjetas de red viene incluida.
- **Claro, oscuro o a tu gusto:** temas con editor de colores.

## Descarga

1. Descarga `NetDontLie-x.y.z.zip` de la **[última versión](https://github.com/cj7mj23/Net-Dont-Lie/releases/latest)**.
2. Clic derecho en el zip → *Propiedades* → marca **Desbloquear** → *Aceptar*.
3. Extrae y abre `NetDontLie.exe`. Si SmartScreen avisa: *Más información → Ejecutar de todas formas*.

Cada versión publica el SHA-256 del ejecutable en `SHA256SUMS.txt`, para que compruebes que no se ha alterado
(en PowerShell: `Get-FileHash NetDontLie.exe`).

## Funciones en detalle

| Parte | Qué hace |
|---|---|
| **Panel principal** (siempre visible) | Bajada/subida en tiempo real y gráfica de 2 min (adaptador automático o a elegir), picos; latencia cada segundo a la puerta de enlace, al DNS y a destinos de Internet configurables con media, pérdida y minigráfica; IP pública de salida con proveedor y ubicación (avisa si cambia); IP local, GW y DNS. |
| **Adaptadores** | Todos los adaptadores con IPv4, GW, DNS, DHCP, MAC, velocidad; detalle completo (servidor DHCP, concesión, IPv6, MTU…). Cambiar a DHCP o IP estática (con IP adicionales), puerta de enlace y DNS; renovar/liberar DHCP, vaciar caché DNS, activar/desactivar adaptador. Muestra los comandos `netsh` y pide confirmación antes de aplicar. |
| **Escáner** | Escaneo por rangos en notación CIDR, de inicio a fin o en lista; el botón *Mi red* rellena la red de tu adaptador. Descubre equipos por ping y ARP (en la red local encuentra también los que no responden a ping) y obtiene **IP, MAC, fabricante** (registro OUI del IEEE incluido en el .exe, funciona sin Internet), **nombre DNS**, **nombre NetBIOS y grupo/dominio**, sistema probable por TTL y **puertos abiertos**. Perfiles de puertos (básicos, web, gestión de red, Windows, impresoras, cámaras, bases de datos, 1-1024) o personalizados. Exporta a **CSV** (Excel) e **informe HTML**. Clic derecho en un equipo: ping, traza, abrir web, SSH/Telnet, RDP, carpetas compartidas, analizar 1-1024 o todos sus puertos, copiar IP/MAC. |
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

1. Abre `NetDontLie.exe`. El panel superior empieza a mostrar al momento el tráfico, las latencias y tu IP pública.
2. Elige una pestaña según lo que necesites:
   - **Adaptadores** para ver o cambiar la IP, la puerta de enlace y los DNS.
   - **Escáner** → *Mi red* → *Escanear* para ver qué equipos hay en tu red.
   - **Ping**, **Traza (MTR)** o **Puerto TCP** para comprobar si llegas a un equipo o servicio y dónde se pierde.
   - **nslookup** para revisar registros DNS o comparar servidores.
   - **Captura** para ver el tráfico paquete a paquete. Para la captura completa, instala antes [Npcap](https://npcap.com).
   - **Terminal** para conectarte por SSH, Telnet o cable de consola (puerto serie).
3. Casi todo tiene menú con clic derecho: desde un equipo del escáner o de una latencia puedes lanzar ping, traza, SSH, etc.
4. *Ver → Tema* cambia a modo oscuro; *Ver → Editar tema…* (Ctrl+T) permite personalizar los colores.

Si algo falla, abre una [incidencia](https://github.com/cj7mj23/Net-Dont-Lie/issues) con una captura de pantalla del mensaje.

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
  Las versiones firmadas se indican en las notas de cada Release (ver *Code signing policy*).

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
El icono se regenera con `python3 tools/make_icon.py src/NetDontLie/ndl.ico bicolor docs/icono.png` y la base de fabricantes con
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

## Privacidad

Net Don't Lie no tiene telemetría, no recoge estadísticas de uso ni envía datos tuyos o de tu equipo a nadie.
Solo hace estas conexiones automáticas, necesarias para el diagnóstico, y todas se pueden cambiar o desactivar:

- **IP pública:** al abrirse y cada pocos minutos, una petición a `ipinfo.io` (o al servicio que elijas en *Ajustes*). Se desactiva en *Ajustes*.
- **Latencias del panel:** ping a la puerta de enlace, a tu DNS y a los destinos configurados en *Ajustes*.
- **Latencia de DNS:** una consulta DNS de prueba a tus servidores DNS.

Todo lo demás (escaneos, pings, trazas, consultas, capturas, conexiones SSH/Telnet) solo ocurre cuando tú lo pides.
Los ajustes y las sesiones guardadas se quedan en tu equipo; las contraseñas guardadas se cifran con DPAPI para tu usuario de Windows.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).
*(Solicitud en trámite: hasta que se apruebe, los ejecutables publicados no van firmados.)*

- **Autor, revisor y aprobador de cada firma:** Maverick ([@cj7mj23](https://github.com/cj7mj23)).
- Solo se firman ejecutables compilados por GitHub Actions a partir del código de este repositorio.
  Cada firma se aprueba a mano antes de publicar la versión.
- Los cambios de otras personas se revisan antes de incorporarlos.

## Licencia

[MIT](LICENSE) © 2026 Maverick. Componentes de terceros y sus licencias en [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Úsala solo en redes que administres o en las que tengas permiso: escanear o capturar tráfico de redes ajenas puede ser ilegal.
