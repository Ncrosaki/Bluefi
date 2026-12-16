> ⚠️ **AVISO LEGAL:** Esta herramienta se ofrece estrictamente con fines educativos y de pruebas de seguridad autorizadas (por ejemplo, tareas de laboratorio universitario, tu propio hardware/redes, o entornos para los que tengas autorización explícita por escrito). El autor **no asume ninguna responsabilidad** por el mal uso, daños, actividad ilegal o consecuencias derivadas del uso de este software por parte de terceros. Al descargar, compilar, flashear o ejecutar este proyecto, **tú** asumes toda la responsabilidad de que tu uso sea legal y esté autorizado donde te encuentres.

![Banner de Bluefi](resourses/banner.svg)

# Bluefi

## Flasher Web

Flashea Bluefi a un ESP32 directo desde tu navegador, sin instalar Arduino IDE ni esptool: **[ncrosaki.github.io/BluefiInstaller](https://ncrosaki.github.io/BluefiInstaller/)**

¿Preferís flashear a mano con `esptool`? Los binarios precompilados (bootloader + tabla de particiones + app) estan publicados en la pagina de [Releases](https://github.com/Ncrosaki/Bluefi/releases) de este repo.

**[English](README.md) | [Español](README.es.md)**

Firmware personalizado para ESP32 y su consola de Python complementaria, para trabajo de laboratorio de seguridad inalambrica en 2.4 GHz: reconocimiento WiFi y ataques de deautenticacion/beacon spam, ademas de jamming de la banda de Bluetooth/2.4 GHz usando un par de radios nRF24L01. Construido desde cero despues de que el hardware objetivo resultara incompatible con el firmware Marauder.

---

## Que es

Bluefi se divide en dos partes que se comunican entre si por puerto serie:

- **`Firmware_bluefi.ino`** — corre en el ESP32. Ofrece un menu de texto por serial con dos modos independientes: un laboratorio WiFi (reconocimiento + ataques) y un modo de jamming BT/2.4 GHz controlado por dos modulos nRF24L01 externos. Arranca a 115200 baudios en modo nativo (legible por cualquier monitor serie, incluida la propia consola del flasher web) y sube automaticamente a 921600 baudios apenas se conecta `Bluefi_console.py` — y vuelve a bajar a 115200 cuando el script se desconecta (ver [Cambio de modo](#cambio-de-modo) mas abajo).
- **`Bluefi_console.py`** — un cliente de terminal en Python que habla con el ESP32 por el puerto serie. No es solo un monitor pasivo: dibuja tablas en vivo que se auto-refrescan (al estilo airodump), mantiene una barra de estado fija, guarda las redes descubiertas en disco, y convierte volcados de paquetes crudos en archivos `.pcap` reales para Wireshark.

## Hardware

- 1x placa de desarrollo ESP32
- 2x modulos nRF24L01(+), cableados en dos buses SPI separados:

| Modulo | Bus | CE | CSN | SCK | MOSI | MISO |
|---|---|---|---|---|---|---|
| Mod1 | HSPI | 16 | 15 | 14 | 13 | 12 |
| Mod2 | VSPI | 22 | 21 | 18 | 23 | 19 |

## Funcionalidades del firmware

### Laboratorio WiFi (`w`)

**Reconocimiento**
- `scan` — escaneo continuo de redes, auto-refresco cada 4s
- `red <n>` — selecciona una red objetivo por indice (fija su BSSID/canal y empieza el sniffing pasivo)
- `list` — listado en vivo de clientes de la red seleccionada (auto-refresco cada 2s), construido parseando pasivamente el direccionamiento de tramas 802.11 (modo promiscuo)
- `sel <n>` — selecciona un cliente objetivo de la lista

**Ataques** (requieren red + cliente seleccionados)
- `burst [n]` — rafaga de deautenticacion acotada (200 tramas por defecto), enviada tanto AP→cliente como cliente→AP
- `start` — deautenticacion continua hasta detenerla
- `beacon` — beacon spam: transmite SSIDs falsos de una lista rotativa, cada uno desde una MAC aleatoria y administrada localmente
- `ms <80-1000>` — intervalo de transmision en ms (minimo 80 ms para evitar saturar la cola de transmision del ESP32 — ver Problemas Conocidos)
- `ch <1-13>` — fija el canal WiFi manualmente
- `stop` — detiene cualquier ataque o auto-refresco activo

**Captura**
- `sniff` — activa/desactiva un log en consola de tipos/subtipos de trama sniffeados y RSSI
- `pcap` — inicia/detiene la captura cruda 802.11 a SPIFFS (`/capture.pcap`), filtrada al BSSID objetivo cuando hay uno seleccionado
- `hex` — vuelca el archivo pcap capturado como hex por serial, para que la consola de Python reconstruya un archivo `.pcap` real en la maquina host

Las tramas de deauth y beacon spam se inyectan con `esp_wifi_80211_tx()`, con la verificacion de sanidad de tramas crudas del IDF deshabilitada (`ieee80211_raw_frame_sanity_check` retorna 0) para permitir la inyeccion de tramas arbitrarias.

### Modo BT / 2.4 GHz (`b`)

Esto no es un ataque al protocolo Bluetooth — es jamming de banda ancha del espectro ISM de 2.4 GHz (que es donde opera el salto de frecuencia de Bluetooth), logrado poniendo los dos radios nRF24L01 en un estado de transmision de portadora constante y barriendo canales.

- `1` — modo de barrido 1: canales 0–14
- `2` — modo de barrido 2: canales 2–79, paso 2 (cubre toda la banda ISM)
- `s` — detener transmision
- `e` — ver estado actual
- `r` — verificar si ambos modulos nRF24 responden por SPI (chequeo de cableado/soldadura)
- `m` — mostrar el menu

### Cambio de modo

El firmware siempre arranca en modo **NATIVO** a 115200 baudios — el valor universal por defecto de cualquier herramienta serie, asi el ESP32 siempre esta usable de inmediato desde un monitor cualquiera o la consola del flasher web, sin ningun paso previo. Nunca hace falta un reset ni un comando manual para llegar ahi: no se guarda nada entre arranques, asi que un power-cycle o un reflasheo siempre vuelven a este mismo estado.

`Bluefi_console.py` lo sube automaticamente: al conectarse, manda `script_on`, el firmware responde y cambia a modo **SCRIPT** @ 921600 baudios (suficientemente rapido para que el volcado `hex` sea practico); al salir (incluso si se cae por un error) manda `script_off` para devolver la placa a NATIVO @ 115200, dejandola lista para quien la use despues.

### Reporte de estado

Ambos modos imprimen un resumen de estado de una linea tras cada comando (red/cliente objetivo/ataque activo para WiFi; estado de TX/modo/canal/salud de radios para BT), que la consola de Python parsea para alimentar su barra de estado en vivo — el firmware nunca necesita ser consultado para esto.

## Consola de Python (`Bluefi_console.py`)

- Cliente serial, con hilos: un hilo lector parsea la salida del firmware, un hilo vigilante empuja al firmware a reimprimir su menu si tarda en hacerlo (BT necesita mas margen porque la inicializacion de radios bloquea por ~800ms), y un hilo actualizador mantiene viva la barra de estado.
- **Handshake de modo automatico**: manda `script_on` al conectarse y `script_off` al salir/si se cae — ver [Cambio de modo](#cambio-de-modo) mas arriba.
- **Tablas en vivo**: los resultados de scan WiFi y listado de clientes se redibujan en el mismo lugar (sin ensuciar el scrollback) mientras esta en modo vivo; presiona `q` o escribe `stop` para volver al prompt.
- **Reconocimiento persistente, a prueba de caidas**: cada ciclo de escaneo completo se agrega como su propio bloque con marca de tiempo a `redes_detectadas.txt` — nunca se sobrescribe nada, asi que el archivo funciona ademas como historial completo de la sesion. Corre `redes` para imprimir solo el bloque mas reciente (el que tiene los indices todavia validos para `red <n>` en este momento), no todo el archivo acumulado.
- **Barra de estado fija**: las dos filas superiores de la terminal se reservan (via una region de scroll VT100) para una linea de estado en vivo — en negrita, y coloreada solo por significado (rojo = un ataque esta transmitiendo de verdad, azul = reconocimiento/auto-refresco en curso, sin color en los demas casos). Se alterna con `barra`.
- **Reconstruccion de PCAP**: captura automaticamente el volcado hex del firmware, elimina ruido no-hexadecimal, y escribe un `capture.pcap` real en disco, listo para abrir en Wireshark.
- Comandos locales (nunca enviados al ESP32): `redes`, `clear`/`cl`, `barra`/`status`, `exit`/`salir`/`q`.

## Uso

```bash
python3 Bluefi_console.py /dev/ttyUSB0
```
(usa `/dev/ttyUSB0` por defecto si no se da puerto — edita `PORT` al inicio del script si el tuyo es distinto)

En el menu principal del ESP32, elige `w` para WiFi o `b` para BT. Escribe `menu`/`m` en cualquier momento para reimprimir la lista de comandos del modo actual.

## Problemas conocidos / limitaciones

- **Jamming BT — bug de PLL "pegada" (arreglado):** `stopConstCarrier()` de la libreria nRF24 limpia los bits de onda continua *antes* de bajar CE, al reves de lo que varios clones nRF24 necesitan para dejar la PLL en un estado limpio. Sin este arreglo, el primer `startConstCarrier()` de una sesion funcionaba, pero un segundo arranque tras un stop fallaba en re-enganchar. Se soluciono reconfigurando completamente el radio (equivalente a un `begin()` nuevo, incluyendo re-fijar la potencia maxima de TX) en cada stop, en vez de solo alternar el bit de encendido.
- **Jamming BT — potencia de señal al cambiar de modo:** `startConstCarrier()` alterna internamente un registro de caracteristicas en cada llamada; llamarlo un numero impar de veces sin un stop en medio deja ese registro en el estado incorrecto y debilita la portadora. Mitigado forzando un stop/reinit completo antes de cambiar entre modo 1 y modo 2. Puede quedar una diferencia muy leve de potencia/ruido respecto al primer arranque de una sesion.
- **Barrido en modo 2 de BT:** se han observado artefactos ocasionales de salto de canal durante el barrido de paso 2 entre 2–79 bajo condiciones reales de hardware y timing.
- **Intervalo de TX de deauth:** valores por debajo de ~80ms pueden saturar la cola interna de TX del ESP32 (`error 257`); el firmware limita el intervalo configurable a 80–1000ms por esta razon.
- **Precision de deteccion de clientes:** la deteccion de clientes es completamente pasiva (parseo de direcciones de tramas sniffeadas cerca del BSSID objetivo) — un cliente que permanezca en silencio durante toda la ventana de observacion no aparecera.
- Probado contra hardware incompatible con Marauder; no validado contra otras placas ESP32 ni clones de nRF24 mas alla de los del autor.

## Contexto del proyecto

Originalmente planeado alrededor del firmware Marauder, que resulto ser incompatible con el hardware disponible — el firmware aqui presente se construyo desde cero para cumplir los mismos requisitos del laboratorio (reconocimiento pasivo, deauth/beacon spam contra un AP objetivo, y jamming BT/2.4GHz contra un dispositivo objetivo), con la consola de Python construida para hacer utilizable en tiempo real el flujo de trabajo por puerto serie.
