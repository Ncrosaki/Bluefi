import os
import re
import sys
import time
import shutil
import threading
import atexit
import serial


def is_windows() -> bool:
    """True en Windows (CMD, PowerShell o Python UCRT64); False en Linux."""
    return os.name == "nt"


IS_WINDOWS = is_windows()

if IS_WINDOWS:
    import msvcrt
    # activa las secuencias ANSI en la consola clasica (sin abrir cmd.exe,
    # que protesta si el script esta en una ruta de red)
    import ctypes
    _k32 = ctypes.windll.kernel32
    _out = _k32.GetStdHandle(-11)
    _mode = ctypes.c_ulong()
    if _k32.GetConsoleMode(_out, ctypes.byref(_mode)):
        _k32.SetConsoleMode(_out, _mode.value | 0x0004)
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
else:
    import termios
    import tty
    import select


# --- Teclado: unica parte que cambia segun el sistema ---
def enter_key_mode(fd):
    """Modo tecla por tecla. Devuelve lo necesario para restaurarlo."""
    if IS_WINDOWS:
        return None  # msvcrt ya lee tecla por tecla
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    return old


def restore_key_mode(fd, old):
    if not IS_WINDOWS:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def key_available(timeout):
    if not IS_WINDOWS:
        return bool(select.select([sys.stdin], [], [], timeout)[0])
    deadline = time.monotonic() + timeout
    while True:
        if msvcrt.kbhit():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def read_key():
    if not IS_WINDOWS:
        return sys.stdin.read(1)
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):  # flechas, F1, etc: se descartan
        msvcrt.getwch()
        return "\x00"
    return ch


try:
    from serial.tools import list_ports
except ImportError:
    list_ports = None  # pyserial sin el submodulo tools (muy raro, pero no debe romper el programa)

BAUD = 921600  # Baud de operacion normal en modo SCRIPT (el firmware arranca
                # siempre a 115200 y sube a esto recien despues de elegir modo;
                # ver confirm_bluefi_device()/main() para el detalle del handshake)
PCAP_OUT = "capture.pcap"
REDES_TXT_PATH = "redes_detectadas.txt"  # archivo en disco con TODAS las redes vistas hasta ahora

# Mensajes de motivo cuando un puerto NO se confirma como Bluefi (usado tanto
# en la busqueda automatica como en la eleccion manual con ruta por argumento).
REASON_MSG = {
    "busy": "Puerto en uso por otro programa (la consola serie de la pagina web, otra terminal, el Monitor Serie del IDE, etc).",
    "no_response": "Firmware de Bluefi no cargado en ese puerto.",
}

# Cada cuanto se vuelve a pedir el estado actual, sistema, tarjetas NRF,
# HSPI y VSPI mientras se esta parado en el menu BT, sin que el usuario
# tenga que pedirlo a mano. Ver bt_status_poller() mas abajo.
BT_POLL_INTERVAL = 60.0
# Comando unificado ('r'): consulta estado actual, sistema, tarjetas NRF,
# HSPI y VSPI (unifica 'e' y 'r').
BT_STATUS_POLL_COMMANDS = [b"r"]


class SerialDisconnected(Exception):
    """Señal interna: se detecto que se perdio la conexion serie mientras
    se esperaba un comando del usuario (ver read_command_line() y el bucle
    principal en main())."""
    pass


capturing_hex = False
hex_chunks = []

collecting_scan = False
current_scan_rows = []
accumulated_aps = {}  # bssid -> (idx, ch, rssi, bssid, ssid) -- SOLO para la vista EN VIVO (render_live_scan)
# Filas del ULTIMO escaneo completado tal como las reporto el ESP32 (mismo
# idx que el ESP32 tiene vigente ahora mismo para 'red <n>'). A diferencia
# de accumulated_aps, esto NUNCA mezcla indices de escaneos distintos: se
# reemplaza entero cada vez que un ciclo de escaneo termina.
last_completed_block_rows = []
last_completed_block_ts = None
live_scan_mode = False
scan_refresh_count = 0
last_scan_time_str = "--:--:--"
last_scan_ch = "?"
last_scan_mode = "AUTO_SCAN"

collecting_clients = False
current_client_rows = []
live_client_mode = False

current_ui_menu = "MAIN"  # "MAIN", "WIFI", "BT"
menu_loaded_for_state = False
# Hasta que momento (time.monotonic()) hay que SEGUIR TRAGANDO lineas nuevas
# sin imprimirlas, justo despues de volver a MAIN con 'z'. Ver la nota junto
# a "REGRESANDO AL MENU PRINCIPAL" en serial_reader() para el por que.
suppress_banner_until = 0.0
# Bandera para limpiar la terminal una vez que llego el primer bloque de
# estado/HSPI/VSPI/estado al entrar a BT, dejando la terminal limpia con el menu.
bt_initial_clear_pending = False
bt_initial_clear_deadline = 0.0
# Modo de consola que el ESP32 reporta tener activo (ver la tecla 'M'/NVS
# en el firmware). True = SCRIPT: el ESP32 ya NO imprime los menus completos de
# WIFI/BT automaticamente al entrar a esos modos, asi que este script no
# debe forzarlos con 'menu'/'m' (eso reintroduciria el choque de menus que
# el modo SCRIPT existe para evitar). False = NATIVO: comportamiento de
# siempre, se espera y se fuerza si hace falta. Por defecto True (caso de
# uso principal de este script), se corrige apenas se confirma el puerto.
remote_script_mode = True
MODE_STATUS_RE = re.compile(r"\[MODO\]\s+Activo:\s*(SCRIPT|NATIVO)", re.IGNORECASE)
# Ya no existe el estado PENDIENTE: el ESP32 ya no tiene selector que
# contestar. Siempre reporta el modo REALMENTE activo ahora mismo (NATIVO
# al arrancar o tras 'script_off'; SCRIPT tras 'script_on'). Ver
# confirm_bluefi_device() y el handshake automatico en main().
BLUEFI_ID_MODE_RE = re.compile(r"BLUEFI_ID_OK\s+(SCRIPT|NATIVO)", re.IGNORECASE)
last_rendered_lines = 0
# Si el ultimo bloque dibujado termino SIN salto de linea final (el cursor se
# quedo pegado al final de la ultima linea, como el prompt mientras escribis),
# hay que mover el cursor una fila menos al momento de borrarlo la proxima
# vez. Ver redraw_block().
last_block_no_newline = False
waiting_command_finish = False
last_rx_time = 0.0
MENU_IDLE_DELAY = 0.35

# Margen de espera que menu_watcher da antes de forzar el menu con 'menu'/'m'
# si el ESP32 no lo imprimio solo. Para WIFI, 0.35s alcanza de sobra. Para BT,
# initRadiosOnce() hace dos delay(200) reales (800ms totales incluyendo el
# delay inicial) para inicializar las radios nRF24 por SPI antes de llegar a
# imprimir el menu BT la PRIMERA vez que se entra en la sesion. Si se usa el
# mismo margen de 0.35s para ambos, el watcher cree que el menu "se tardo" y
# manda un 'm' extra que queda esperando en el buffer serial del ESP32
# mientras este sigue bloqueado en el delay(); cuando el ESP32 despierta,
# procesa primero su propio menu (correcto) y luego ese 'm' sobrante,
# imprimiendo el menu BT dos veces. Dandole mas margen solo a BT se evita
# el 'm' de mas sin afectar en nada el comportamiento de WIFI.
MENU_IDLE_DELAY_BT = 1.0

# Lo que el usuario lleva escrito en la linea de comando, sin enviar todavia.
# Vive aqui (no solo en la pila de read_command_line) para que CUALQUIER
# hilo que imprima algo (serial_reader, el volcado de pcap, etc.) pueda
# redibujar el prompt CON este texto despues de imprimir su linea, en vez
# de simplemente borrar lo que el usuario llevaba escrito a medio camino.
pending_input_buf = ""

# IS_TTY: si stdout no es una terminal real (por ejemplo, salida redirigida
# a un archivo o a una tuberia), nunca se mandan secuencias ANSI de cursor;
# simplemente se imprime todo en orden, como un log plano.
IS_TTY = sys.stdout.isatty()

lock = threading.Lock()
# Lock EXCLUSIVO para dibujar en pantalla. Separado de `lock` (que protege
# el estado compartido) para poder serializar entre si TODAS las escrituras
# de cualquier hilo (serial_reader, el tick periodico de la barra, cada
# tecla que se escribe) sin arriesgar un deadlock: toda funcion que dibuja
# mantiene draw_lock mientras internamente toma y suelta `lock` en bloques
# cortos (nunca al reves), asi que el orden de adquisicion es siempre el
# mismo y nunca se cruzan.
draw_lock = threading.Lock()
stop_event = threading.Event()
returned_to_main_event = threading.Event()
# Se activa cuando se detecta que se perdio la conexion serie (desenchufado,
# puerto caido, etc.) EN MEDIO de una sesion -- distinto de stop_event, que
# significa "el usuario quiere cerrar el programa entero". Mientras este
# evento este activo, todos los hilos de la sesion actual se apagan solos y
# main() entra en un bucle de reconexion (ver wait_for_reconnect()).
disconnected_event = threading.Event()
# True solo mientras el programa esta genuinamente cerrandose (comando
# q/exit/salir, o Ctrl-C/EOF): evita que el aviso "REGRESANDO AL MENU
# PRINCIPAL" del ESP32 dispare el menu simple de MAIN justo antes de salir.
shutting_down = False
# True mientras un hilo de fondo (bt_status_poller) esta pidiendo el estado
# de las tarjetas por su cuenta: el texto que responde el ESP32 se sigue
# parseando con las regex de estado como siempre, pero NO se imprime en
# pantalla (ver el fallback final de impresion en serial_reader).
auto_poll_active = False

# BAR_ACTIVE: si las filas 1-2 de la terminal estan actualmente "reservadas"
# para la barra de estado fija + su linea de marco (ver
# enable_status_region/disable_status_region mas abajo). Mientras esta en
# True, el resto del programa escribe su contenido normal (prompt, lineas
# del ESP32) SOLO desde la fila 3 en adelante, nunca sobre las primeras
# dos — asi la barra nunca se mezcla ni se pisa con el scroll normal.
#
# IMPORTANTE: a diferencia de una version anterior, esto ya NO se
# apaga/prende en cada 'scan'/'list'. Activar la region de scroll fuerza al
# cursor de vuelta al tope de la region (fila 3), asi que hacerlo a mitad
# de una sesion sobrescribe lineas que ya estaban en pantalla mas abajo
# (eso causaba el "menu cortado" que se veia antes). Ahora se activa UNA
# sola vez al entrar a WIFI/BT y se desactiva UNA sola vez al volver a MAIN
# o al cerrar el programa — nunca en medio de una sesion ya abierta.
BAR_ACTIVE = False
BAR_ROWS = 2  # fila 1: texto de estado; fila 2: linea de marco ("-----")
STATUS_REGION_SUPPORTED = True
STATUS_REGION_AUTO_DISABLED = False

BOLD = "\033[1m"
FG_RED = "\033[31m"
FG_BLUE = "\033[34m"
RESET = "\033[0m"

SCAN_HEADER_RE = re.compile(r"\[SCAN\]\s+Redes encontradas:\s*(-?\d+)", re.IGNORECASE)
SCAN_ROW_RE = re.compile(
    r"\[(\d+)\]\s+SSID:\s*(.*?)\s*\|\s*BSSID:\s*([0-9A-Fa-f:]{17})\s*\|\s*CH:\s*(\d+)\s*\|\s*RSSI:\s*(-?\d+)\s*dBm",
    re.IGNORECASE,
)
CLIENT_ROW_RE = re.compile(
    r"^\s*(\d+)\)\s+MAC:\s*([0-9A-Fa-f:]{17})\s*\|\s*RSSI:\s*(-?\d+)\s*dBm\s*\|\s*Visto hace\s*(\d+)\s*ms(.*)$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Estado en vivo (linea de estado arriba del prompt) — SOLO LECTURA PASIVA.
#
# Estas lineas ya las imprime el firmware por su cuenta tras cada comando
# WIFI (printWifiStatusLine) o BT ('r' -> estado actual, sistema,
# tarjetas NRF, HSPI y VSPI). El script NUNCA manda nada extra al ESP32
# para refrescar esto, salvo bt_status_poller() en BT cada BT_POLL_INTERVAL
# segundos con 'r' (cuya salida cruda no se imprime en pantalla).
# ---------------------------------------------------------------------------
wifi_status = {"ssid": "--", "bssid": "--", "ch": "-", "cliente": "--", "activo": "ninguno", "ts": None}
bt_status = {"tx": "DETENIDA (IDLE / OFF)", "modo": "-", "canal": "-", "hspi": "?", "vspi": "?", "ts": None}

WIFI_STATUS_RE = re.compile(
    r"\[ESTADO\]\s+Red:\s*(.*?)\s*\((.*?)\)\s*CH:(\d+)\s*\|\s*Cliente:\s*(.*?)\s*\|\s*Activo:\s*(.+)$",
    re.IGNORECASE,
)
BT_STATUS_TX_RE = re.compile(r"\[ESTADO\]\s+Transmision BT/2\.4GHz:\s*(.+)$", re.IGNORECASE)
BT_STATUS_MODE_RE = re.compile(r"\[ESTADO\]\s+Modo seleccionado:\s*(.+)$", re.IGNORECASE)
BT_STATUS_CH_RE = re.compile(r"\[ESTADO\]\s+Canal actual:\s*(\d+)$", re.IGNORECASE)
RADIO_LINE_RE = re.compile(r"(HSPI \(Mod1\)|VSPI \(Mod2\))\s*->\s*(OK|NO DETECTADA)", re.IGNORECASE)

STATUS_BAR_ENABLED = True  # toggle simple: si se muestra o no la linea de estado


def clean_terminal_text(text: str) -> str:
    return text.replace("\ufffd", "").rstrip("\r\n")


def term_width(default=80):
    try:
        return shutil.get_terminal_size(fallback=(default, 24)).columns
    except Exception:
        return default


def term_height(default=24):
    try:
        return shutil.get_terminal_size(fallback=(80, default)).lines
    except Exception:
        return default


def clear_visible_screen():
    """
    Limpia el area visible respetando las filas 1-2 si la barra de estado
    DECSTBM esta activa.
    """
    global last_rendered_lines, last_block_no_newline
    with lock:
        last_rendered_lines = 0
        last_block_no_newline = False
    if not IS_TTY:
        return
    with draw_lock:
        if BAR_ACTIVE and STATUS_REGION_SUPPORTED:
            sys.stdout.write(f"\033[{BAR_ROWS + 1};1H\033[J")
        else:
            sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


# ---------------------------------------------------------------------------
# Primitiva UNICA de redibujado en pantalla.
#
# Borra las ultimas `last_rendered_lines` lineas (las que ESTA MISMA funcion
# dibujo la vez anterior) y escribe `lines` en su lugar. Si
# `keep_cursor_on_last_line` es True, la ultima linea NO lleva salto de linea
# final: el cursor se queda pegado al final de su texto (asi se ve bien
# mientras escribis un comando). Si es False (el caso de siempre: redes/
# clientes en vivo, o una linea de contenido nuevo que se vuelve permanente),
# cada linea termina en salto de linea normal.
#
# Nunca toca nada por ENCIMA de las N lineas que ella misma trazo la vez
# anterior, asi que jamas se mete con el historial real de la terminal: el
# scrollback de todo lo demas queda intacto.
# ---------------------------------------------------------------------------
def redraw_block(lines, keep_cursor_on_last_line=False):
    global last_rendered_lines, last_block_no_newline

    if not IS_TTY:
        with lock:
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()
        return

    with lock:
        if last_rendered_lines > 0:
            move_up = last_rendered_lines - (1 if last_block_no_newline else 0)
            sys.stdout.write("\r")
            if move_up > 0:
                sys.stdout.write(f"\033[{move_up}F")
            sys.stdout.write("\033[J")
        if keep_cursor_on_last_line:
            out = "\n".join(lines)
        else:
            out = "\n".join(lines) + "\n"
        sys.stdout.write(out)
        sys.stdout.flush()
        last_rendered_lines = len(lines)
        last_block_no_newline = keep_cursor_on_last_line


def any_live_mode():
    return live_scan_mode or live_client_mode


def build_status_bar_text():
    """
    Texto de la barra: negrita siempre, y color SOLO por significado
    (nunca fondo de color, nunca arcoiris decorativo):
      - rojo negrita  -> hay un ataque transmitiendo de verdad
                         (deauth, beacon spam, o jamming BT activo)
      - azul negrita  -> hay una busqueda/reconocimiento en curso
                         (scan o list en refresco automatico)
      - negrita simple (sin color) -> todo lo demas (reposo, sniff, pcap)
    Nunca se llama para MAIN: la barra no existe ahi (ver refresh_status_bar()).
    """
    with lock:
        menu_now = current_ui_menu
        ws = dict(wifi_status)
        bs = dict(bt_status)

    cols = term_width()
    color = ""

    if menu_now == "WIFI":
        activo = ws["activo"]
        if activo in ("DEAUTH", "BEACON SPAM"):
            color = FG_RED
        elif activo in ("SCAN (auto)", "LIST (auto)"):
            color = FG_BLUE
        body = (f"Red:{ws['ssid']} BSSID:{ws['bssid']} CH:{ws['ch']} "
                f"Cliente:{ws['cliente']} Activo:{activo}")
    elif menu_now == "BT":
        if "ACTIVA" in bs["tx"]:
            color = FG_RED
        body = (f"TX:{bs['tx']} Modo:{bs['modo']} CH:{bs['canal']} "
                f"HSPI:{bs['hspi']} VSPI:{bs['vspi']}")
    else:
        return ""

    text = f"[{menu_now}] {body}"
    text = text[:cols].ljust(cols)
    if not IS_TTY:
        return text
    return f"{BOLD}{color}{text}{RESET}"


def _terminal_supports_decstbm() -> bool:
    term = os.environ.get("TERM", "").lower()
    if not IS_TTY or term in ("", "dumb", "unknown"):
        return False
    rows = term_height()
    cols = term_width()
    if rows < 10 or cols < 40:
        return False
    return True


def enable_status_region():
    """
    Reserva las filas 1-2 de la terminal para la barra (fila 1: texto;
    fila 2: linea de marco "-----"), usando una region de scroll (DECSTBM):
    todo lo que se escriba normalmente (prompt, lineas del ESP32) a partir
    de ahora se desplaza SOLO desde la fila 3 en adelante. Si el terminal no
    soporta bien DECSTBM o ocurre un error, se auto-desactiva de forma
    segura para no producir glitches visuales.
    """
    global BAR_ACTIVE, STATUS_REGION_SUPPORTED, STATUS_REGION_AUTO_DISABLED
    if BAR_ACTIVE:
        return
    if not STATUS_REGION_SUPPORTED or not _terminal_supports_decstbm():
        BAR_ACTIVE = False
        return

    rows = term_height()
    try:
        with draw_lock:
            sys.stdout.write(f"\033[{BAR_ROWS + 1};{rows}r")  # region: fila 3..rows
            sys.stdout.write(f"\033[{BAR_ROWS + 1};1H")       # cursor al tope de esa region
            sys.stdout.write(f"\033[2;1H\033[2K{'-' * term_width()}")
            sys.stdout.write(f"\033[{BAR_ROWS + 1};1H")
            sys.stdout.flush()
        BAR_ACTIVE = True
    except Exception:
        STATUS_REGION_SUPPORTED = False
        STATUS_REGION_AUTO_DISABLED = True
        BAR_ACTIVE = False
        try:
            disable_status_region(force=True)
        except Exception:
            pass


def disable_status_region(force: bool = False):
    """
    Libera las filas 1-2 (borra lo que tuvieran) y devuelve la terminal a
    su comportamiento normal de scroll de pantalla completa. Se llama al
    volver a MAIN y SIEMPRE al cerrar el programa — si no se hace esto al
    salir, la terminal del usuario queda con el scroll roto incluso
    despues de que el script termino.
    """
    global BAR_ACTIVE
    if not IS_TTY or (not BAR_ACTIVE and not force):
        BAR_ACTIVE = False
        return

    rows = term_height()
    try:
        with draw_lock:
            sys.stdout.write("\033[r")            # resetea la region a pantalla completa
            sys.stdout.write("\033[1;1H\033[2K")  # limpia la fila de texto
            sys.stdout.write("\033[2;1H\033[2K")  # limpia la fila de marco
            sys.stdout.write(f"\033[{rows};1H")
            sys.stdout.flush()
    except Exception:
        pass
    finally:
        BAR_ACTIVE = False


def draw_status_bar(text):
    """
    Escribe `text` en la fila 1 SIN mover el cursor real del programa.
    Si falla, auto-desactiva la region de forma segura.
    """
    global BAR_ACTIVE, STATUS_REGION_SUPPORTED, STATUS_REGION_AUTO_DISABLED
    if not IS_TTY or not BAR_ACTIVE or not STATUS_REGION_SUPPORTED:
        return
    try:
        with draw_lock:
            sys.stdout.write("\033[s")      # guarda posicion de cursor
            sys.stdout.write("\033[1;1H")  # va a la fila 1
            sys.stdout.write("\033[2K")
            sys.stdout.write(text)
            sys.stdout.write("\033[u")      # restaura posicion de cursor
            sys.stdout.flush()
    except Exception:
        BAR_ACTIVE = False
        STATUS_REGION_SUPPORTED = False
        STATUS_REGION_AUTO_DISABLED = True


def refresh_status_bar():
    """
    Punto UNICO de decision de "se muestra o no la barra". Se llama cada
    vez que algo pudo haber cambiado el contexto: un cambio de menu, una
    actualizacion de [ESTADO], el tick periodico, o el toggle manual
    ('barra'). Logica simple: WIFI o BT -> barra encendida y al dia; MAIN
    o barra apagada a mano -> sin barra.
    """
    with lock:
        menu_now = current_ui_menu
    show = STATUS_BAR_ENABLED and menu_now in ("WIFI", "BT") and STATUS_REGION_SUPPORTED
    if show:
        enable_status_region()
        if BAR_ACTIVE:
            draw_status_bar(build_status_bar_text())
    else:
        disable_status_region()


def emit(new_lines=None):
    """
    Punto UNICO de escritura de contenido normal (prompt + lineas nuevas
    del ESP32), fuera del modo en vivo de scan/list. La barra de estado ya
    NO vive aqui: vive aparte, fija en la fila 1 (ver refresh_status_bar),
    asi que esta funcion solo se preocupa de una sola linea real: el
    prompt.
    """
    if any_live_mode():
        return

    with draw_lock:
        if IS_TTY:
            sys.stdout.write("\r\033[2K")
        if new_lines:
            for ln in new_lines:
                sys.stdout.write(ln + "\n")

        with lock:
            menu_now = current_ui_menu
            buf_snapshot = pending_input_buf

        sys.stdout.write(f"[{menu_now}] > {buf_snapshot}")
        sys.stdout.flush()


def handle_disconnect(msg="[PY] Se perdio la conexion con el ESP32."):
    global last_rendered_lines, last_block_no_newline
    if disconnected_event.is_set():
        return
    disconnected_event.set()
    with draw_lock:
        sys.stdout.write("\n" + msg + "\n")
        sys.stdout.flush()
    with lock:
        last_rendered_lines = 0
        last_block_no_newline = False


def render_live_scan(rows, ch, mode_label, refresh_num, ts_str):
    lines = [
        f"=== AIRODUMP-STYLE LAB [{mode_label}] | #{refresh_num} ({ts_str}) | CH:{ch} | Redes:{len(rows)} ===",
        "IDX  CH   RSSI   BSSID              SSID",
        "----------------------------------------------------------------------",
    ]
    if not rows:
        lines.append("(Escaneando redes 2.4 GHz... esperando primer barrido)")
    else:
        for r in rows:
            ssid_disp = r[4] if r[4] else "<OCULTA>"
            lines.append(f"[{r[0]}]  {r[1]:<4} {r[2]:<6} {r[3]:<18} {ssid_disp}")

    lines.append("----------------------------------------------------------------------")
    lines.append("[VIVO APs] Pulsa 'q' o escribe 'stop' + Enter para detener refresco")
    lines.append("           (sal con 'stop' y usa 'redes' para ver la lista completa con scroll)")
    redraw_block(lines)


def render_live_clients(rows, ch):
    lines = [
        f"=== CLIENTES DETECTADOS | CH:{ch} | Total:{len(rows)} ===",
        "IDX  MAC                RSSI   VISTO(ms)  ESTADO",
        "----------------------------------------------------------------------",
    ]
    if not rows:
        lines.append("(Sin clientes registrados aun; genera trafico en el equipo)")
    else:
        for r in rows:
            lines.append(f"{r[0]:<4} {r[1]:<18} {r[2]:<6} {r[3]:<10} {r[4]}")

    lines.append("----------------------------------------------------------------------")
    lines.append("[CLIENTES] Pulsa 'q' o escribe 'stop' + Enter para volver al prompt")
    redraw_block(lines)


def status_bar_updater():
    while not stop_event.is_set() and not disconnected_event.is_set():
        refresh_status_bar()
        time.sleep(0.5)


def bt_status_poller(ser: serial.Serial):
    """
    Hilo de SOLO lectura de estado para BT/2.4GHz: pide periodicamente con
    'r' el estado actual, sistema, tarjetas NRF, HSPI y VSPI. La respuesta
    se cachea en bt_status igual que si la hubieras pedido vos mismo, pero
    el texto crudo NUNCA se imprime en pantalla (ver auto_poll_active).
    """
    was_in_bt = False
    next_poll_at = 0.0
    while not stop_event.is_set() and not disconnected_event.is_set():
        time.sleep(0.2)
        with lock:
            menu_now = current_ui_menu
            busy = waiting_command_finish or any_live_mode()

        if menu_now != "BT":
            was_in_bt = False
            continue

        now = time.monotonic()
        if not was_in_bt:
            was_in_bt = True
            next_poll_at = now + 2.0
            continue

        if busy or now < next_poll_at:
            continue

        next_poll_at = now + BT_POLL_INTERVAL
        _poll_bt_status(ser)


def _poll_bt_status(ser: serial.Serial):
    global auto_poll_active
    with lock:
        auto_poll_active = True
    try:
        for cmd in BT_STATUS_POLL_COMMANDS:
            ser.write(cmd + b"\n")
            ser.flush()
            time.sleep(0.3)
    except serial.SerialException:
        pass
    finally:
        with lock:
            auto_poll_active = False


def send_stop_then_scan(ser: serial.Serial):
    try:
        ser.reset_input_buffer()
        ser.write(b"stop\n")
        ser.flush()
        time.sleep(0.35)
        ser.write(b"scan\n")
        ser.flush()
    except serial.SerialException:
        pass


def stop_and_reset_to_main(ser: serial.Serial, wait_timeout: float = 1.2):
    global live_scan_mode, live_client_mode, collecting_scan, collecting_clients
    global last_rendered_lines, last_block_no_newline
    returned_to_main_event.clear()
    with lock:
        live_scan_mode = False
        live_client_mode = False
        collecting_scan = False
        collecting_clients = False
        last_rendered_lines = 0
        last_block_no_newline = False
        menu_now = current_ui_menu

    try:
        if menu_now == "WIFI":
            ser.write(b"stop\n")
            ser.flush()
            time.sleep(0.20)
            ser.write(b"z\n")
            ser.flush()
        elif menu_now == "BT":
            ser.write(b"s\n")
            ser.flush()
            time.sleep(0.20)
            ser.write(b"z\n")
            ser.flush()
    except serial.SerialException:
        pass

    returned_to_main_event.wait(timeout=wait_timeout)
    with lock:
        globals()["current_ui_menu"] = "MAIN"


def menu_watcher(ser: serial.Serial):
    global waiting_command_finish, menu_loaded_for_state
    last_checked_menu = None
    menu_entered_at = time.monotonic()

    while not stop_event.is_set() and not disconnected_event.is_set():
        time.sleep(0.05)
        with lock:
            ui = current_ui_menu
            loaded = menu_loaded_for_state
            live = any_live_mode()
            busy = live or capturing_hex or collecting_scan or collecting_clients
            idle_ready = waiting_command_finish and (time.monotonic() - last_rx_time >= MENU_IDLE_DELAY)

        if ui != last_checked_menu:
            last_checked_menu = ui
            menu_entered_at = time.monotonic()

        # BT necesita mas margen porque initRadiosOnce() bloquea con dos
        # delay(200) reales antes de imprimir su menu la primera vez.
        #
        # MAIN se excluye del todo: no tiene comando 'menu', asi que forzarlo
        # ahi solo logra que el firmware responda "[AVISO] Elige 'w'..." sin
        # necesidad. El banner inicial de MAIN se pide una sola vez al
        # conectar/reconectar (ver main()), y el menu simple al volver con
        # 'z' lo arma el propio script (ver "REGRESANDO AL MENU PRINCIPAL"
        # en serial_reader) -- ninguno de los dos pasa por aca.
        threshold = MENU_IDLE_DELAY_BT if ui == "BT" else MENU_IDLE_DELAY
        if ui != "MAIN" and not loaded and not live and (time.monotonic() - menu_entered_at >= threshold):
            with lock:
                menu_loaded_for_state = True
                cmd = b"m\n" if ui == "BT" else b"menu\n"
            try:
                ser.write(cmd)
                ser.flush()
            except serial.SerialException:
                pass

        if not busy and idle_ready:
            with lock:
                waiting_command_finish = False
            emit()


def merge_scan_rows(rows):
    global last_scan_ch
    for idx, ch, rssi, bssid, ssid in rows:
        key = bssid.upper()
        accumulated_aps[key] = (idx, ch, rssi, key, ssid)
        if ch:
            last_scan_ch = ch
    return list(accumulated_aps.values())


BLOCK_HEADER_PREFIX = "=== ESCANEO "
BLOCK_HEADER_RE = re.compile(r"^=== ESCANEO (\S+ \S+) --- (\d+) red\(es\) ===$")


def format_scan_block(rows, ts_str):
    """
    Da formato a UN bloque (un solo ciclo de escaneo), con los indices
    EXACTAMENTE como los reporto el ESP32 para ese ciclo -- sin mezclar con
    otros escaneos. Esto es lo que hace que el indice mostrado siga siendo
    valido para 'red <n>' justo despues de leerlo.
    """
    lines = [
        f"{BLOCK_HEADER_PREFIX}{ts_str} --- {len(rows)} red(es) ===",
        "IDX  CH   RSSI   BSSID              SSID",
        "----------------------------------------------------------------------",
    ]
    for idx, ch, rssi, bssid, ssid in rows:
        ssid_disp = ssid if ssid else "<OCULTA>"
        lines.append(f"[{idx}]  {ch:<4} {rssi:<6} {bssid:<18} {ssid_disp}")
    return lines


def append_scan_block_to_txt(rows, ts_str):
    """
    AGREGA (nunca sobrescribe) un bloque al final de REDES_TXT_PATH cuando
    un ciclo de escaneo termina. El archivo en disco queda como historial
    completo de TODO lo que se escaneo en la sesion (sirve como evidencia),
    pero cada bloque conserva los indices tal como eran validos en ese
    momento -- nunca se reindexan ni se mezclan entre si.
    """
    try:
        with open(REDES_TXT_PATH, "a", encoding="utf-8") as f:
            f.write("\n".join(format_scan_block(rows, ts_str)) + "\n\n")
    except OSError:
        pass  # si no se pudo escribir (disco lleno, permisos, etc.), seguimos sin romper el flujo


def read_last_block_from_txt():
    """
    Red de seguridad para cuando el script arranca de cero y 'redes' se
    pide ANTES de haber escaneado nada en esta sesion (last_completed_block_rows
    todavia vacio): relee el .txt en disco y devuelve el texto del ULTIMO
    bloque que haya, o None si el archivo no existe o esta vacio.

    Importante: ese bloque viene de una sesion anterior -- los indices que
    muestra solo son validos en el ESP32 si no hubo otro escaneo desde
    entonces (por ejemplo si el ESP32 no se reseteo). Se avisa de esto al
    mostrarlo.
    """
    try:
        with open(REDES_TXT_PATH, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return None
    blocks = content.split(BLOCK_HEADER_PREFIX)
    if len(blocks) < 2:
        return None
    return (BLOCK_HEADER_PREFIX + blocks[-1]).rstrip("\n").splitlines()


def serial_reader(ser: serial.Serial):
    global capturing_hex, hex_chunks
    global collecting_scan, current_scan_rows, live_scan_mode, scan_refresh_count, last_scan_time_str, last_scan_ch, last_scan_mode
    global collecting_clients, current_client_rows, live_client_mode
    global last_completed_block_rows, last_completed_block_ts
    global remote_script_mode
    global current_ui_menu, menu_loaded_for_state, waiting_command_finish, last_rx_time
    global last_rendered_lines, last_block_no_newline
    global consecutive_garbage
    global suppress_banner_until
    global bt_initial_clear_pending, bt_initial_clear_deadline

    while not stop_event.is_set() and not disconnected_event.is_set():
        try:
            raw = ser.readline()
            if not raw:
                continue
            line = raw.decode("utf-8", errors="replace")

            # Deteccion de reset con EN (ver el bloque de comentarios junto a
            # GARBAGE_STRIKES_THRESHOLD mas abajo en el archivo): se revisa
            # el texto decodificado CRUDO, antes de que clean_terminal_text()
            # borre los caracteres de reemplazo que son justamente la señal
            # que se esta buscando.
            if is_probable_garbage(line):
                with lock:
                    consecutive_garbage += 1
                    strikes = consecutive_garbage
                if strikes >= GARBAGE_STRIKES_THRESHOLD:
                    attempt_resync_after_reset(ser)
                continue  # no tiene sentido parsear basura como si fuera texto valido
            with lock:
                consecutive_garbage = 0

            clean = clean_terminal_text(line)
            stripped = clean.strip()
            if not stripped:
                continue

            menu_changed = False
            returned_to_main_now = False
            with lock:
                last_rx_time = time.monotonic()
                prev_ui_menu = current_ui_menu
                if "MODO WIFI ACTIVADO" in stripped:
                    current_ui_menu = "WIFI"
                    menu_loaded_for_state = False
                    bt_initial_clear_pending = False
                elif "MODO BT / 2.4GHz ACTIVADO" in stripped:
                    current_ui_menu = "BT"
                    menu_loaded_for_state = False
                    bt_initial_clear_pending = True
                    bt_initial_clear_deadline = time.monotonic() + 1.4
                elif "REGRESANDO AL MENU PRINCIPAL" in stripped:
                    current_ui_menu = "MAIN"
                    menu_loaded_for_state = True
                    bt_initial_clear_pending = False
                    live_scan_mode = False
                    live_client_mode = False
                    collecting_scan = False
                    collecting_clients = False
                    returned_to_main_event.set()
                    returned_to_main_now = True
                    # Solo si el programa se esta cerrando de verdad (q/exit/
                    # Ctrl-C, ver stop_and_reset_to_main()) se sigue tragando
                    # lo que venga por un ratito: asi el banner + menu completo
                    # del firmware no queda saliendo disparado justo cuando el
                    # script ya esta por imprimir "Conexion cerrada". En un 'z'
                    # normal (shutting_down sigue False) no se suprime nada.
                    if shutting_down:
                        suppress_banner_until = time.monotonic() + 0.6
                elif "MENU WIFI" in stripped:
                    current_ui_menu = "WIFI"
                    menu_loaded_for_state = True
                elif "MENU CONTROL" in stripped:
                    current_ui_menu = "BT"
                    menu_loaded_for_state = True
                elif "MENU PRINCIPAL" in stripped:
                    current_ui_menu = "MAIN"
                    menu_loaded_for_state = True

                menu_changed = (current_ui_menu != prev_ui_menu)

            refresh_status_bar()

            if menu_changed and IS_TTY:
                clear_visible_screen()
                refresh_status_bar()

            if ("MENU WIFI LAB" in stripped or "MENU CONTROL 2.4GHz / BT" in stripped) and IS_TTY:
                clear_visible_screen()
                refresh_status_bar()

            # FIX: antes, al volver con 'z', aqui mismo se imprimia SIEMPRE un
            # menu reducido propio del script ("[PY] Menu principal: ...") y
            # se suprimian las lineas reales que el firmware mandaba justo
            # despues -- eso evitaba que el banner + menu completo de
            # printMainMenu() (ver el firmware) se viera nunca tras un 'z'.
            # Ahora, en un 'z' normal (shutting_down en False) no se sustituye
            # ni se suprime nada: el banner + menu real del firmware cae por
            # el camino normal de impresion mas abajo, igual que cualquier
            # otra linea. Solo al cerrar de verdad (ver el bloque de arriba)
            # se usa suppress_banner_until para no dejarlo salir disparado
            # justo antes del mensaje de "Conexion cerrada".
            if time.monotonic() < suppress_banner_until:
                continue

            m_wifi_status = WIFI_STATUS_RE.search(stripped)
            if m_wifi_status:
                ssid_s, bssid_s, ch_s, cli_s, activo_s = m_wifi_status.groups()
                with lock:
                    wifi_status["ssid"] = ssid_s if ssid_s else "--"
                    wifi_status["bssid"] = bssid_s
                    wifi_status["ch"] = ch_s
                    wifi_status["cliente"] = cli_s if cli_s else "--"
                    wifi_status["activo"] = activo_s.strip()
                    wifi_status["ts"] = time.strftime("%H:%M:%S")

            m_tx = BT_STATUS_TX_RE.search(stripped)
            if m_tx:
                with lock:
                    bt_status["tx"] = m_tx.group(1).strip()
                    bt_status["ts"] = time.strftime("%H:%M:%S")

            m_mode = BT_STATUS_MODE_RE.search(stripped)
            if m_mode:
                with lock:
                    bt_status["modo"] = m_mode.group(1).strip()

            m_btch = BT_STATUS_CH_RE.search(stripped)
            if m_btch:
                with lock:
                    bt_status["canal"] = m_btch.group(1).strip()

            m_consmode = MODE_STATUS_RE.search(stripped)
            if m_consmode:
                with lock:
                    remote_script_mode = (m_consmode.group(1).upper() == "SCRIPT")

            m_radio = RADIO_LINE_RE.search(stripped)
            if m_radio:
                modulo, estado = m_radio.groups()
                with lock:
                    if "HSPI" in modulo:
                        bt_status["hspi"] = estado.upper()
                    else:
                        bt_status["vspi"] = estado.upper()

            if stripped.startswith("--- INICIO PCAP"):
                with lock:
                    capturing_hex = True
                    hex_chunks = []
                emit(new_lines=["[PY] Recibiendo volcado PCAP desde ESP32..."])
                continue

            if stripped == "--- FIN PCAP ---":
                with lock:
                    capturing_hex = False
                    raw_hex = "".join(hex_chunks)
                    hex_chunks = []
                    waiting_command_finish = True

                clean_hex = re.sub(r"[^0-9a-fA-F]", "", raw_hex)
                if len(clean_hex) % 2 != 0:
                    clean_hex = clean_hex[:-1]

                try:
                    pcap_bytes = bytes.fromhex(clean_hex)
                    with open(PCAP_OUT, "wb") as f:
                        f.write(pcap_bytes)
                    msg = f"[PY] Guardado {PCAP_OUT} ({len(pcap_bytes)} bytes). Listo para Wireshark."
                except ValueError as e:
                    msg = f"[PY] Error convirtiendo HEX a PCAP: {e}"
                emit(new_lines=[msg])
                continue

            with lock:
                if capturing_hex:
                    hex_chunks.append(stripped)
                    continue

            if SCAN_HEADER_RE.search(stripped):
                with lock:
                    collecting_scan = True
                    current_scan_rows = []
                    is_live = live_scan_mode
                    ch_disp = last_scan_ch
                    mode_disp = last_scan_mode
                    ref_num = scan_refresh_count
                    ts_disp = last_scan_time_str
                    merged = list(accumulated_aps.values())
                if is_live:
                    render_live_scan(merged, ch_disp, mode_disp, ref_num, ts_disp)
                continue

            m_row = SCAN_ROW_RE.search(stripped)
            if m_row:
                idx, ssid, bssid, ch, rssi = m_row.groups()
                with lock:
                    if not collecting_scan:
                        collecting_scan = True
                        current_scan_rows = []
                    current_scan_rows.append((idx, ch, rssi, bssid.upper(), ssid))
                    merge_scan_rows(current_scan_rows)
                    is_live = live_scan_mode
                    ch_disp = last_scan_ch
                    mode_disp = last_scan_mode
                    ref_num = scan_refresh_count if scan_refresh_count > 0 else 1
                    ts_disp = last_scan_time_str if last_scan_time_str != "--:--:--" else time.strftime("%H:%M:%S")
                    merged = list(accumulated_aps.values())
                if is_live:
                    render_live_scan(merged, ch_disp, mode_disp, ref_num, ts_disp)
                continue

            if "Usa 'red <indice>'" in stripped:
                with lock:
                    collecting_scan = False
                    merged = merge_scan_rows(current_scan_rows)
                    scan_refresh_count += 1
                    last_scan_time_str = time.strftime("%H:%M:%S")
                    last_completed_block_rows = list(current_scan_rows)
                    last_completed_block_ts = last_scan_time_str
                    current_scan_rows = []
                    is_live = live_scan_mode
                    ch_disp = last_scan_ch
                    mode_disp = last_scan_mode
                    ref_num = scan_refresh_count
                    ts_disp = last_scan_time_str
                    block_rows = last_completed_block_rows
                    block_ts = last_completed_block_ts
                if is_live:
                    render_live_scan(merged, ch_disp, mode_disp, ref_num, ts_disp)
                append_scan_block_to_txt(block_rows, block_ts)
                continue

            if stripped == "[CLIENTES DETECTADOS]":
                with lock:
                    collecting_clients = True
                    current_client_rows = []
                continue

            m_cli = CLIENT_ROW_RE.match(stripped)
            if m_cli and collecting_clients:
                idx, mac, rssi, age_ms, extra = m_cli.groups()
                estado = extra.strip()
                with lock:
                    current_client_rows.append((idx, mac.upper(), rssi, age_ms, estado))
                    is_cli_live = live_client_mode
                    rows_copy = list(current_client_rows)
                    ch_disp = last_scan_ch
                if is_cli_live:
                    render_live_clients(rows_copy, ch_disp)
                continue

            if collecting_clients and not m_cli:
                with lock:
                    collecting_clients = False
                    rows_copy = list(current_client_rows)
                    is_cli_live = live_client_mode
                    if not is_cli_live:
                        waiting_command_finish = True
                    ch_disp = last_scan_ch
                if is_cli_live:
                    render_live_clients(rows_copy, ch_disp)
                else:
                    lines_out = ["[CLIENTES DETECTADOS]"]
                    if not rows_copy:
                        lines_out.append("  (Sin clientes registrados aun; genera trafico en el equipo)")
                    else:
                        for r in rows_copy:
                            lines_out.append(f"  {r[0]}) MAC: {r[1]} | RSSI: {r[2]} dBm | Visto hace {r[3]} ms {r[4]}")
                    emit(new_lines=lines_out)
                continue

            # Al entrar a BT, una vez que llegaron las lineas iniciales de estado/HSPI/VSPI
            # y refrescaron la barra de arriba, limpiamos la terminal para dejarla limpia
            # con el menu listo.
            with lock:
                do_bt_clear = False
                if bt_initial_clear_pending and (
                    BT_STATUS_CH_RE.search(stripped)
                    or RADIO_LINE_RE.search(stripped)
                    or time.monotonic() >= bt_initial_clear_deadline
                ):
                    bt_initial_clear_pending = False
                    do_bt_clear = True

            if do_bt_clear and IS_TTY:
                refresh_status_bar()
                clear_visible_screen()
                refresh_status_bar()
                emit()
                continue

            with lock:
                should_print = not any_live_mode() and not auto_poll_active
                if should_print:
                    waiting_command_finish = True
            if should_print:
                emit(new_lines=[clean])

        except serial.SerialException as e:
            if not stop_event.is_set():
                handle_disconnect(f"[PY] Conexion perdida con el ESP32 ({e}).")
            break


def drain_stdin_briefly(fd: int):
    while True:
        if not key_available(0.02):
            break
        try:
            data = read_key()
            if not data:
                break
        except Exception:
            break


def watch_live_scan(ser: serial.Serial):
    global live_scan_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish, last_rx_time
    fd = sys.stdin.fileno()
    old_settings = enter_key_mode(fd)
    buf = ""
    try:
        while not stop_event.is_set() and not disconnected_event.is_set():
            with lock:
                if not live_scan_mode:
                    break
            if key_available(0.1):
                ch = read_key()
                if ch in ("q", "Q"):
                    ser.write(b"stop\n")
                    ser.flush()
                    drain_stdin_briefly(fd)
                    with lock:
                        live_scan_mode = False
                        last_rendered_lines = 0
                        last_block_no_newline = False
                        last_rx_time = time.monotonic()
                        waiting_command_finish = True
                    break
                elif ch in ("\n", "\r"):
                    low = buf.strip().lower()
                    buf = ""
                    if low in ("q", "exit", "salir", "stop"):
                        ser.write(b"stop\n")
                        ser.flush()
                        drain_stdin_briefly(fd)
                        with lock:
                            live_scan_mode = False
                            last_rendered_lines = 0
                            last_block_no_newline = False
                            last_rx_time = time.monotonic()
                            waiting_command_finish = True
                        break
                elif ch in ("\x7f", "\b"):
                    buf = buf[:-1]
                else:
                    buf += ch
    except serial.SerialException:
        handle_disconnect()
    finally:
        restore_key_mode(fd, old_settings)
        refresh_status_bar()


def watch_live_clients(ser: serial.Serial):
    global live_client_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish, last_rx_time
    fd = sys.stdin.fileno()
    old_settings = enter_key_mode(fd)
    buf = ""
    try:
        while not stop_event.is_set() and not disconnected_event.is_set():
            with lock:
                if not live_client_mode:
                    break
            if key_available(0.1):
                ch = read_key()
                if ch in ("q", "Q"):
                    ser.write(b"stop\n")
                    ser.flush()
                    drain_stdin_briefly(fd)
                    with lock:
                        live_client_mode = False
                        last_rendered_lines = 0
                        last_block_no_newline = False
                        last_rx_time = time.monotonic()
                        waiting_command_finish = True
                    break
                elif ch in ("\n", "\r"):
                    low = buf.strip().lower()
                    buf = ""
                    if low in ("q", "exit", "salir", "stop"):
                        ser.write(b"stop\n")
                        ser.flush()
                        drain_stdin_briefly(fd)
                        with lock:
                            live_client_mode = False
                            last_rendered_lines = 0
                            last_block_no_newline = False
                            last_rx_time = time.monotonic()
                            waiting_command_finish = True
                        break
                elif ch in ("\x7f", "\b"):
                    buf = buf[:-1]
                else:
                    buf += ch
    except serial.SerialException:
        handle_disconnect()
    finally:
        restore_key_mode(fd, old_settings)
        refresh_status_bar()


def read_command_line():
    """
    Reemplaza el input() bloqueante del modo de comando normal (MAIN/WIFI/BT,
    fuera de scan/list en vivo). Lee caracter por caracter en modo "cbreak",
    igual que watch_live_scan/watch_live_clients, pero en vez de solo mirar
    si escribiste 'q'/'stop', construye el comando completo en
    pending_input_buf y lo redibuja en pantalla en cada tecla via emit().
    """
    global pending_input_buf, last_rendered_lines, last_block_no_newline
    fd = sys.stdin.fileno()
    old_settings = enter_key_mode(fd)
    try:
        with lock:
            pending_input_buf = ""
        emit()
        while not stop_event.is_set() and not disconnected_event.is_set():
            if not key_available(0.1):
                continue
            data = read_key()
            if data == "":
                raise EOFError
            if data == "\x03":  # Ctrl-C
                raise KeyboardInterrupt
            if data in ("\n", "\r"):
                with lock:
                    line = pending_input_buf
                    pending_input_buf = ""
                with draw_lock:
                    if IS_TTY:
                        sys.stdout.write("\r\033[2K")
                    else:
                        sys.stdout.write("\n")
                    sys.stdout.flush()
                    with lock:
                        last_rendered_lines = 0
                        last_block_no_newline = False
                return line
            elif data in ("\x7f", "\b"):
                with lock:
                    pending_input_buf = pending_input_buf[:-1]
                emit()
            elif data.isprintable():
                with lock:
                    pending_input_buf += data
                emit()
        if disconnected_event.is_set() and not stop_event.is_set():
            raise SerialDisconnected
        raise EOFError
    finally:
        restore_key_mode(fd, old_settings)


def discover_serial_ports():
    if list_ports is None:
        return []
    try:
        all_ports = list_ports.comports()
    except Exception:
        return []
    real_ports = [p for p in all_ports if getattr(p, "vid", None) is not None]
    return sorted(real_ports, key=lambda p: p.device)


def _try_bluefi_id_on_open_port(ser: serial.Serial, timeout=1.5):
    try:
        ser.reset_input_buffer()
    except Exception:
        pass
    try:
        ser.write(b"bluefi_id\n")
        ser.flush()
    except (serial.SerialException, OSError):
        return False, None

    deadline = time.monotonic() + timeout
    buf = b""
    while time.monotonic() < deadline:
        try:
            chunk = ser.read(256)
        except (serial.SerialException, OSError):
            return False, None
        if chunk:
            buf += chunk
            if b"BLUEFI_ID_OK" in buf:
                m = BLUEFI_ID_MODE_RE.search(buf.decode("utf-8", errors="ignore"))
                return True, (m.group(1).upper() if m else None)
    return False, None


def _open_serial_reset_to_app(port_path, baud, timeout):
    ser = serial.Serial(port_path, baud, timeout=timeout)
    try:
        ser.dtr = False
        ser.rts = False
        time.sleep(0.1)
        ser.rts = True
        time.sleep(0.1)
        ser.rts = False
    except Exception:
        pass
    return ser


def confirm_bluefi_device(port_path):
    try:
        ser = _open_serial_reset_to_app(port_path, 115200, 0.3)
    except (serial.SerialException, OSError) as e:
        msg = str(e).lower()
        busy = (getattr(e, "errno", None) in (11, 16)) or ("busy" in msg) or ("lock" in msg) or ("unavailable" in msg)
        if IS_WINDOWS:  # un COM ocupado da "acceso denegado"
            busy = busy or "denied" in msg or "denegado" in msg
        return False, None, None, None, ("busy" if busy else "no_response")

    try:
        time.sleep(1.1)

        ok, mode = _try_bluefi_id_on_open_port(ser, timeout=1.5)
        if ok:
            return True, ser, 115200, mode, None

        ser.baudrate = 921600
        time.sleep(0.1)
        ok, mode = _try_bluefi_id_on_open_port(ser, timeout=1.5)
        if ok:
            return True, ser, 921600, mode, None

        ser.close()
        return False, None, None, None, "no_response"
    except Exception:
        try:
            ser.close()
        except Exception:
            pass
        return False, None, None, None, "no_response"


GARBAGE_STRIKES_THRESHOLD = 3
consecutive_garbage = 0
resyncing = False


def is_probable_garbage(raw_line: str) -> bool:
    if not raw_line:
        return False
    bad = sum(1 for ch in raw_line if ch == "\ufffd" or (ord(ch) < 32 and ch not in ("\r", "\n", "\t")))
    return bad > 0 and (bad / len(raw_line)) >= 0.25


def reset_cached_remote_state():
    global current_ui_menu, menu_loaded_for_state, live_scan_mode, live_client_mode
    global collecting_scan, collecting_clients, waiting_command_finish
    global last_rendered_lines, last_block_no_newline, bt_initial_clear_pending
    with lock:
        current_ui_menu = "MAIN"
        menu_loaded_for_state = False
        bt_initial_clear_pending = False
        live_scan_mode = False
        live_client_mode = False
        collecting_scan = False
        collecting_clients = False
        waiting_command_finish = True
        last_rendered_lines = 0
        last_block_no_newline = False
        wifi_status.update({"ssid": "--", "bssid": "--", "ch": "-", "cliente": "--", "activo": "ninguno", "ts": None})
        bt_status.update({"tx": "DETENIDA (IDLE / OFF)", "modo": "-", "canal": "-", "hspi": "?", "vspi": "?", "ts": None})
    disable_status_region()


def attempt_resync_after_reset(ser: serial.Serial):
    global consecutive_garbage, resyncing
    with lock:
        if resyncing:
            return
        resyncing = True

    emit(new_lines=["[PY] Posible reset del ESP32 detectado (boton EN) -- resincronizando..."])

    try:
        try:
            ser.reset_input_buffer()
            ser.baudrate = 115200
            time.sleep(0.2)
            ser.reset_input_buffer()
        except (serial.SerialException, OSError):
            emit(new_lines=["[PY] No se pudo resincronizar: el puerto serie se desconecto."])
            return

        ok, mode = _try_bluefi_id_on_open_port(ser, timeout=2.0)
        if not ok:
            emit(new_lines=[
                "[PY] No se pudo resincronizar automaticamente (el ESP32 no respondio a 115200).",
                "[PY] Si el problema sigue, cierra el script ('q') y volve a correrlo.",
            ])
            return

        if mode != "SCRIPT":
            try:
                ser.write(b"script_on\n")
                ser.flush()
                time.sleep(0.3)
                ser.reset_input_buffer()
            except (serial.SerialException, OSError):
                emit(new_lines=["[PY] No se pudo resincronizar: el puerto serie se desconecto."])
                return

        ser.baudrate = 921600
        time.sleep(0.1)

        reset_cached_remote_state()

        if IS_TTY:
            with draw_lock:
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
        emit(new_lines=["[PY] Resincronizado: ESP32 reiniciado (boton EN) y de vuelta en modo Script @ 921600."])
        try:
            ser.write(b"m\n")
            ser.flush()
        except (serial.SerialException, OSError):
            pass
    finally:
        with lock:
            consecutive_garbage = 0
            resyncing = False


def search_for_bluefi_port():
    RETRY_WAIT_S = 1.5
    last_seen_devices = None
    try:
        while True:
            ports = discover_serial_ports()

            if not ports:
                if last_seen_devices != []:
                    print("[PY] Ningun puerto serie conectado todavia. Esperando...")
                last_seen_devices = []
                time.sleep(RETRY_WAIT_S)
                continue

            last_seen_devices = [p.device for p in ports]

            confirmed = []
            for p in ports:
                ok, ser, baud, mode, reason = confirm_bluefi_device(p.device)
                if ok:
                    confirmed.append((p.device, ser, baud, mode))
                else:
                    print(f"  [--] {p.device} - {p.description}: {REASON_MSG.get(reason, 'No se pudo confirmar el dispositivo.')}")

            if len(confirmed) == 1:
                dev, ser, baud, mode = confirmed[0]
                print(f"[PY] {dev} confirmado como Bluefi ({mode} @ {baud}). Usando automaticamente.")
                return confirmed[0]

            if len(confirmed) > 1:
                print("[PY] Mas de un dispositivo respondio como Bluefi. Elegi cual usar:")
                for i, (dev, ser, baud, mode) in enumerate(confirmed, start=1):
                    print(f"  [{i}] {dev}  ({mode} @ {baud})")
                while True:
                    choice = input("Elegi un numero de la lista > ").strip()
                    if not choice:
                        continue
                    if choice.isdigit() and 1 <= int(choice) <= len(confirmed):
                        idx = int(choice) - 1
                        for j, (_, other_ser, _, _) in enumerate(confirmed):
                            if j != idx and other_ser is not None:
                                try:
                                    other_ser.close()
                                except Exception:
                                    pass
                        return confirmed[idx]
                    print("Opcion invalida.")

            print(f"[PY] Ningun puerto confirmado todavia (ver motivo arriba). Reintentando en {RETRY_WAIT_S:.0f}s... (Ctrl-C para cancelar)")
            time.sleep(RETRY_WAIT_S)
    except KeyboardInterrupt:
        print()
        return None, None, None, None


def pick_serial_port():
    if len(sys.argv) > 1:
        manual_port = sys.argv[1]
        ok, ser, baud, mode, reason = confirm_bluefi_device(manual_port)
        if ok:
            print(f"[PY] {manual_port} confirmado como Bluefi ({mode} @ {baud}).")
        else:
            print(f"[PY] {manual_port}")
            print(f"[PY] {REASON_MSG.get(reason, 'No se pudo confirmar el dispositivo.')}")
            print("[PY] Como la ruta se indico a mano, se continua de todas formas.")
        return manual_port, ser, baud, mode

    print("[PY] Buscando el ESP32 con Bluefi (Ctrl-C para elegir un puerto a mano)...")
    dev, ser, baud, mode = search_for_bluefi_port()
    if dev is not None:
        return dev, ser, baud, mode

    print("[PY] Busqueda automatica interrumpida. Eleccion manual:")
    ports = discover_serial_ports()
    if not ports:
        path = input("No hay ningun puerto detectado ahora mismo. Escribi la ruta a mano (ej: /dev/ttyUSB0, COM3) > ").strip()
        return path, None, None, None

    print("[PY] Puertos serie detectados:")
    for i, p in enumerate(ports, start=1):
        print(f"  [{i}] {p.device}  -  {p.description}")
    while True:
        choice = input("Elegi un numero para conectarte de todas formas (o escribi una ruta manual) > ").strip()
        if not choice:
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(ports):
            return ports[int(choice) - 1].device, None, None, None
        return choice, None, None, None


def wait_for_reconnect():
    print("[PY] Conexion perdida. Esperando a que el ESP32 vuelva a aparecer (Ctrl-C para salir)...")
    return search_for_bluefi_port()


def main():
    global live_scan_mode, live_client_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish
    global scan_refresh_count, last_scan_time_str, current_ui_menu, menu_loaded_for_state
    global STATUS_BAR_ENABLED, remote_script_mode, shutting_down

    atexit.register(disable_status_region)

    port, ser, detected_baud, detected_mode = pick_serial_port()

    is_first_connection = True
    shutting_down = False

    while True:
        if ser is None:
            open_baud = detected_baud if detected_baud else BAUD
            try:
                ser = _open_serial_reset_to_app(port, open_baud, 0.2)
            except serial.SerialException as e:
                print(f"[PY] No se pudo abrir {port}: {e}")
                print("[PY] Cierra el Monitor serie de Arduino IDE o revisa el puerto, o prueba otro de la lista.")
                sys.exit(1)
            time.sleep(0.4)
        else:
            ser.timeout = 0.2

        if detected_mode == "NATIVO":
            try:
                ser.write(b"script_on\n")
                ser.flush()
                time.sleep(0.3)
                ser.reset_input_buffer()
            except serial.SerialException:
                pass
            ser.baudrate = 921600
        with lock:
            remote_script_mode = True

        disconnected_event.clear()
        reset_cached_remote_state()

        if not is_first_connection and IS_TTY:
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()

        label = "Conectado" if is_first_connection else "Reconectado"
        with lock:
            waiting_command_finish = True
        emit(new_lines=[f"[PY] {label} a {port} @ {ser.baudrate}. Escribe 'q' o 'exit' para salir."])

        reader_t = threading.Thread(target=serial_reader, args=(ser,), daemon=True)
        watcher_t = threading.Thread(target=menu_watcher, args=(ser,), daemon=True)
        bar_t = threading.Thread(target=status_bar_updater, daemon=True)
        poller_t = threading.Thread(target=bt_status_poller, args=(ser,), daemon=True)
        session_threads = (reader_t, watcher_t, bar_t, poller_t)
        for t in session_threads:
            t.start()

        try:
            ser.write(b"m\n")
            ser.flush()
        except serial.SerialException:
            pass

        is_first_connection = False

        try:
            while not stop_event.is_set() and not disconnected_event.is_set():
                with lock:
                    scan_live = live_scan_mode
                    cli_live = live_client_mode

                if scan_live:
                    watch_live_scan(ser)
                    continue
                if cli_live:
                    watch_live_clients(ser)
                    continue

                cmd = read_command_line()
                clean = cmd.strip()
                low = clean.lower()

                if low in ("exit", "salir", "q"):
                    with lock:
                        waiting_command_finish = False
                    shutting_down = True
                    stop_and_reset_to_main(ser)
                    stop_event.set()
                    break

                if low in ("clear", "cl"):
                    clear_visible_screen()
                    refresh_status_bar()
                    emit()
                    continue

                if low in ("barra", "status", "statusbar"):
                    STATUS_BAR_ENABLED = not STATUS_BAR_ENABLED
                    msg = "[PY] Barra de estado: ON." if STATUS_BAR_ENABLED else "[PY] Barra de estado: OFF."
                    emit(new_lines=[msg])
                    refresh_status_bar()
                    continue

                if low in ("redes", "redlist", "aps"):
                    with lock:
                        rows = list(last_completed_block_rows)
                        ts = last_completed_block_ts
                    from_disk = False
                    if not rows:
                        disk_block = read_last_block_from_txt()
                        from_disk = disk_block is not None

                    clear_visible_screen()
                    refresh_status_bar()

                    if rows:
                        content = format_scan_block(rows, ts)
                        header = [f"=== ULTIMO ESCANEO ({ts}) -- indices vigentes para 'red <n>' ==="]
                    elif from_disk:
                        content = disk_block
                        header = [
                            "=== ULTIMO ESCANEO GUARDADO EN DISCO (de una sesion anterior) ===",
                            "[PY] AVISO: si el ESP32 ya escaneo de nuevo desde entonces, estos indices",
                            "[PY]        pueden no coincidir. Haz 'scan' para refrescar antes de 'red <n>'.",
                        ]
                    else:
                        header = []
                        content = ["(Aun no hay redes guardadas; usa 'scan' primero)"]

                    emit(
                        new_lines=header
                        + content
                        + [f"[PY] Historial completo de todos los escaneos de la sesion: {REDES_TXT_PATH}"]
                    )
                    continue

                with lock:
                    waiting_command_finish = False
                    ui_menu = current_ui_menu

                try:
                    if ui_menu == "WIFI" and low == "scan":
                        clear_visible_screen()
                        refresh_status_bar()
                        with lock:
                            accumulated_aps.clear()
                            scan_refresh_count = 0
                            last_scan_time_str = "--:--:--"
                            live_scan_mode = True
                            waiting_command_finish = False
                            last_rendered_lines = 0
                            last_block_no_newline = False
                        render_live_scan([], last_scan_ch, last_scan_mode, 0, "--:--:--")
                        send_stop_then_scan(ser)
                    elif ui_menu == "WIFI" and low == "list":
                        clear_visible_screen()
                        refresh_status_bar()
                        with lock:
                            current_client_rows.clear()
                            live_client_mode = True
                            waiting_command_finish = False
                            last_rendered_lines = 0
                            last_block_no_newline = False
                        render_live_clients([], last_scan_ch)
                        ser.write(b"list\n")
                        ser.flush()
                    elif low in ("m", "menu") and ui_menu in ("WIFI", "BT"):
                        # Limpia toda la terminal antes de pedir/mostrar el menu
                        # tanto en Wi-Fi como en BT.
                        clear_visible_screen()
                        refresh_status_bar()
                        ser.write((clean + "\n").encode("utf-8"))
                        ser.flush()
                    elif ui_menu == "BT" and low in ("r", "e"):
                        # Comando unificado 'r' (y alias 'e' por compatibilidad):
                        # estado actual, sistema, tarjetas NRF, HSPI y VSPI.
                        # No reinicia las radios ni borra la pantalla de forma
                        # intrusiva; solo consulta y actualiza el estado.
                        ser.write(b"r\n")
                        ser.flush()
                    else:
                        ser.write((clean + "\n").encode("utf-8"))
                        ser.flush()
                except serial.SerialException:
                    handle_disconnect()

        except SerialDisconnected:
            pass
        except (KeyboardInterrupt, EOFError):
            with lock:
                waiting_command_finish = False
            shutting_down = True
            stop_and_reset_to_main(ser)
            stop_event.set()

        for t in session_threads:
            t.join(timeout=1.0)

        if stop_event.is_set():
            break

        try:
            ser.close()
        except Exception:
            pass
        ser = None
        detected_baud = None
        detected_mode = None

        new_port, new_ser, new_baud, new_mode = wait_for_reconnect()
        if new_port is None:
            break
        port, ser, detected_baud, detected_mode = new_port, new_ser, new_baud, new_mode

    reverted_ok = False
    if ser is not None:
        try:
            ser.write(b"script_off\n")
            ser.flush()
            time.sleep(0.3)
            reverted_ok = True
        except Exception:
            pass
        try:
            ser.close()
        except Exception:
            pass
    disable_status_region(force=True)
    if reverted_ok:
        closing_msg = "\n[PY] Conexión cerrada (ESP32 devuelto a NATIVO/115200, listo para Web Serial).\n"
    elif ser is not None:
        closing_msg = (
            "\n[PY] Conexión cerrada. AVISO: no se pudo confirmar que el ESP32 volviera a 115200 "
            "(¿se desconecto el cable?); si usas Web Serial y no responde, resetealo con el boton EN.\n"
        )
    else:
        closing_msg = "\n[PY] Conexión cerrada.\n"
    with draw_lock:
        sys.stdout.write(closing_msg)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
