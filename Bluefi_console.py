import re
import sys
import time
import shutil
import termios
import tty
import select
import threading
import atexit
import serial

try:
    from serial.tools import list_ports
except ImportError:
    list_ports = None  # pyserial sin el submodulo tools (muy raro, pero no debe romper el programa)

BAUD = 921600  # Coincide con el nuevo Serial.begin(921600) del firmware
PCAP_OUT = "capture.pcap"
REDES_TXT_PATH = "redes_detectadas.txt"  # archivo en disco con TODAS las redes vistas hasta ahora

capturing_hex = False
hex_chunks = []

collecting_scan = False
current_scan_rows = []
accumulated_aps = {}  # bssid -> (idx, ch, rssi, bssid, ssid)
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
BAR_ROWS = 2  # fila 1: texto de estado: fila 2: linea de marco ("-----")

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
# WIFI (printWifiStatusLine) o BT ('e'/'r' -> printBtStatus/printRadioStatus).
# El script NUNCA manda nada extra al ESP32 para refrescar esto: solo
# cachea lo ultimo que llego y redibuja la linea con eso. Si el ESP32 no ha
# mandado una actualizacion reciente, la linea lo indica ("sin datos aun" o
# la hora de la ultima actualizacion) en vez de inventarse un dato nuevo.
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
        # Sin terminal real (redirigido a archivo, etc.): nada de ANSI,
        # simplemente se imprime todo en orden, como un log plano.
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


def enable_status_region():
    """
    Reserva las filas 1-2 de la terminal para la barra (fila 1: texto;
    fila 2: linea de marco "-----"), usando una region de scroll (DECSTBM):
    todo lo que se escriba normalmente (prompt, lineas del ESP32) a partir
    de ahora se desplaza SOLO desde la fila 3 en adelante. Las filas 1-2
    quedan totalmente aparte, y nunca se ven afectadas por el scroll normal
    ni se mezclan con el.

    Se llama UNA sola vez al entrar a WIFI/BT (nunca en medio de una
    sesion ya en curso: ver la nota junto a BAR_ACTIVE mas arriba).
    """
    global BAR_ACTIVE
    if not IS_TTY or BAR_ACTIVE:
        return
    rows = term_height()
    if rows < 10:
        return  # terminal demasiado chica: no vale la pena, se deja sin barra
    with draw_lock:
        sys.stdout.write(f"\033[{BAR_ROWS + 1};{rows}r")  # region: fila 3..rows
        sys.stdout.write(f"\033[{BAR_ROWS + 1};1H")       # cursor al tope de esa region
        # El marco (fila 2) es estatico: se dibuja una sola vez aqui, no
        # hace falta refrescarlo en cada tick.
        sys.stdout.write(f"\033[2;1H\033[2K{'-' * term_width()}")
        sys.stdout.write(f"\033[{BAR_ROWS + 1};1H")
        sys.stdout.flush()
    BAR_ACTIVE = True


def disable_status_region():
    """
    Libera las filas 1-2 (borra lo que tuvieran) y devuelve la terminal a
    su comportamiento normal de scroll de pantalla completa. Se llama al
    volver a MAIN y SIEMPRE al cerrar el programa — si no se hace esto al
    salir, la terminal del usuario queda con el scroll roto incluso
    despues de que el script termino.
    """
    global BAR_ACTIVE
    if not IS_TTY or not BAR_ACTIVE:
        return
    rows = term_height()
    with draw_lock:
        sys.stdout.write("\033[1;1H\033[2K")  # limpia la fila de texto
        sys.stdout.write("\033[2;1H\033[2K")  # limpia la fila de marco
        sys.stdout.write("\033[r")            # resetea la region a pantalla completa
        sys.stdout.write(f"\033[{rows};1H")
        sys.stdout.flush()
    BAR_ACTIVE = False


def draw_status_bar(text):
    """
    Escribe `text` en la fila 1 SIN mover el cursor real del programa:
    guarda la posicion del cursor, salta a la fila 1, limpia y escribe, y
    regresa el cursor a donde estaba. Si BAR_ACTIVE es False (no se llamo
    enable_status_region, p.ej. porque estamos en MAIN), no hace nada.
    """
    if not IS_TTY or not BAR_ACTIVE:
        return
    with draw_lock:
        sys.stdout.write("\0337")      # guarda posicion de cursor
        sys.stdout.write("\033[1;1H")  # va a la fila 1
        sys.stdout.write("\033[2K")
        sys.stdout.write(text)
        sys.stdout.write("\0338")      # restaura posicion de cursor
        sys.stdout.flush()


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
    # NOTA: ya NO se excluye el modo en vivo de scan/list aqui. La barra se
    # activa una sola vez al entrar a WIFI/BT y se queda activa durante
    # TODA la sesion, incluyendo scan/list — apagarla y prenderla de nuevo
    # a mitad de una sesion es exactamente lo que causaba el "menu cortado"
    # (el cursor se reubica al reactivar la region). Las tablas de
    # render_live_scan/render_live_clients ya quedan contenidas dentro del
    # area de scroll (filas 3 en adelante), asi que conviven bien con la
    # barra fija sin tocarla.
    show = STATUS_BAR_ENABLED and menu_now in ("WIFI", "BT")
    if show:
        enable_status_region()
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

      1) Si hay `new_lines` (una linea que llego del ESP32, un mensaje de
         pcap, etc.), se borra el prompt actual y se imprime ese contenido
         CON salto de linea final, quedando confirmado en el scroll normal
         para siempre.
      2) Se vuelve a dibujar el prompt, fresco, con lo que el usuario lleva
         escrito hasta ahora.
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
    # Hilo de SOLO redibujado: nunca escribe al puerto serie. Refresca la
    # barra fija (fila 1) cada 0.5s para que el reloj / "hace cuanto" se vea
    # vivo aunque no llegue nada nuevo del ESP32. Ya NO toca el prompt (ese
    # vive en el scroll normal, lo redibuja emit() cuando hace falta).
    while not stop_event.is_set():
        refresh_status_bar()
        time.sleep(0.5)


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

    while not stop_event.is_set():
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
        # necesidad (pasa, por ejemplo, si conectas el script a un ESP32 que
        # ya estaba encendido de antes y el script nunca vio su banner de
        # arranque). La linea de estado ya te dice que estas en MAIN y que
        # hacer, asi que no hace falta insistir con nada.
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


def save_redes_to_txt():
    """
    Vuelca TODAS las redes acumuladas hasta ahora (accumulated_aps) a un
    archivo .txt en disco (REDES_TXT_PATH), sobrescribiendolo cada vez. Se
    llama automaticamente cada vez que se actualiza accumulated_aps (nueva
    fila de scan, o cierre de un ciclo de escaneo), asi el archivo siempre
    refleja el ultimo estado conocido, incluso si cierras el script.

    Se llama FUERA de cualquier 'with lock' que ya este sostenido por el
    llamador (esta funcion toma su propio lock), para no anidar locks.
    """
    with lock:
        rows = list(accumulated_aps.values())
    try:
        rows_sorted = sorted(rows, key=lambda r: int(r[0]))
    except (ValueError, TypeError):
        rows_sorted = rows

    lines = [
        f"Redes detectadas (actualizado: {time.strftime('%Y-%m-%d %H:%M:%S')}) - Total: {len(rows_sorted)}",
        "IDX  CH   RSSI   BSSID              SSID",
        "----------------------------------------------------------------------",
    ]
    for r in rows_sorted:
        ssid_disp = r[4] if r[4] else "<OCULTA>"
        lines.append(f"[{r[0]}]  {r[1]:<4} {r[2]:<6} {r[3]:<18} {ssid_disp}")

    try:
        with open(REDES_TXT_PATH, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError:
        pass  # si no se pudo escribir (disco lleno, permisos, etc.), seguimos sin romper el flujo


def serial_reader(ser: serial.Serial):
    global capturing_hex, hex_chunks
    global collecting_scan, current_scan_rows, live_scan_mode, scan_refresh_count, last_scan_time_str, last_scan_ch, last_scan_mode
    global collecting_clients, current_client_rows, live_client_mode
    global current_ui_menu, menu_loaded_for_state, waiting_command_finish, last_rx_time
    global last_rendered_lines, last_block_no_newline

    while not stop_event.is_set():
        try:
            raw = ser.readline()
            if not raw:
                continue
            line = raw.decode("utf-8", errors="replace")
            clean = clean_terminal_text(line)
            stripped = clean.strip()
            if not stripped:
                continue

            with lock:
                last_rx_time = time.monotonic()
                if "MODO WIFI ACTIVADO" in stripped:
                    current_ui_menu = "WIFI"
                    menu_loaded_for_state = False
                elif "MODO BT / 2.4GHz ACTIVADO" in stripped:
                    current_ui_menu = "BT"
                    menu_loaded_for_state = False
                elif "REGRESANDO AL MENU PRINCIPAL" in stripped:
                    current_ui_menu = "MAIN"
                    # El banner de retorno YA es la confirmacion de que el
                    # prompt de MAIN esta mostrado, asi que se marca aqui
                    # mismo como cargado (si no, menu_watcher mandaria
                    # 'menu\n' en bucle mientras estas parado en MAIN).
                    menu_loaded_for_state = True
                    live_scan_mode = False
                    live_client_mode = False
                    collecting_scan = False
                    collecting_clients = False
                    returned_to_main_event.set()
                elif "MENU WIFI" in stripped:
                    # FIX (desync MAIN/WIFI/BT): este encabezado SOLO lo
                    # imprime el firmware estando de verdad en modo WIFI.
                    # Antes solo se marcaba menu_loaded_for_state = True,
                    # pero current_ui_menu no se corregia. Si el script se
                    # conecta a un ESP32 que YA estaba en WIFI o BT desde
                    # antes (sin pasar por el banner ">>> MODO ... ACTIVADO
                    # <<<"), current_ui_menu se quedaba pegado en "MAIN" para
                    # siempre, aunque el firmware respondiera como WIFI/BT.
                    # Corregirlo aqui, usando este encabezado como señal
                    # confiable, resincroniza al script sin necesidad de
                    # reiniciar el ESP32.
                    current_ui_menu = "WIFI"
                    menu_loaded_for_state = True
                elif "MENU CONTROL" in stripped:
                    current_ui_menu = "BT"
                    menu_loaded_for_state = True
                elif "MENU PRINCIPAL" in stripped:
                    current_ui_menu = "MAIN"
                    menu_loaded_for_state = True

            # Cualquiera de los casos de arriba pudo haber cambiado de menu
            # (o confirmado uno). Se refresca la barra fija aqui mismo para
            # que aparezca/desaparezca al instante, en vez de esperar hasta
            # 0.5s al proximo tick de status_bar_updater.
            refresh_status_bar()

            # --- Estado en vivo: solo CACHEA. No hace 'continue' aqui: la
            # --- misma linea sigue su camino normal mas abajo y, al no
            # --- matchear ningun otro caso especial, termina en el
            # --- fallback final, que la imprime Y refresca el bloque de
            # --- estado+prompt EN UNA SOLA LLAMADA A emit(). Asi no hace
            # --- falta duplicar el redibujado aqui.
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
                # Se vuelca a disco en CADA fila nueva (no solo al cerrar el
                # ciclo de scan): asi el .txt en la maquina fisica queda al
                # dia incluso si cortas el escaneo a mitad de camino.
                save_redes_to_txt()
                continue

            if "Usa 'red <indice>'" in stripped:
                with lock:
                    collecting_scan = False
                    merged = merge_scan_rows(current_scan_rows)
                    current_scan_rows = []
                    scan_refresh_count += 1
                    last_scan_time_str = time.strftime("%H:%M:%S")
                    is_live = live_scan_mode
                    ch_disp = last_scan_ch
                    mode_disp = last_scan_mode
                    ref_num = scan_refresh_count
                    ts_disp = last_scan_time_str
                if is_live:
                    render_live_scan(merged, ch_disp, mode_disp, ref_num, ts_disp)
                save_redes_to_txt()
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

            with lock:
                should_print = not any_live_mode()
                if should_print:
                    waiting_command_finish = True
            if should_print:
                emit(new_lines=[clean])

        except serial.SerialException as e:
            if not stop_event.is_set():
                with draw_lock:
                    sys.stdout.write(f"\n[PY] Error de puerto serie: {e}\n")
                    sys.stdout.flush()
                    with lock:
                        last_rendered_lines = 0
                        last_block_no_newline = False
                stop_event.set()
            break


def drain_stdin_briefly(fd: int):
    while True:
        rlist, _, _ = select.select([fd], [], [], 0.02)
        if not rlist:
            break
        try:
            data = sys.stdin.read(1)
            if not data:
                break
        except Exception:
            break


def watch_live_scan(ser: serial.Serial):
    global live_scan_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish, last_rx_time
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    buf = ""
    # NOTA: ya NO se apaga la barra aqui. Se deja la region de scroll tal
    # cual estaba (activa, si estamos en WIFI) — la tabla de redes en vivo
    # ya se dibuja contenida dentro del area de scroll (filas 3 en
    # adelante), asi que no compite con la barra. Apagarla y prenderla de
    # nuevo en cada scan era justo lo que causaba el "menu cortado".
    try:
        tty.setcbreak(fd)
        while not stop_event.is_set():
            with lock:
                if not live_scan_mode:
                    break
            rlist, _, _ = select.select([sys.stdin], [], [], 0.1)
            if rlist:
                ch = sys.stdin.read(1)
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
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        refresh_status_bar()


def watch_live_clients(ser: serial.Serial):
    global live_client_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish, last_rx_time
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    buf = ""
    # NOTA: igual que en watch_live_scan, ya no se apaga la barra aqui.
    try:
        tty.setcbreak(fd)
        while not stop_event.is_set():
            with lock:
                if not live_client_mode:
                    break
            rlist, _, _ = select.select([sys.stdin], [], [], 0.1)
            if rlist:
                ch = sys.stdin.read(1)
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
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        refresh_status_bar()


def read_command_line():
    """
    Reemplaza el input() bloqueante del modo de comando normal (MAIN/WIFI/BT,
    fuera de scan/list en vivo). Lee caracter por caracter en modo "cbreak",
    igual que watch_live_scan/watch_live_clients, pero en vez de solo mirar
    si escribiste 'q'/'stop', construye el comando completo en
    pending_input_buf y lo redibuja en pantalla en cada tecla via emit().

    pending_input_buf es una variable GLOBAL que cualquier otro hilo
    (serial_reader, el tick de la barra, etc.) puede leer. Asi, cuando ese
    hilo imprime algo nuevo (p.ej. una linea de 'sniff'), lo hace con
    emit(new_lines=[...]), que automaticamente redibuja el prompt con lo
    que ya llevabas escrito despues de confirmar esa linea nueva arriba.
    Tu comando no se pierde ni se corta a la mitad.
    """
    global pending_input_buf, last_rendered_lines, last_block_no_newline
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        with lock:
            pending_input_buf = ""
        emit()
        while not stop_event.is_set():
            rlist, _, _ = select.select([sys.stdin], [], [], 0.1)
            if not rlist:
                continue
            data = sys.stdin.read(1)
            if data == "":
                raise EOFError
            if data == "\x03":  # Ctrl-C
                raise KeyboardInterrupt
            if data in ("\n", "\r"):
                with lock:
                    line = pending_input_buf
                    pending_input_buf = ""
                with draw_lock:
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
            # Teclas de control/escape (flechas, etc.) se ignoran en vez de
            # meterse como basura en el comando.
        raise EOFError
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def discover_serial_ports():
    """
    Lista los puertos serie que el sistema operativo ve conectados ahora
    mismo (funciona igual en Linux, macOS y Windows gracias a pyserial).
    Si el submodulo list_ports no esta disponible por algun motivo, se
    devuelve una lista vacia en vez de reventar el programa.

    FILTRO: en Linux, el driver de UART clasico (8250/16550) crea de
    entrada /dev/ttyS0 .. /dev/ttyS31 (o similar) en CASI cualquier
    instalacion, haya o no hardware serial real conectado -- son un
    resabio de los puertos COM de PCs antiguas. pyserial los lista igual
    porque el nodo existe en /dev, pero no hay nada real respondiendo ahi
    (por eso su descripcion sale "n/a"). Un adaptador USB-serial de
    verdad (CP2102, CH340, FTDI, etc., que es como se conecta cualquier
    placa ESP32) SIEMPRE trae un VID/PID (identificador USB de
    fabricante/producto); estos ttySN fantasma, nunca. Se descartan los
    puertos sin VID/PID para no inundar el menu con decenas de entradas
    que nunca van a funcionar.
    """
    if list_ports is None:
        return []
    try:
        all_ports = list_ports.comports()
    except Exception:
        return []
    real_ports = [p for p in all_ports if getattr(p, "vid", None) is not None]
    return sorted(real_ports, key=lambda p: p.device)


def pick_serial_port():
    """
    Decide que puerto usar, pensado para que el programa "simplemente
    funcione" al bajarlo de GitHub en cualquier maquina, sin que nadie
    tenga que tocar el codigo:

      - Si se paso una ruta por linea de comandos (como ya se hacia
        antes: `python3 Bluefi_console.py /dev/ttyUSB0`), se respeta tal
        cual, sin escanear nada. Esto sigue andando exactamente igual que
        siempre.
      - Si NO se paso nada, se escanean los puertos serie conectados:
          * Ninguno encontrado -> se avisa y se sale (no hay nada a que
            conectarse; no tiene sentido adivinar una ruta).
          * Uno solo -> se usa automaticamente, sin preguntar nada: es
            el caso tipico (solo el ESP32 conectado).
          * Varios -> se muestra un mini menu numerado para elegir cual
            es el dispositivo correcto (por ejemplo, si tambien hay un
            mouse/teclado inalambrico USB u otra placa conectada).

    Esto se ejecuta ANTES de abrir la conexion serie y ANTES de arrancar
    cualquier hilo de fondo, asi que un simple input() bloqueante aca es
    perfectamente seguro: todavia no hay nadie mas escribiendo a la
    terminal que pueda chocar con el.
    """
    if len(sys.argv) > 1:
        return sys.argv[1]

    ports = discover_serial_ports()

    if not ports:
        print("[PY] No se encontro ningun puerto serie conectado.")
        print(f"[PY] Conecta el dispositivo, o indica la ruta manualmente:")
        print(f"[PY]   python3 {sys.argv[0]} /dev/ttyUSB0   (Linux/macOS)")
        print(f"[PY]   python3 {sys.argv[0]} COM3           (Windows)")
        sys.exit(1)

    if len(ports) == 1:
        chosen = ports[0].device
        print(f"[PY] Puerto serie detectado: {chosen} ({ports[0].description}). Usando automaticamente.")
        return chosen

    print("[PY] Se encontraron varios puertos serie conectados:")
    for i, p in enumerate(ports, start=1):
        print(f"  [{i}] {p.device}  -  {p.description}")
    while True:
        choice = input("Elegi un numero de la lista (o escribi una ruta manual) > ").strip()
        if not choice:
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(ports):
            return ports[int(choice) - 1].device
        # No es un numero valido de la lista: se interpreta como una ruta
        # escrita a mano (por si el dispositivo correcto no aparecio en el
        # escaneo por algun motivo, p.ej. permisos).
        return choice


def main():
    global live_scan_mode, live_client_mode, last_rendered_lines, last_block_no_newline, waiting_command_finish
    global scan_refresh_count, last_scan_time_str, current_ui_menu, menu_loaded_for_state
    global STATUS_BAR_ENABLED

    # Red de seguridad adicional al 'finally' de mas abajo: si el programa
    # termina de forma anormal (una excepcion no prevista, una señal, etc.)
    # y el 'finally' no llega a ejecutarse, esto garantiza que la terminal
    # del usuario no quede con el scroll roto por una region reservada a
    # medias.
    atexit.register(disable_status_region)

    port = pick_serial_port()
    try:
        ser = serial.Serial(port, BAUD, timeout=0.2)
    except serial.SerialException as e:
        print(f"[PY] No se pudo abrir {port}: {e}")
        print("[PY] Cierra el Monitor serie de Arduino IDE o revisa el puerto, o prueba otro de la lista.")
        sys.exit(1)

    time.sleep(0.4)

    # IMPORTANTE: los mensajes de bienvenida se imprimen ANTES de arrancar
    # los hilos de fondo (serial_reader, menu_watcher, status_bar_updater).
    # Si se arrancaran antes, status_bar_updater podria disparar su primer
    # emit() (dejando el cursor pegado al final de "[MAIN] > ", sin salto de
    # linea) justo en medio de estos print(), que no pasan por draw_lock,
    # resultando en texto pegado tipo "[MAIN] > [PY] Conectado a...". Al
    # imprimir esto primero (sin hilos corriendo todavia que puedan
    # interferir) y recien despues arrancar los hilos, se elimina esa
    # carrera de raiz.
    startup_lines = [
        f"[PY] Conectado a {port} @ {BAUD}. Escribe 'q' o 'exit' para salir.",
        f"[PY] Comando 'redes' muestra el listado completo de redes vistas (guardado en {REDES_TXT_PATH}), con scroll normal.",
    ]
    with lock:
        waiting_command_finish = True
    emit(new_lines=startup_lines)

    threading.Thread(target=serial_reader, args=(ser,), daemon=True).start()
    threading.Thread(target=menu_watcher, args=(ser,), daemon=True).start()
    threading.Thread(target=status_bar_updater, daemon=True).start()

    try:
        while not stop_event.is_set():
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
                stop_and_reset_to_main(ser)
                break

            if low in ("clear", "cl"):
                # Limpieza MANUAL de pantalla, solo del lado de la terminal.
                # No manda nada al ESP32, no toca ningun estado (scan, list,
                # sniff, pcap, etc.). No borra el scrollback real: \033[2J
                # solo limpia la pantalla VISIBLE, el historial sigue ahi
                # si haces scroll hacia arriba.
                #
                # Si la barra esta activa, las filas 1-2 estan reservadas
                # para ella (texto + marco): no se limpian con el resto ni
                # el cursor vuelve ahi. Se limpia solo el area de scroll
                # normal (fila 3 en adelante) y se deja que
                # refresh_status_bar() redibuje la barra en sus filas aparte.
                with lock:
                    last_rendered_lines = 0
                    last_block_no_newline = False
                if BAR_ACTIVE:
                    sys.stdout.write(f"\033[{BAR_ROWS + 1};1H\033[J")
                else:
                    sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
                refresh_status_bar()
                emit()
                continue

            if low in ("barra", "status", "statusbar"):
                # Comando LOCAL: no se envia nada al ESP32. Solo prende/apaga
                # la barra fija por si la preferis mas limpia.
                STATUS_BAR_ENABLED = not STATUS_BAR_ENABLED
                msg = "[PY] Barra de estado: ON." if STATUS_BAR_ENABLED else "[PY] Barra de estado: OFF."
                emit(new_lines=[msg])
                refresh_status_bar()
                continue

            if low in ("redes", "redlist", "aps"):
                # Comando LOCAL: no se envia nada al ESP32. Lee el archivo
                # REDES_TXT_PATH (que save_redes_to_txt() mantiene al dia
                # cada vez que llega una red nueva del escaneo) y lo imprime
                # con emit(), es decir, como texto normal con salto de linea
                # -- NO como el bloque "en vivo" de redraw_block(), que se
                # autoborra en cada refresco.
                #
                # FIX (no se podia hacer scroll hacia atras para ver toda la
                # lista): aunque esto se imprime "normal", la barra de
                # estado fija (WIFI/BT) mantiene una REGION DE SCROLL
                # reservada (DECSTBM, filas 3 en adelante -- ver
                # enable_status_region()). Con esa region activa, muchas
                # terminales NO agregan al historial real (scrollback) lo
                # que se "cae" por arriba de esa region, asi que por mas
                # que la impresion sea normal, jamas quedaba disponible
                # para scrollear hacia atras. La solucion es soltar la
                # region por completo ANTES de imprimir el listado (asi
                # vuelve a ser scroll de pantalla completa, que si entra al
                # historial real) y reactivarla DESPUES.
                try:
                    with open(REDES_TXT_PATH, "r", encoding="utf-8") as f:
                        content = f.read().splitlines()
                except OSError:
                    content = ["(Aun no hay redes guardadas; usa 'scan' primero)"]

                was_bar_active = BAR_ACTIVE
                if was_bar_active:
                    disable_status_region()

                emit(new_lines=["=== REDES DETECTADAS (listado completo, guardado en disco) ==="] + content)

                if was_bar_active:
                    # Empuja el cursor hasta el fondo REAL de la terminal
                    # antes de reactivar la region: asi se garantiza que
                    # todo lo recien impreso ya hizo scroll "de verdad" (y
                    # por lo tanto quedo en el historial) antes de volver a
                    # reservar las filas 1-2 para la barra.
                    rows = term_height()
                    sys.stdout.write("\n" * rows)
                    sys.stdout.flush()
                    refresh_status_bar()
                continue

            with lock:
                waiting_command_finish = False
                ui_menu = current_ui_menu  # relectura fresca justo antes de decidir

            if ui_menu == "WIFI" and low == "scan":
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
                with lock:
                    current_client_rows.clear()
                    live_client_mode = True
                    waiting_command_finish = False
                    last_rendered_lines = 0
                    last_block_no_newline = False
                render_live_clients([], last_scan_ch)
                ser.write(b"list\n")
                ser.flush()
            else:
                ser.write((clean + "\n").encode("utf-8"))
                ser.flush()

    except (KeyboardInterrupt, EOFError):
        with lock:
            waiting_command_finish = False
        stop_and_reset_to_main(ser)
    finally:
        stop_event.set()
        ser.close()
        # CRITICO: si la barra sigue activa (region de scroll reservando la
        # fila 1), hay que liberarla ANTES de salir. Si no, la terminal del
        # usuario queda con el scroll roto (limitado a partir de la fila 2)
        # incluso despues de que este script termino.
        disable_status_region()
        # Escritura directa (no emit()): el programa ya esta cerrando, no
        # hace falta redibujar un bloque de estado+prompt despues de esto.
        with draw_lock:
            sys.stdout.write("\n[PY] Conexión cerrada.\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
