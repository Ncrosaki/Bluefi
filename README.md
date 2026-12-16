> ⚠️ **DISCLAIMER:** This tool is provided strictly for educational purposes and authorized security testing (e.g. university lab assignments, your own hardware/networks, or environments you have explicit written permission to test). The author assumes **no responsibility or liability whatsoever** for any misuse, damage, illegal activity, or consequences resulting from the use of this software by any third party. By downloading, compiling, flashing, or running this project, **you** accept full and sole responsibility for ensuring your use is legal and authorized wherever you are.

![Bluefi banner](resourses/banner.svg)

# Bluefi

## Web Flasher

Flash Bluefi to an ESP32 directly from your browser, no Arduino IDE or esptool install needed: **[ncrosaki.github.io/BluefiInstaller](https://ncrosaki.github.io/BluefiInstaller/)**

Prefer flashing manually with `esptool`? Precompiled binaries (bootloader + partition table + app) are published on the [Releases](https://github.com/Ncrosaki/Bluefi/releases) page of this repo.

**[English](README.md) | [Español](README.es.md)**

A custom ESP32 firmware and companion Python console for 2.4 GHz wireless security lab work: WiFi reconnaissance and deauthentication/beacon-spam attacks, plus Bluetooth/2.4 GHz band jamming via a pair of nRF24L01 radios. Built from scratch after the target hardware proved incompatible with the Marauder firmware.

---

## What it is

Bluefi is split into two parts that talk to each other over serial:

- **`Firmware_bluefi.ino`** — runs on the ESP32. Provides a text menu over serial with two independent modes: a WiFi lab (recon + attacks) and a BT/2.4 GHz jamming mode driven by two external nRF24L01 modules. Boots at 115200 baud in native mode (readable by any serial monitor, including the web flasher's own console) and switches automatically to 921600 baud once `Bluefi_console.py` connects — then drops back to 115200 when the script disconnects (see [Mode switching](#mode-switching) below).
- **`Bluefi_console.py`** — a Python terminal client that talks to the ESP32 over the serial port. It's not just a passive monitor: it renders live, auto-refreshing tables (airodump-style), keeps a fixed status bar, persists discovered networks to disk, and converts raw packet dumps into real `.pcap` files for Wireshark.

## Hardware

- 1x ESP32 dev board
- 2x nRF24L01(+) modules, wired to two separate SPI buses:

| Module | Bus | CE | CSN | SCK | MOSI | MISO |
|---|---|---|---|---|---|---|
| Mod1 | HSPI | 16 | 15 | 14 | 13 | 12 |
| Mod2 | VSPI | 22 | 21 | 18 | 23 | 19 |

## Firmware features

### WiFi lab (`w`)

**Reconnaissance**
- `scan` — continuous network scan, auto-refreshing every 4s
- `red <n>` — select a target network by index (locks onto its BSSID/channel and starts passive sniffing)
- `list` — live client list for the selected network (auto-refresh every 2s), built by passively parsing 802.11 frame addressing (promiscuous mode)
- `sel <n>` — select a target client from the list

**Attacks** (require a selected network + client)
- `burst [n]` — bounded deauthentication burst (200 frames by default), sent both AP→client and client→AP
- `start` — continuous deauthentication until stopped
- `beacon` — beacon spam: broadcasts fake SSIDs from a rotating list, each from a randomized, locally-administered MAC
- `ms <80-1000>` — TX interval in ms (kept at 80 ms minimum to avoid overflowing the ESP32's TX queue — see Known Issues)
- `ch <1-13>` — manually set the WiFi channel
- `stop` — stops any running attack or auto-refresh

**Capture**
- `sniff` — toggles a console log of sniffed frame types/subtypes/RSSI
- `pcap` — starts/stops raw 802.11 capture to SPIFFS (`/capture.pcap`), filtered to the selected target BSSID when one is set
- `hex` — dumps the captured pcap file as hex over serial, so the Python console can reconstruct a real `.pcap` file on the host machine

Deauth and beacon-spam frames are injected with `esp_wifi_80211_tx()`, with the IDF's raw-frame sanity check stubbed out (`ieee80211_raw_frame_sanity_check` returns 0) to allow arbitrary raw frame injection.

### BT / 2.4 GHz mode (`b`)

This is not a Bluetooth protocol attack — it's wideband RF jamming of the 2.4 GHz ISM band (which Bluetooth's frequency-hopping occupies), done by driving the two nRF24L01 radios into a constant-carrier transmit state and sweeping them across channels.

- `1` — sweep mode 1: channels 0–14
- `2` — sweep mode 2: channels 2–79, step 2 (covers the full ISM band)
- `s` — stop transmission
- `e` — show current status
- `r` — check whether both nRF24 modules respond over SPI (wiring/soldering check)
- `m` — show the menu

### Mode switching

The firmware always boots in **NATIVO** mode at 115200 baud — the universal default for any serial tool, so the ESP32 is always immediately usable from a plain monitor or the web flasher's console, with no setup step. It never needs a reset or a manual command to get there: nothing is persisted between boots, so power-cycling or reflashing always lands back in this state.

`Bluefi_console.py` upgrades it automatically: on connect, it sends `script_on`, the firmware replies and switches to **SCRIPT** mode @ 921600 baud (fast enough for `hex` dumps to be practical); on exit (including a crash) it sends `script_off` to drop the board back to NATIVO @ 115200, so it's left ready for whoever uses it next.

### Status reporting

Both modes print a one-line status summary after every command (target network/client/active attack for WiFi; TX state/mode/channel/radio health for BT), which the Python console parses to drive its live status bar — the firmware never has to be polled for this.

## Python console (`Bluefi_console.py`)

- Serial client, threaded: a reader thread parses firmware output, a watcher thread nudges the firmware to reprint its menu if it's slow to do so (BT needs extra margin since radio init blocks for ~800ms), and an updater thread keeps the status bar ticking.
- **Automatic mode handshake**: sends `script_on` on connect and `script_off` on exit/crash — see [Mode switching](#mode-switching) above.
- **Live tables**: WiFi scan and client-list results are redrawn in place (no scrollback spam) while in live mode; press `q` or type `stop` to exit back to the prompt.
- **Persistent recon, crash-safe history**: every completed scan cycle is appended as its own timestamped block to `redes_detectadas.txt` — nothing is ever overwritten, so the file doubles as a full session history. Run `redes` to print just the most recent block (the one whose indices are still valid for `red <n>` right now), not the whole accumulated file.
- **Fixed status bar**: top two terminal rows are reserved (via a VT100 scroll region) for a live status line — bold, and colored only by meaning (red = an attack is actually transmitting, blue = recon/auto-refresh running, no color otherwise). Toggle with `barra`.
- **PCAP reconstruction**: automatically catches the firmware's hex dump, strips non-hex noise, and writes a real `capture.pcap` to disk, ready to open in Wireshark.
- Local-only commands (never sent to the ESP32): `redes`, `clear`/`cl`, `barra`/`status`, `exit`/`salir`/`q`.

## Usage

```bash
python3 Bluefi_console.py /dev/ttyUSB0
```
(defaults to `/dev/ttyUSB0` if no port is given — edit `PORT` at the top of the script if yours differs)

At the ESP32's main menu, choose `w` for WiFi or `b` for BT. Type `menu`/`m` at any time to reprint the current mode's command list.

## Known issues / limitations

- **BT jamming — PLL "stuck" bug (fixed):** the nRF24 library's `stopConstCarrier()` clears the continuous-wave bits *before* dropping CE, the reverse of what several nRF24 clones need to leave the PLL in a clean state. Left as-is, the first `startConstCarrier()` of a session would work, but a second start after a stop would fail to re-lock. Fixed by fully re-running radio configuration (equivalent to a fresh `begin()`, including re-setting max TX power) on every stop, instead of only toggling the power bit.
- **BT jamming — signal strength after switching modes:** `startConstCarrier()` internally toggles a feature register every call; calling it an odd number of times without a stop in between leaves that register in the wrong state and weakens the carrier. Mitigated by forcing a full stop/reinit before switching between mode 1 and mode 2. A very slight power/noise difference compared to the very first boot of a session may still remain.
- **BT mode 2 sweep:** occasional channel-skipping artifacts have been observed during the 2–79 step-2 sweep under real hardware/timing conditions.
- **Deauth TX interval:** values below ~80ms can overflow the ESP32's internal TX queue (`error 257`); the firmware clamps the configurable interval to 80–1000ms for this reason.
- **Client detection accuracy:** client discovery is entirely passive (address parsing from sniffed frames near the target BSSID) — a client that stays silent for the whole observation window won't appear.
- Tested against hardware incompatible with Marauder; not validated against other ESP32 boards or nRF24 clones beyond the author's own units.

## Project background

Originally scoped around the Marauder firmware, which turned out to be incompatible with the available hardware — the firmware here was built from scratch to meet the same lab requirements (passive recon, deauth/beacon spam against a target AP, and BT/2.4GHz jamming against a target device), with the accompanying Python console built to make the serial workflow usable in real time.
