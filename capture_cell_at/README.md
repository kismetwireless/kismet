# Kismet Cell Tower Capture Source

A cellular modem AT command capture source for Kismet that tracks cell towers
as devices, supporting Quectel and Telit modems via their vendor-specific
engineering AT commands.

## Overview

This patch adds cell tower tracking to Kismet by communicating with cellular
modems over serial AT command interfaces. Each modem becomes a Kismet data
source that periodically queries the modem's engineering mode and reports
visible cell towers (serving and neighbor) as tracked devices.

### Components

| File | Purpose |
|------|---------|
| `capture_cell_at/capture_cell_at.c` | Pure C capture binary — serial I/O, AT parsers, scan scheduler |
| `capture_cell_at/Makefile.in` | Build system for the capture binary |
| `capture_cell_at/profiles/*.json` | Modem profile definitions with command references |
| `phy_cell.h` / `phy_cell.cc` | Cell PHY handler — device tracking, JSON dissection |
| `datasource_cell_at.h` / `datasource_cell_at.cc` | Datasource type registration |
| `http_data/js/kismet.ui.cell.js` | Web UI detail panel and device columns |
| `kis_wiglecsvlogfile.cc` / `.h` | WiGLE CSV export additions |
| `kismet_server.cc` | Server registration (PHY + datasource) |
| `Makefile.in` | Build targets for PHY and datasource objects |

### Data Flow

```
Modem RF → AT Commands → Serial Port → capture_cell_at (C binary)
    → JSON via cf_send_json() → msgpack IPC → Kismet Server
    → phy_cell.cc (dissect JSON, create/update device)
    → Device Tracker → Web UI / Database / WiGLE CSV
```

## Supported Modems

### Quectel RM500Q Series (5G NR + LTE)

**Command Reference:**
- Document: *RG50xQ&RM5xxQ Series AT Commands Manual*
- Filename: `Quectel_RG50xQ_RM5xxQ_Series_AT_Commands_Manual_V1.2.pdf`
- Version: V1.2
- Date: 2021-08-09

**Applicable models:** RM500Q-AE, RM500Q-GL, RM502Q-AE, RM505Q-AE, RM510Q-GL,
RG500Q-EA, RG502Q-EA

**Commands used:**
| Command | Section | Purpose |
|---------|---------|---------|
| `AT+QENG="servingcell"` | §5 Network Service | Serving cell info (LTE or NR5G-SA/NSA) |
| `AT+QENG="neighbourcell"` | §5 Network Service | Intra/inter-frequency LTE neighbor cells |
| `AT+QSCAN=3,1` | §5 Network Service | Full band scan across all enabled bands |

**Serving cell response format (NR5G-SA):**
```
+QENG: "servingcell","state","NR5G-SA","FDD/TDD",MCC,MNC,cellID,PCID,TAC,ARFCN,band,NR_DL_BW,RSRP,RSRQ,SINR,scs,srxlev
```

**Serving cell response format (LTE):**
```
+QENG: "servingcell","state","LTE","FDD/TDD",MCC,MNC,cellID,PCID,EARFCN,band,UL_BW,DL_BW,TAC,RSRP,RSRQ,RSSI,SINR,CQI,tx_power,srxlev
```
CQI is read only from this 20-field form, and only when the state is `CONNECT`.

### Quectel RM520N-GL Series (5G NR + LTE, SDX62)

**Command Reference:**
- Document: *RG520N&RG525F&RG5x0F&RM5x0N Series AT Commands Manual*
- Filename: `Quectel_RG520NRG525FRG5x0FRM5x0N_Series_AT_Commands_Manual_V1.1.pdf`
- Version: V1.1
- Date: 2025-02-20

This is a **distinct profile from RM500Q** — RM500Q is SDX55, RM520N-GL is
SDX62. They share no firmware strings and use different AT manuals.

**Applicable models:** RM520N-GL, RM520N-CN, RM530N-GL, RG520N-NA, RG520N-EB,
RG520N-EU, RG520N-LA, RG520N-GT, RG525F-NA. (The manual also covers the RG520F
and RG530F series; concrete variant names are not enumerated in it.)

**Commands used:**
| Command | Section | Purpose |
|---------|---------|---------|
| `AT+QENG="servingcell"` | §5 Network Service | Serving cell info (LTE or NR5G-SA/NSA) |
| `AT+QENG="neighbourcell"` | §5 Network Service | Intra/inter-frequency LTE neighbor cells |
| `AT+QSCAN=3,1` | §5 Network Service | Full band scan, mixed NR5G/LTE rows |

Serving and neighbor response formats match the RM500Q series (above).

**Divergences from RM500Q:**
- `AT+QCFG="band"` returns ERROR — band read/force moved to
  `AT+QNWPREFCFG` (`"lte_band"`, `"nr5g_band"`, `"nsa_nr5g_band"`).
- NR EN-DC state readable via `AT+QENDC?`.
- `AT+CMEE=2` belongs in setup — the firmware returns bare `ERROR` otherwise.

**Known broken on this firmware:** `AT+CPSI?`, `AT+CNSMOD?` (SIMCom commands),
`AT+CESQ` (ERROR in no-signal state — use `AT+CSQ`), `AT+CNMP?`/`AT+CNBP?`
(use `AT+QNWPREFCFG`), `AT+CSCLK?`.

**DIAG:** the DIAG port is the lowest USB interface (if00) on
the modem's USB device (`2c7c:0801`), auto-detected by IMEI match. The target
log-code mask is `DIAG_TARGET_CODES` in `capture_cell_diag/diag_config.c`
(0xB193, 0xB0C0, 0xB192, 0xB195, 0xB821, 0xB97F). RM520N-GL is the reference
modem for the DIAG capture chain.

### Quectel EG25-G Series (LTE Cat 4)

**Command Reference:**
- Document: *EC2x&EG2x&EG9x&EM05 Series AT Commands Manual*
- Filename: `Quectel_EC2xEG2xEG9xEM05_Series_AT_Commands_Manual_V2.1.pdf`
- Version: V2.1
- Date: 2025-03-21

**Applicable models:** EG25-G, EG25-GL, EC25-AF, EC25-AU, EC25-E, EG91, EG95,
EM05-G, EM05-CE

**Commands used:**
| Command | Section | Purpose |
|---------|---------|---------|
| `AT+QENG="servingcell"` | §6 Network Service | Serving cell info (LTE; for GSM and WCDMA the network, area code and cell ID) |
| `AT+QENG="neighbourcell"` | §6 Network Service | Intra/inter-frequency LTE neighbor cells |

The EG25-G LTE serving reply ends `...,RSSI,SINR,srxlev` (18 fields): it has no
CQI column, so no CQI is reported for these modems.

Note: `AT+QSCAN` is not available on the EC2x/EG2x series. `AT+COPS=?` is
available but has been observed to hang the EG25-G, requiring a power cycle.

### Telit LM960 (LTE Cat 18)

**Command Reference:**
- Document: *LM960/LM960A18 AT Commands Reference Guide*
- Filename: `Telit_LM960_AT_Commands_Reference_Guide_r3.pdf`
- Version: Rev.3
- Date: 2020-01-07

**Applicable models:** LM960, LM960A18

**Commands used:**
| Command | Section | Purpose |
|---------|---------|---------|
| `AT#RFSTS` | §5.6.1 General Configuration | Full serving cell RF status |
| `AT#SERVINFO` | §5.6.1 General Configuration | Compact serving cell info with PCI |

**AT#RFSTS response format:**
```
#RFSTS: "MCC MNC",EARFCN,RSRP,RSSI,RSRQ,TAC(hex),RAC,TXPWR,DRX,MM,RRC,CellID(hex),"IMSI","Operator",SD,ABND
```
(LTE form; LM940 AT Commands Reference Guide r1, section 5.6.1.24.) The band is the last
field, ABND. TXPWR is filled in traffic only. Parsed by `cellat_rfsts.inc`.

**AT#SERVINFO response format:**
```
#SERVINFO: EARFCN,RSSI,"operator","MCCMNC",cell_id,TAC,PCI,?,RSRP
```

**Known quirks:**
- `ATI` returns `332` (build number), not the model name. Use `AT+CGMM`.
- The seventh `AT#RFSTS` field is the Routing Area Code, which an LTE cell reports
  as `255`. It is not the band: the band is ABND, the last field.
- `AT#CSURV` (cell survey) is broken on Generic and TMUS firmware profiles.

### Common 3GPP Commands (All Vendors)

**Standard Reference:** 3GPP TS 27.007

These commands are used for modem identification during the probe/list phase
and work identically across all supported vendors:

| Command | Purpose |
|---------|---------|
| `AT` | Basic modem check |
| `ATE0` | Disable command echo |
| `AT+CGMI` | Manufacturer identification (vendor detection) |
| `AT+CGMM` | Model identification |
| `AT+CGMR` | Firmware revision |
| `AT+CGSN` | IMEI / serial number |
| `AT+COPS=?` | PLMN operator scan (3GPP standard, all vendors) |

## Architecture Decisions

### Why a C capture binary (not Python)

Kismet 2025-09-R1 removed the Python `kismetexternal` protobuf bridge that
earlier datasources used. All capture sources must now be pure C binaries
using the `capture_framework.c` API. The capture binary communicates with the
Kismet server over IPC pipes using msgpack serialization.

The C capture binary follows the same pattern as `capture_sdr_rtl433_v2`:
- Framework handles IPC, threading, and command dispatch
- Capture thread runs the scan loop with blocking serial reads
- `cf_send_json()` queues JSON observations for the server

### Why JSON observations (not packet DLTs)

Cell tower data is metadata — there are no packets to capture. The modem
reports cell identity and signal metrics in AT command responses, which the
capture binary parses into JSON objects. This matches how RTL433, ADSB proxy,
and other non-packet sources work in Kismet.

The JSON type string `"CellModem"` is the type the **source** tags each
observation with, to route it to the Cell PHY handler. It is **not** the type a
kismetdb consumer reads back for most observations — see the next section.

### What `data.type` a kismetdb consumer sees (server re-typing)

**The `data` table's `type` column depends on the promotion outcome; it is
not stable per record kind.** An observation enters as `"CellModem"` (above), but
the server re-types it on the way into the log:

- **`Cellular`** — phy_cell **accepted** the observation: `json_to_cell()` formed a
  valid cell key (RAT plus at least a partial PCI+EARFCN identity). phy_cell then
  attaches a packet metablob typed `"Cellular"` (`phy_cell.cc`
  `set_data("Cellular", …)`), and `kis_databaselogfile.cc` logs a metablob **in
  preference to** the source's own JSON type. Nearly every decoded cell lands
  here: every serving cell, every DIAG row, and every neighbour that carried a
  PCI.
- **`CellModem`** — phy_cell **rejected** the observation (no metablob), so it
  keeps the type the source sent. With neither a full identity nor a PCI+EARFCN
  partial, `cell_decisions::derive_key()` returns invalid and the row is logged,
  un-promoted, as `CellModem`. Logs from older versions hold many of these:
  `AT+QENG="neighbourcell"` lines that report an EARFCN but **no PCI**, which
  `cellat` no longer sends.
- **`Cell`** / **`RawAT`** / **`ClockAnchor`** / **`CellLog`** — the PHY's
  pre-rename name, raw AT exchanges, host↔modem clock anchors, and the
  session/debug log ([4f](#4f-session-and-debug-log-celllog)). None pass
  through phy_cell, so each keeps its own type.

**A kismetdb consumer must read all of these types, not one.** Filtering
`type='CellModem'` alone sees only the un-keyable observations
and **none** of the serving / DIAG / PCI-bearing-neighbour stream; filtering
`type='Cellular'` alone silently drops the un-keyable ones. The blessed
predicate that spans the full stream is `cell_types_where()` in
`log_tools/kismetdb_to_cellndjson.cc` (`Cellular` OR `CellModem` OR `Cell` OR
`RawAT` OR `ClockAnchor`); its count query and export query share the one
predicate so they cannot disagree.

`cellat` sends only the `AT+QENG="neighbourcell"` rows that carry a PCI. On a
typical EG25-G drive roughly half of them list an EARFCN to search and nothing
else; those are counted in the debug message and not logged. The split between
the two types is intentional: `CellModem` marks exactly the observations the PHY
could not key, so flattening the two would destroy the accept/reject signal
`cell_types_where()` relies on.

### Why pseudo-MAC addresses

Kismet's device tracker requires a MAC address as the primary device key.
Cell towers don't have MAC addresses, so we generate a deterministic
pseudo-MAC from the cell key string (MCC+MNC_TAC_CellID) using
`adler32_checksum` with the locally-administered bit set.

This is the same approach used by:
- `phy_adsb.cc` — ICAO hex code → pseudo-MAC via `icao_to_mac()`
- `phy_radiation.cc` — radiation sensor ID → pseudo-MAC

The web UI overrides the Address column to display the Cell Key instead of
the synthetic MAC for cell devices.

### Why ARFCN-to-frequency conversion

Modems report channel numbers (EARFCN for LTE, NR-ARFCN for 5G NR), not
frequencies. Kismet's device tracker and UI expect frequency in kHz.

The conversion functions implement:
- **NR-ARFCN:** 3GPP TS 38.104 Table 5.4.2.1-1 (three-range formula)
- **LTE EARFCN:** 3GPP TS 36.101 Table 5.7.3-1 (per-band offset table, ~50 bands)
- **WCDMA UARFCN:** Simplified 200 kHz step conversion

### Vendor detection strategy

The capture binary identifies modem vendors at runtime without requiring
user configuration:

1. Send `AT+CGMI` — returns manufacturer name ("Quectel" or "Telit")
2. Probe vendor-specific commands to confirm capabilities:
   - Quectel: `AT+QENG="servingcell"` → look for `+QENG:` response
   - Telit: `AT#RFSTS` → look for `#RFSTS:` response
3. Fall back to probing if `AT+CGMI` is ambiguous

This means the same binary handles all supported modems without
command-line flags or manual vendor selection.

### Cell key format and device merging

Cell towers are identified by a composite key: `{MCC}{MNC}_{TAC}_{CellID}`
(e.g., `001001_4660_11259361`). When multiple modems see the same tower,
Kismet's device tracker merges the observations automatically because they
hash to the same pseudo-MAC.

For neighbor cells (which lack MCC/MNC/TAC), the key falls back to
`{RAT}_pci{PCI}_f{FREQ_KHZ}` — less specific but sufficient for tracking.

The partial key carries the **resolved downlink frequency**, not the raw
EARFCN. LTE band 4 is a subset of band 66: the same 2110 MHz
carrier is EARFCN 1950 to a Quectel (`AT+QENG` reports B4) and 66436 to a Telit
(`AT#MONI` reports B66). Keyed on the raw value, two modems would track
**one tower as two devices**, splitting `observation_count`, the
RSRP range and the `seen_via` provenance between the halves. B2/B25 and
B12/B17/B85 overlap the same way. The reported band and EARFCN are kept as
display fields — they are genuine per-vendor observation data — they just do
not partition identity.

An ARFCN outside every band table range cannot be converted and falls back to
`{RAT}_pci{PCI}_e{ARFCN}`. The `f`/`e` tag is load-bearing: an NR-ARFCN reaches
3279165, so a bare number would be ambiguous between the two forms (and between
these keys and older raw-ARFCN ones).

### Observation types

Every cell observation carries an `observation_type` field describing how
complete the record is:

| Type | `is_serving` | Identity level | Sources |
|------|--------------|----------------|---------|
| `serving` | true | Full (MCC/MNC/CID/TAC/PCI) | All vendors' serving cell commands |
| `serving_secondary` | true | Partial (PCI+EARFCN) | Quectel 5G NSA secondary carrier |
| `observation` | false | Signal only (PCI+EARFCN+RSRP) | Neighbor reports, passive scans, surveys |
| `survey` | false | Full (from network survey) | Telit `AT#CSURVC` 11-field records |

Identity level is what decides the device type in Kismet: a full-identity
observation makes a **Cell Tower**, a PCI+EARFCN-only one makes a **Cell
Node**. This is the same split as the two key formats above — Cell Towers get
the composite `{MCC}{MNC}_{TAC}_{CellID}` key, Cell Nodes the partial
`{RAT}_pci{PCI}_f{FREQ_KHZ}` one.

A Cell Node is **promoted** to a Cell Tower when a full-identity observation
for it arrives — the same physical tower is often first seen as a neighbor
report and only later camped on.

### Scan strategies

Four scan profiles balance data thoroughness vs. serial port load. The full
list, intervals and labels live in one table in `cellat_options.c`; see
[Scan Strategies](#scan-strategies-1) below for what each is for.

| Strategy | Serving | Neighbor | Full Scan |
|----------|---------|----------|-----------|
| `driving` (default; `wardrive` still accepted) | 2s | 5s | — |
| `walking` | 2s | 5s | 300s |
| `stationary` | 2s | 5s | 60s |
| `serving_only` | 2s | — | — |

Driving is the default because full band scans block the serial port for up to
3 minutes, which at road speed is kilometres with no serving cell tracked.

## Modem Profile JSON Schema

Profile files in `profiles/` document modem-specific AT command sets and scan
configurations. Each profile includes:

```json
{
    "vendor": "quectel",
    "model": "rm500q",
    "firmware_match": "RM500Q*",
    "applicable_models": ["RM500Q-AE", "RM500Q-GL", ...],
    "command_reference": {
        "document": "Document title",
        "filename": "filename.pdf",
        "version": "V1.2",
        "date": "YYYY-MM-DD"
    },
    "capabilities": { ... },
    "lifecycle": { "setup": [...], "verify": [...], "shutdown": [...] },
    "scans": { ... }
}
```

The scan **profiles** (driving / walking / stationary / serving_only) are not
in these files: the table in `cellat_options.c` is the one list, and whether a
modem can run a full scan is probed at open (`fullscan_capable`). Keeping
the profiles out of these files means there is no second copy to drift.

The `command_reference` field identifies the vendor AT command manual that
documents the commands used in the profile. The `applicable_models` list
enumerates all modem variants that share the same AT command set.

Currently the C capture binary hardcodes vendor detection rather than loading
these profiles at runtime. The profiles serve as authoritative documentation
of which commands work on which modems and where the command format is
specified.

## Building from Source

### Prerequisites

Standard Kismet build dependencies — if you can build Kismet from source,
you already have everything needed. No additional libraries are required
for the cell modem capture source.

The capture binary links against `libkismetdatasource.a` (Kismet's capture
framework library) using only POSIX serial I/O (termios) and the libraries
already required by the framework (`libcap`, `libwebsockets`).

### Build Steps

```bash
# From the top of this Kismet source tree:

# Configure (standard Kismet configure — cell modem has no extra flags)
./configure
make

# Build the capture binary
cd capture_cell_at && make
cd ..

# Install (as root or with appropriate permissions)
sudo make install
```

`make install` installs `kismet_cap_cell_at` into the bin directory.

With libusb (the default; `--disable-usbserial` turns it off) the helpers can
also reach a modem that has no host serial driver, see
[4e](#4e-modems-with-no-host-driver-usb).

## Quick Start

### 1. Connect a Modem

Connect a supported USB cellular modem. Quectel modems typically enumerate
as `/dev/ttyUSB0` through `/dev/ttyUSB3` (4 ports); Telit modems enumerate
as `/dev/ttyUSB0` through `/dev/ttyUSB4` (5 ports). The exact port numbers
depend on what other USB serial devices are present.

A SIM card is **not required** — modems will report visible cell towers
even without network registration (limited service mode).

### 2. Determine the AT Command Port

USB cellular modems expose multiple serial ports with different functions
(diagnostics, NMEA GPS, AT commands, PPP data). You need to identify which
port is the AT command port.

**Easiest method — let the capture binary find it:**

```bash
kismet_cap_cell_at --list
```

This probes all `/dev/ttyUSB*` and `/dev/ttyACM*` ports by sending `AT`
and checking for a response. It will identify AT-responding modems by
manufacturer and firmware, and list them:

```
cellat supported data sources:
    cellat-123456789012345 (Quectel RM500Q IMEI:123456789012345 USB:2-1)
    cellat-123456789012346 (Quectel EG25 IMEI:123456789012346 USB:1-5.1)
    cellat-123456789012348 (Telit LM960A18 IMEI:123456789012348 USB:3-2)
```

Use the interface name (e.g., `cellat-123456789012345`) as the source
definition. Sources are addressed by **IMEI**, never by tty path — the port a
modem lands on shifts between reboots and replugs, the IMEI does not. A modem
that does not report an IMEI is skipped by `--list` because it cannot be
addressed.

Two shorter names need no IMEI:

| name | the modem |
|---|---|
| `cellat` | the one attached modem. With more than one, the open fails and lists their `cellat-<imei>` names |
| `cellat-usb<bus-port>` | the modem on that physical USB port, the `USB:` value `--list` shows (`cellat-usb1-5.1`). The scan opens only that USB device's ports, so no other modem is written to. The name follows the socket, not the modem: a different modem plugged in there is used instead |

Both are resolved to the modem's IMEI when the source opens, and the open says
which port it is on (`cellat-usb1-5.1 is the modem on /dev/ttyUSB3`). The
source's UUID comes from the name, so it stays the same across restarts.

**Manual method — check `dmesg` after plugging in the modem:**

```bash
dmesg | grep ttyUSB
```

This shows which USB interface numbers map to which ttyUSB ports. The AT
command port is typically:
- **Quectel modems:** The 3rd port (offset +2 from the base, USB interface 2)
- **Telit LM960:** The 5th port (offset +2 from the base, USB interface 4)

The port numbers shift depending on other USB serial devices on the system.
Always verify after reboots or replugging.

**Alternative — test with a terminal emulator:**

```bash
# Try sending AT to a port and look for OK
echo -e "AT\r" > /dev/ttyUSBN && timeout 2 cat /dev/ttyUSBN
```

If the port responds with `OK`, it's an AT command port.

### 3. Start Kismet with Cell Modem Source

**Option A — command line:**

```bash
kismet -c cellat-123456789012345
```

**Option B — add to a running Kismet instance via the REST API:**

```bash
curl -u user:pass -X POST \
  --data-urlencode 'json={"definition":"cellat-123456789012345:strategy=wardrive"}' \
  http://localhost:2501/datasource/add_source.cmd
```

**Option C — via the Kismet web UI:**

Navigate to `http://localhost:2501`, go to the Data Sources panel, and
add a new source with the definition `cellat-123456789012345`.

### 4. Source Options

Append options to the source definition after a colon:

| Option | Values | Default | Description |
|--------|--------|---------|-------------|
| `atport` | a `/dev/tty*` path, or `usb:BUS-ADDR:IF` | *(auto-detect by IMEI)* | Open this port instead of scanning. The IMEI is still verified — a mismatch is a hard open error, never a silent survey of the wrong modem. With `cellat` the port's IMEI is used; with `cellat-usb<port>` the port must be on that USB device. A port another program has open or locked is refused; ModemManager's claim is not checked, so naming the port is how to use a ModemManager-managed modem. |
| `strategy` | `driving` (alias `wardrive`), `walking`, `stationary`, `serving_only` | `driving` | Scan profile (see below). An unknown value **refuses the open** and names the valid ones. |
| `debug` | `true`, `false` | `false` | Debug mode: extra per-poll messages, the IMSI and ICCID read and logged at debug level, and the [debug log](#4f-session-and-debug-log-celllog). `KISMET_CELLAT_DEBUG=1` in the environment turns it on for every source; `debug=` in the definition overrides that. |
| `bandlock` | `true`, `false` | `false` | Offer the band/RAT lock channels. A lock is written to the modem's saved configuration, so it is off unless asked for. A lock left by a crashed session is undone either way. See [Band/RAT lock](#4d-bandrat-lock-the-sources-channels) below. |
| `sierracnd` | `true`, `false` | `false` | Sierra only: unlock the advanced AT commands (`AT!ENTERCND`, default password) at open. Without it, a modem that keeps `AT!GSTATUS?` / `AT!LTEINFO?` locked reports less. |
| `usb` | `auto`, `force`, `off` | `auto` | Modems reached over libusb. See [4e](#4e-modems-with-no-host-driver-usb). |
| `gps` | a GPS name, `true`, `false` | `false` | Quectel: use the modem's GNSS as a Kismet GPS. `true` names the GPS after the source. See [4g](#4g-the-modems-gnss-as-a-kismet-gps). |
| `gpsport` | a `/dev/tty*` path, `usb:BUS-ADDR:IF`, or `at` | *(found from the AT port)* | The modem's NMEA port, when it is not found. `at` reads the position with `AT+QGPSLOC` on the AT port instead; that is also what happens when no NMEA port is found. |
| `channel` | a lock channel (`LTE`, `LTE-B66`, …) | `AUTO` | Kismet's own option: lock at bring-up. Only on a lock-capable modem, with `bandlock=true`. |

**An option that is not in this table is ignored, and cellat says so.**
Kismet accepts any source option silently, so without a check a misspelled or
invented key is indistinguishable from a working one. Unknown keys are reported
as a warning on the message bus (a warning, not an error: Kismet injects keys this helper
never reads, and failing on those would break on a Kismet upgrade).

Examples:

```bash
kismet -c cellat:strategy=stationary
kismet -c cellat-usb1-5.1:strategy=walking,debug=true

# Pin a source to a port when auto-detect picks wrong. Useful on hosts with two
# EG25-Gs: that model exposes no USB serial string, so /dev/serial/by-id has no
# serial segment and the two collide.
kismet -c cellat-123456789012345:atport=/dev/ttyUSB28
```

### 4a. Raw AT exchanges (`RawAT`)

Every AT command and its full response goes to the kismetdb as a `RawAT` data
row, one host-timestamped record per exchange, always on. cellat writes no file
of its own; `log_tools/kismetdb_to_atlog` gives the rows back as JSONL. Each
line is one record:

```json
{"ts_mono_ns": 402931118273, "ts_utc": "2026-09-21T16:51:03.412887Z",
 "cmd": "AT+QENG=\"servingcell\"", "response": "+QENG: ...\r\n\r\nOK\r\n",
 "duration_ms": 38.75, "err": null}
```

- `ts_mono_ns` — host `CLOCK_MONOTONIC` nanoseconds. Monotonic, so an NTP step
  mid-drive cannot reorder exchanges. This is the record's ordering axis.
- `ts_utc` — wall-clock (ISO 8601, microseconds), secondary.
- `cmd` / `response` — the exact command sent and the full raw response, JSON-escaped.
- `duration_ms` — exchange wall time. `err` — `null`, or an error string.

### 4b. What the source reports about itself (`cellat_stats`)

Every 5 s, and immediately around a blocking full scan, the helper sends a
`cellat_stats` control line. The server turns it into
`kismet.datasource.cellat.*` fields in `/datasource/all_sources.json`, and the
web UI renders them on the source's detail panel.

| Field | Meaning |
|---|---|
| `state` | `surveying`, `full_scan` (a blocking AT+QSCAN / AT#CSURVC; `fullscan_started_epoch` says since when), or `disabled` (`enabled=false`, no port opened) |
| `strategy`, `strategy_label`, `*_interval_ms` | the armed profile and the intervals **in force** |
| `strategies` | the profiles this binary accepts, `name,label,fullscan_s;…` (the panel's selector is built from it) |
| `fullscan_capable` | the modem has a full-scan command |
| `obs_total`, `obs_per_sec`, `last_obs_epoch` | observations **sent** to Kismet |
| `rawat_records`, `rawat_dropped` | RawAT rows into the kismetdb |
| `anchor_count`, `anchor_last_epoch` | ClockAnchor rows |
| `lock_capable`, `lock_channel`, `lock_error` | band/RAT lock: whether the modem has it, the lock **in force** (`AUTO` = the settings as found), and why the last lock or restore failed (`""` = none) |
| `at_port`, `model`, `firmware` | what was opened |
| `stats_epoch`, `stats_interval_s` | when the line was made, and the cadence |

**A value the helper has not measured is omitted, never sent as 0.** Kismet
still serialises every registered field, so an unmeasured one shows up as its
default (`""` / `0`). Read `stats_epoch == 0` as "nothing reported yet", and
`last_obs_epoch == 0` as "no observation yet". The web panel applies the same rules.

### 4c. Changing settings on a running source

Two settings can change **without restarting** the source, through Kismet's
runtime setter (`POST /datasource/by-uuid/<uuid>/set_channel.cmd` with
`{"channel": "<key>=<value>"}`) or the web panel's controls:

| Setting | Effect |
|---|---|
| `strategy=<profile>` | switch the scan profile at the next poll; the last-run stamps are cleared, so a switch to `stationary` scans at once |
| `clock_anchor_sec=<n>` | change the ClockAnchor cadence (`0` = periodic off) |

A Pantech UML290 records no clock anchors: `AT+CCLK?` resets that modem, so the
helper never sends it one (`cellat_unsafe.h`).

`atport=`, `enabled=`, `debug=` and `uuid=` are open-time only.
Sent at runtime they are refused *with that reason*, not as unknown options.
Change them by closing the source, updating its definition
(`update_definition.cmd`), and re-opening it. The panel's **Enable/Disable
capture** control does exactly that for `enabled=`.

**The HTTP reply cannot tell you whether a setting applied.** A refused
setting still answers success, because a negative return from the helper would
tear the source down. The reason goes to the message bus, and the
outcome shows in the `cellat_stats` fields within one interval.

**A setting is not a channel.** A string with no `=` (`LTE`, `LTE-B66`) is a
**channel**: a band/RAT lock (next section). A `key=value` setting is never
recorded as the source's channel, so the server neither shows
`strategy=walking` as "the channel" nor re-applies it after an error re-open —
and a setting sent while the source is hopping does not stop the hop (the
capture framework cancels a hop only for a channel).

**A runtime choice survives a reopen, and lasts until Kismet restarts.**
After any reopen of an enabled source — the panel's
Capture switch, the whole-modem switch, or Kismet's automatic re-open after a
helper error — the server re-sends the `strategy=` the
operator changed at runtime, and says so on the bus (`re-applying its runtime
choices …`). What it re-sends is the helper's **readback** of what
actually ran (`cellat.strategy`), never the last
string sent, because a refused setting also answers success: `strategy=bogus`
after `strategy=walking` restores `walking`. An `update_definition` of the same
key is the operator re-specifying it, and the definition wins.
`clock_anchor_sec=` is not carried (it has no readback field).

### 4d. Band/RAT lock: the source's channels

The Wi-Fi source's channel buttons, Lock and Hop, for a cell modem, offered
only with `bandlock=true`. Five command families are probed at open, each only
on its vendor and never assumed from the vendor alone:

| Family | Modems | Channels |
|---|---|---|
| `AT+QNWPREFCFG` | Quectel RM500Q / RM520N-GL and siblings | all of the table below |
| `AT+QCFG` `"nwscanmode"` + `"band"` | Quectel EG25-G / EC2x (where QNWPREFCFG answers ERROR) | `AUTO`, `LTE`, `LTE-B<n>` for each band in the mask as found. Only the LTE mask is written: GSM/WCDMA and TD-SCDMA go as `0`, which the QCFG manual defines as "no change" |
| `AT!SELRAT` | Sierra EM9190 / EM9291 | `AUTO`, `LTE`, `NR5G`. The index is read **by name** from `AT!SELRAT=?` ("LTE Only" is 04 on 01.07.19 and 06 on 03.17.04). An EM9291 on SWIX65C_02.17.08.00 reports the 03.17.04 table (06 / 20); an LTE lock reaches normal service by the first 2 s poll, and a restore to the as-found index takes 2–4 s |
| `AT+WS46` | Telit LM960 and other 3GPP-WS46 modems | `AUTO`, `LTE` (28), `NR5G` (35) where `AT+WS46=?` lists them. The LM960 offers `(22,28,31)` |
| `AT+CNMP`, with `AT+CSYSSEL` for the bands | SIMCom SIM8202G-M2 and other SIMCom parts | `AUTO`, `LTE` (38), `NR5G` (71) where `AT+CNMP=?` lists them, and the band channels of the table below when both `AT+CSYSSEL="lte_band"` and `AT+CSYSSEL="nr5g_band"` read as band lists (see **SIMCom bands** below). On a SIM8202G-M2 (LE13B04SIM8202M44A-M2) each write applies at once (LTE camp in about 2.6 s, NR SA in about 2 s), and `2` restores the as-found every-RAT mask exactly. A modem that **reads `100`** ("UNKNOW", a RAT mix with no CNMP mode) is offered **no** lock: it lists `100` in `=?` but answers ERROR to `AT+CNMP=100`, so the lock could not be undone. The reason is on the bus |

On a Quectel with `AT+QNWPREFCFG`, or a SIMCom with `AT+CSYSSEL`, the open
reports these **channels**:

| Channel | Means |
|---|---|
| `AUTO` | the modem's settings **as found** at open (the default) |
| `LTE` | LTE only, every LTE band it had enabled |
| `NR5G` | NR standalone only, every NR band it had enabled (only if it reported a usable NR SA band list) |
| `LTE-B<n>` | LTE only, band *n* only — one per band it had enabled |
| `NR-n<n>` | NR SA only, band *n* only |
| `LTE-B<n>+<m>…` / `NR-n<n>+<m>…` | exactly that **set** of bands, e.g. `LTE-B2+4+12+66`. One channel, so a Lock target and a Hop element like any preset; every band must be one the modem had enabled as found; malformed sets (`B2++4`, `B2+2`, `B02`) are refused. Not advertised as a preset (the sets are combinatorial): set it by `channel=` or `set_channel`. At most 63 characters — a longer set is refused whole, never truncated. On an EG25-G (`AT+QCFG`) the set's bits are OR'd into the one LTE mask |

- **SIMCom bands**: measured on a SIM8202G-M2 (LE13B04SIM8202M44A-M2) only.
  `AT+CSYSSEL="lte_band",48:66` answers in 10–25 ms and applies at once, with no
  CFUN cycle; writing back the list as read restores it, with service back in
  under 1 s. That restores every band the modem supports, but the modem's QMI
  band preference may lose bits for bands it does not support, which AT never
  lists. The LTE, NR SA and NSA lists are separate, and a list holding a
  band the modem lacks is refused whole. cellat writes the LTE and NR SA lists
  only and leaves the NSA list (`"nsa_nr5g_band"`) alone: a band channel also
  sets the RAT to LTE only or NR5G only. A modem that does not answer both reads
  with a band list keeps the RAT channels. Whether a list survives a reboot has
  not been measured; cellat restores it as if it does.
- **Lock**: `POST /datasource/by-uuid/<uuid>/set_channel.cmd` with
  `{"channel": "LTE-B66"}`, the panel's **Band / RAT lock** row, or
  `channel=LTE-B66` in the definition. The lock is written band list first,
  then the RAT, and is the source's `kismet.datasource.channel`.
- **After a reopen**: Kismet's automatic
  re-open after a helper **error** re-applies the lock in force, as a Wi-Fi
  source keeps its locked channel. When `lock_channel` last read `?` no lock is
  known to be in force, and the change that failed may have been `AUTO`, so none
  is re-applied: the open restores the modem as found and the source stays
  `AUTO`. An **explicit** Capture or whole-modem off/on comes back `AUTO`, the
  modem as found — an operator's off means off.
  Kismet's own error-retry replay of `get_source_channel()` does not do this
  for cellat, although it looks as if it should: the new helper's open report
  resets the channel to `AUTO` before that callback runs, so a killed helper
  would come back unlocked. The cellat datasource re-applies the lock itself.
- **Hop**: `{"channels": ["LTE-B2","LTE-B66"], "rate": 0.0167}` (rate = locks
  per second; 1/60 is one a minute) or the panel's Hop control: one lock per
  step, a synthetic slow scan. Each lock re-registers the modem, a few
  seconds without service, so the panel will not dwell under 5 s. The first
  lock lands one dwell AFTER Hop is pressed (Kismet's hop timer fires at the
  end of an interval), and until then the lock row still reads `AUTO`.
  A RAT-only lock is only as useful as the coverage: where no NR SA cell is
  in reach, an `NR5G` lock leaves the modem in PLMN search with no service for
  the whole dwell (an EM9291 stays there for at least 180 s), so an `NR5G` hop
  leg there is dead air that yields no observations.
- The source is **never hopped automatically**. It opens with
  `channel_hop=false` unless you set `channel_hop=` yourself, as a local
  source or a remote one (`--source cellat-usb1-5.1`); a global
  `channel_hop=true` at several hops a second would re-lock the modem
  continuously.
- `stats`: `lock_channel` is the lock **in force**, as written — not what was
  asked for. A write the modem refused, or that failed, is in `lock_error`
  and on the bus. A lock stops at the first write that fails; if an earlier one
  had landed, `lock_channel` is `?` until the next lock or `AUTO`. It is `?` too
  when a write gets no answer: the modem may have taken it, so the next lock,
  `AUTO` or close writes that setting again. A restore
  goes on past a write the modem refuses, so the RAT goes back even when a band
  list does not, and the state file is kept for another try.
  A request refused *before* any write (a band the modem had
  not enabled, a malformed or over-long set, a modem with no lock support) is
  on the bus only: nothing was written, so the lock in force and `lock_error`
  are unchanged (for example `LTE-B2+66+71` on an RM500Q whose as-found list
  lacks B2).

**Every lock is written to the modem's NV and survives a reboot** (not measured
for the SIMCom band lists, which cellat treats the same). So:

1. Nothing is written at open. `AUTO` writes nothing until something else has.
2. Before the first write, the settings as found go to
   `$HOME/.kismet/cellat-lock-<imei>.state`. If that file cannot be written
   (or there is no home directory), the lock is refused.
3. `AUTO`, and every close (a graceful Kismet close, Kismet going away, and the
   error exit), restore the settings as found, and remove the file once the modem
   has answered OK to every one of those writes. A network scan in flight is given
   up for it. The modem may still be busy with that scan, so each write is then
   sent again until its own OK has come, not the scan's.
4. The helper has 8 s for that, or about 1.5 s when a Kismet that goes on running
   drops the source without a graceful close, as it does after an error. A modem that ignores its AT port for longer, as
   some do during a scan, may stay locked, and the file stays. So it does when the
   helper is killed (Kismet's hard stop sends SIGTERM, which runs no teardown).
   The **next open restores from the file**, before anything else, because the
   modem's own reading is the locked one.
5. A state file for another IMEI, or one that is malformed, is never used or
   overwritten: locking is disabled for that session and the reason is on the
   bus.

The state file records the family (`backend=`) as well as the IMEI; a file
from another family is never restored through this one. A SIMCom file written
before the band lists were locked has none: it restores the RAT, and the lists
stay as the modem reads them. Other vendors and levers report no channels yet.
Telit `AT#BND` band locks need a CFUN cycle and a 30 s read. SIMCom's `AT+CNBP`
and `AT+CBANDCFG` are not used.

### 4e. Modems with no host driver (`usb=`)

A modem whose serial interfaces no host driver has (a Quectel module on
macOS, or on Linux one the `option` driver does not bind) is reached over
libusb. Its interfaces are named `usb:BUS-ADDR:IF` wherever a tty would be:
the scan finds them, `--list` offers them, and `atport=` / celldiag's
`diagport=` take them. Each helper claims only its own interface, so a cellat
and a celldiag share the modem as they would its ttys.

| `usb=` | |
|---|---|
| `auto` (default) | scan the supported modems' interfaces that no host driver has |
| `force` | also take a modem's interfaces from its host driver while the source runs; the driver gets them back when the source closes |
| `off` | no libusb ports |

The address in the name changes when the modem re-enumerates, so a pinned
`atport=usb:...` is for one session; the IMEI is the stable name. The supported
models are listed in `usbserial/usbserial.c`. `kismet_usbserial` serves the same
interfaces as pseudo-terminals for other serial tools.

A model that is not listed, from a modem vendor that is, is served by its
interface descriptors. Where those do not say what a port is (`ff/ff/ff` is
DIAG, QMI or AT; `ff/00/00` is AT or some other port), the scan asks the port:
a DIAG version request, then `AT`. A silent port costs at most 1.2 s, a modem
3 s and a scan 5 s, and the answer is kept until the helper exits or the modem
re-enumerates. A listed model is never asked, nor is a port that a host driver
(even with `usb=force`) or another program has, a QMI port, a device with a
single interface (a modem in its boot loader), or one with a Bluetooth
interface. The Dell and Foxconn vendor ids are on other devices too, so there
something else has to say it is a modem: an interface whose class names a
role, a CDC, MBIM or QMI function, or a port with CDC descriptors. A port that
answers neither is not used, and one that turns out not to be the kind a source
needs (AT for `cellat`, DIAG for `celldiag`) is not opened.

```bash
kismet -c cellat-<imei>                      # found over libusb when no driver has it
kismet -c cellat-<imei>:usb=force            # take it from option / qcserial
kismet -c 'celldiag-<imei>:atport=usb:1-4:2,diagport=usb:1-4:0'
```

### 4f. Session and debug log (`CellLog`)

Each capture sends one `CellLog` session row: the AT port, the profile, the
clock anchor cadence, `bandlock`, `debug`, and the modem's own make, model,
firmware and IMEI. With `debug=true` it also logs what an AT exchange threw
away, which its `RawAT` row cannot show: a late `OK` that belonged to the
previous exchange (`RX-LATE`), and bytes that followed a reply's final line in
the same read (`RX-DROP`, the first 128). The record format is in
`capture_cell_diag/cell_log.h`; celldiag writes the same rows.

`log_tools/kismetdb_to_celllog` reads them back, merged with the source's
`RawAT` exchanges into one transcript per datasource, in capture order:

```bash
kismetdb_to_celllog --in drive.kismet --out -                  # every cell source
kismetdb_to_celllog --in drive.kismet --out - --source <uuid>  # one source
kismetdb_to_celllog --in drive.kismet --out - --sessions       # session records only
kismetdb_to_celllog --in drive.kismet --out log.jsonl --json   # JSON lines
```

`--no-rawat` leaves the `RawAT` exchanges out.

### 4g. The modem's GNSS as a Kismet GPS

`gps=<name>` turns a Quectel modem's GNSS into a Kismet GPS:

```bash
kismet -c cellat-<imei>:gps=quectel
```

At capture start cellat turns the GNSS on if it is off (`AT+QGPS=1`, and
`AT+QGPSCFG="outport","usbnmea"` if its NMEA output was off) and opens the
modem's NMEA port: the same USB device's NMEA interface (if01 on the EG25-G,
RM500Q and RM520N-GL), the libusb `nmea` interface for a `usb:` port, or
`/dev/wwanNnmea0` beside a `/dev/wwanNat0` node; `gpsport=` names it
otherwise. The port is read by its own thread, so the GNSS never waits on an AT
exchange, nor an AT exchange on the GNSS, and a GNSS failure is a warning while
the cell capture goes on. At close the GNSS is put back as it was found.

A modem with no NMEA port is read over AT instead. A PCIe modem on MHI, for
example, may expose only `/dev/mhi_DUN`, `mhi_DIAG` and `mhi_QMI0`. When no NMEA
port is found, or with `gpsport=at`, cellat asks `AT+QGPSLOC=0` on the AT port
once a second, between its cell queries, and passes the answer on as NMEA
sentences (GGA, plus RMC when there is a speed and GSA when there is a 2D/3D
mode). `+CME ERROR: 516` (not fixed now, or its verbose form) becomes a no-fix
GGA, so the GPS reads as connected with no fix, as it does for an NMEA port. The
position is the modem's own GGA position and is just as good. It costs one AT
exchange a second, and arrives at most once a second. After 10 polls in a row
with no answer cellat warns and asks every 30 seconds until the GNSS answers
again; a bare `ERROR` (the modem's errors set to `AT+CMEE=0`, or the GNSS turned
off by something else) counts as no answer. The polls get no RawAT rows unless
`debug=true`; the positions go to the GPS, as an NMEA port's do. A full
scan (`AT+QSCAN`, `AT+CSURVC`) holds the AT port, so the position stops for its
length and the GPS may go stale.

The sentences feed a `cellmodem` GPS of that name in Kismet, a GPS that is idle
until its source opens and goes idle again when it closes. It can be declared
in `kismet.conf` so it exists, with its priority, before the source opens:

```
gps=cellmodem:name=quectel,priority=-500
```

A source naming a GPS that does not exist creates it. Its default priority
(-500) is behind a dedicated receiver (`serial`, `gpsd`, `tcp`) and ahead of
`web` and `meta`. The source's own observations use its modem's GNSS when it
has a fix. Give each modem its own name: a GPS takes its sentences from one
source.

### 5. Multiple Modems

Multiple cell modem sources can run simultaneously. Each modem gets its own
capture process. If two modems see the same cell tower, Kismet automatically
merges the observations into a single tracked device.

```bash
kismet -c cellat-123456789012345 -c cellat-123456789012346 -c cellat-usb3-2
```

A bare `cellat` cannot pick between them: its open fails and names each modem's
`cellat-<imei>` and `cellat-usb<port>`.

### 6. What You'll See

Cell towers appear in the Kismet device list with:
- **Type:** "Cell Tower"
- **PHY:** `"Cellular"` — the string `phy_cell.cc` registers, what both WiGLE exporters filter on, and what `kismet.device.base.phyname` carries. Match on `"Cellular"`, not the older `"Cell"`.
- **Name:** e.g., "NR 001001_4660_11259361" (RAT MCC+MNC_TAC_CellID)
- **Channel:** e.g., "NR B41" or "LTE B2"
- **Signal:** RSRP in dBm (from the base signal column)

Click a cell tower device to see the **Cell Info** detail panel with full
cell identity (MCC, MNC, TAC, Cell ID, PCI), signal metrics (RSRP, RSRQ,
SINR), min/max RSRP tracking, and observation count.

The Address column shows the Cell Key (e.g., `001001_4660_11259361`)
instead of the synthetic MAC address, since cell towers don't have MACs.

### 7. GPS

If Kismet has a GPS source configured (e.g., gpsd), cell tower observations
will be geotagged automatically. This is recommended for wardriving.

### 8. Permissions

The capture binary needs read/write access to the serial port devices.
Running Kismet as root works, or add your user to the `dialout` group:

```bash
sudo usermod -aG dialout $USER
# Log out and back in for the group change to take effect
```

### 9. Non-USB modems via AT-over-TCP (`CELLAT_EXTRA_PORTS`)

The capture binary auto-discovers modems by scanning the `/dev/ttyUSB*` and
`/dev/ttyACM*` ports that sysfs marks as suspected cell modems (§12) and
matching IMEI. For modems that are reachable only over
TCP — e.g. an in-chassis modem behind a CPE's AT-over-TCP bridge — use a
PTY shim and the `CELLAT_EXTRA_PORTS` environment variable:

```bash
# 1. Bridge the modem's AT-over-TCP port to a local PTY symlink:
socat -d PTY,raw,echo=0,link=/tmp/cfw3212-at TCP:192.168.1.1:5555 &

# 2. Tell the capture binary to scan that PTY in addition to the USB ports:
CELLAT_EXTRA_PORTS=/tmp/cfw3212-at kismet -c cellat-<imei>
```

`CELLAT_EXTRA_PORTS` is a space-separated list of literal paths or glob
patterns. The capture binary scans each extra path the same way it scans
`/dev/ttyUSB*` — it opens the device, sends `AT`, requests `AT+CGSN`, and
matches the returned IMEI against the source definition. A named path skips the
suspected-modem rule, which makes this variable the escape hatch for a modem
behind a USB-UART bridge (§12).

Space-separated rather than colon-separated because some device by-id
paths contain colons (e.g. `usb-Android_MDM9207-MTP__SN:717DDE4A_…-if03-port0`).

Devices this shim path works with:

- Casa Systems CFW-3212 — internal Quectel RG520N-NA, `at_tcp.sh`
  service on port 5555
- Orbic RC400L on-device — same shim path with the modem hosted
  remotely

### 10. Scanning only named ports (`CELLAT_SCAN_PORTS`)

`CELLAT_SCAN_PORTS` **replaces** the scan's port universe, where
`CELLAT_EXTRA_PORTS` adds to it. Same syntax (space-separated literal paths or
globs); a path named twice is scanned once. It is the twin of celldiag's
`CELLDIAG_SCAN_PORTS`.

```bash
# Address the modem by IMEI, but never AT-probe anything except these ports:
CELLAT_SCAN_PORTS="/dev/ttyUSB2 /dev/ttyUSB3" kismet -c cellat-<imei>
```

Use it to keep the scan off a port it must not probe (a non-target modem's NMEA
tty) while still addressing by IMEI. An operator naming one AT node wants
`atport=`, which skips the scan.

A path named in either variable is trusted, **except** under `/dev/mhi_*`
and `/dev/wwan*`. There the shared classifier still decides, because
`/dev/mhi_*` also matches `mhi_SAHARA` and `mhi_BHI`, the EDL and
firmware-download channels. A symlink's target is checked too.
`CELLAT_SCAN_PORTS=/dev/mhi_*` therefore scans `mhi_DUN` and nothing else.

### 11. What the open says about a busy port

A concurrent multi-source open scans the same ports at the same moment, and a
port another process holds the claim to is skipped rather than shared.
Three lines report it:

| line | meaning |
|---|---|
| `cellat AT scan: IMEI … not found while N port(s) were held by another process; waited N ms: …` | the scan came back empty with busy ports, so it kept asking those ports, and asked once more, as far as the time allowed, each port that had not answered `AT`. It starts no probe after 5 s, but one already started runs to its end: about 6 s more on a port that answers `AT` and then stays silent. N ms includes that probe. A port whose holder vouches for another modem is not waited for |
| `cellat: /dev/ttyUSB5 was held by another process when the capture opened it (a sibling source's probe); took it after N ms` | the scan found the port, then a sibling's probe took its claim before the capture's own open; the open waited it out |
| `Failed to open …: Resource temporarily unavailable (held by another process for the whole N ms wait)` | the claim was held past the 3 s wait: a real conflict, such as a second source on the same modem |

Without that wait, the second case would fail the launch with `Failed to open
/dev/ttyUSB5: Resource temporarily unavailable` and rely on Kismet's 5 s retry.

### 12. Which ports the scan probes and what it leaves behind

A probe is not free for the device on the other end. To speak AT, the scan sets
the port to 115200 raw 8N1, flushes both queues and writes `AT\r\n`. On Linux the
line settings belong to the tty, not to the scan's file descriptor, so every
other reader of the port sees them too. A GNSS receiver on a CH340 bridge, read
at 460800 by `str2str` (which takes no `flock`), would be left at 115200 by one
scan and read line noise until something reset the port.

So the scan does two things:

**It opens only suspected cell modems.** Each `/dev/ttyUSB*` and `/dev/ttyACM*`
is decided from sysfs *before* `open()`. A port that is not admitted is never
opened: no `open()`, no `tcsetattr()`, no flush, no `AT`. The rule is an
allowlist, shared with celldiag's IMEI scan (`capture_cell_diag/diag_portadmit.c`):

| the tty is bound to | verdict |
|---|---|
| a cellular usb-serial driver: `option` (sysfs spells it `option1`), `qcserial`, `sierra` | probed |
| `cdc_acm`, on a cellular vendor id (Quectel, Telit, Sierra, Qualcomm, SIMCom, Fibocom, Huawei, ZTE, Dell, …) | probed |
| `cdc_acm` on any other vendor (u-blox GNSS `1546`, Arduino, …) | **not opened** |
| a USB-UART bridge (`ch341-uart`, `ftdi_sio`, `pl2303`, `cp210x`, …), the `generic` usb-serial driver, no driver, no sysfs entry | **not opened** |
| an admitted modem's **measured DIAG or NMEA interface**: the exact VID:PID, `bInterfaceNumber` and class/subclass/protocol in the table below | **not opened** |

`/dev/wwan*` and `/dev/mhi_*` keep their own classifier (§10).

**A modem's own DIAG and NMEA ports.** The scan tries a modem's
interfaces highest first and stops at the first answer. When a sibling source
holds the AT ports, the scan would otherwise go on down into the modem's NMEA
and DIAG functions, writing `AT` into the DIAG node and flushing an NMEA
reader's bytes. With this rule, a drive running cellat and celldiag side by side
opens each DIAG tty only from its own `diagport=` capture and each NMEA tty
never. The table holds only measured interfaces:

| modem | VID:PID | refused | kept (answers AT) |
|---|---|---|---|
| Quectel EG25-G | `2c7c:0125` | if00 DIAG `ff/ff/ff`, if01 NMEA `ff/00/00` | if02, if03 |
| Quectel RM500Q-AE | `2c7c:0800` | if00 DIAG `ff/ff/30`, if01 NMEA `ff/00/00` | if02, if03 |
| Quectel RM520N-GL (USB) | `2c7c:0801` | if00 DIAG `ff/ff/30`, if01 NMEA `ff/00/40` | if02, if03 |
| Telit LM960A18 | `1bc7:1040` | if00 DIAG `ff/ff/ff`, if03 NMEA `ff/00/00` | if04, if05, if06 |
| BandLuxe C505 | `1a8d:100d` | if01 DIAG `ff/ff/ff` | if00, if02 (`ff/ff/ff` too) |
| Wistron 81UMV91M21 | `05c6:90f0` | if04 DIAG `ff/ff/ff` | if05 |

It is keyed by the exact VID:PID, never by vendor: on `2c7c:0700`, if00–if02 are
all `ff/ff/ff` and if02 answers AT. The descriptor has to match as well, so a
different composition of a listed modem (a `usbcfg` change, another firmware) is
probed as before, and so is a port whose descriptor cannot be read. A modem not
in the table is also probed as before.

Each refused port is logged once per helper process on stderr, and named in the
open's messages:

```
cellat: skip /dev/ttyUSB0: ch341-uart 1a86:7523, not a suspected cell modem (name it in CELLAT_EXTRA_PORTS, or use atport=, to probe it)
cellat: skip /dev/ttyUSB13: option1 2c7c:0125 if01 NMEA, a cell modem's known non-AT port (name it in CELLAT_EXTRA_PORTS, or use atport=, to probe it)
cellat AT scan: not probed (not suspected cell modems, or a modem's known non-AT port): ttyUSB0(ch341-uart 1a86:7523),ttyUSB13(option1 2c7c:0125 if01 NMEA) (name one in CELLAT_EXTRA_PORTS to probe it)
```

**A modem behind a USB-UART bridge is refused as the bridge.** A SIM7600 hat
on a CH340 and a Quectel EVB's UART enumerate as `ch341-uart` / `ftdi_sio`. The
escape hatch is naming the port: `CELLAT_EXTRA_PORTS` (adds), `CELLAT_SCAN_PORTS`
(replaces) or `atport=` (skips the scan). A named port is admitted as named, since
naming it is the decision. celldiag's hatch is `CELLDIAG_SCAN_PORTS` or `atport=`.
A modem-maker's cdc_acm vendor id missing from the table takes the same hatch.

**It leaves other programs' ports alone.** `flock` only stops programs that take
one, so before opening a port the scan also checks, from `/run/lock`, `/proc` and
the udev database (`capture_cell_diag/cell_discover.c`):

| the port | verdict |
|---|---|
| has a UUCP lock file (`/run/lock/LCK..ttyUSB2`) whose process is alive: minicom, picocom, cu, pppd | **not opened** |
| is open in another process that takes no lock: screen, a script, gpsd. Only processes of the same user are visible unless the source runs as root | **not opened** |
| belongs to a modem ModemManager is running for: ModemManager is running, and neither the port nor its USB device has `ID_MM_DEVICE_IGNORE=1` or `ID_MM_PORT_IGNORE=1` | **not opened** |
| a stale lock file (its process is gone) | probed |
| held by another Kismet cell source | left to `flock`, as before (§11) |

```
cellat: skip /dev/ttyUSB3: open in screen (pid 4242)
cellat: skip /dev/ttyUSB2: locked by minicom (pid 1185), lock file /run/lock/LCK..ttyUSB2
cellat: skip /dev/ttyUSB2: managed by ModemManager (pid 612); stop ModemManager, set ID_MM_DEVICE_IGNORE=1 on the modem in a udev rule, or name the port with atport= to use it anyway
cellat AT scan: not probed, in use by another program: ttyUSB3(open in screen (pid 4242))
```

To keep ModemManager and give Kismet one modem, mark that modem in a udev rule
and replug it (or `udevadm trigger`):

```
# /etc/udev/rules.d/90-kismet-cell.rules
ACTION=="add|change", SUBSYSTEM=="usb", ATTRS{idVendor}=="2c7c", ATTRS{idProduct}=="0125", ENV{ID_MM_DEVICE_IGNORE}="1"
```

To share one modem with NetworkManager's WWAN connection, ignore only the ports
Kismet uses instead. ModemManager keeps the control AT port and the data path
(QMI or MBIM on `/dev/cdc-wdm*`, the `wwan`/`wwp…` interface), and the scan
admits only the ignored ports. On an EG25 that gives Kismet the second AT port
(if03, `ttyUSB3`) and DIAG (if00, `ttyUSB0`), and leaves ModemManager `ttyUSB2`:

```
# /etc/udev/rules.d/90-kismet-cell.rules
ACTION=="add|change", SUBSYSTEM=="tty", ATTRS{idVendor}=="2c7c", ATTRS{idProduct}=="0125", \
    ATTRS{bInterfaceNumber}=="00|03", ENV{ID_MM_PORT_IGNORE}="1"
```

While the modem carries data, use `strategy=driving` or `serving_only`: the full
band scan of `walking` and `stationary` (AT+QSCAN, up to 2 minutes) and a
band/RAT lock can stall or drop the connection. `gps=` turns the modem's GNSS
on, which ModemManager's location support may also be using.

A port named in `atport=`, `CELLAT_EXTRA_PORTS` or `CELLAT_SCAN_PORTS` still has
the lock and open checks, but not the ModemManager one. PTY slaves (a socat
shim, a test's fake modem) skip the open check, since their holder is the
program on the other end.

**It puts back what it changed.** A probe records the port's termios as it found
it and restores it (`TCSANOW`) before it closes, whether or not the port answered.
That covers the ports the rules admit but which are not this source's target:
the DIAG or NMEA tty of a modem the table does not list, or a port someone
named. What it cannot undo is
the flush and the `AT\r\n` it wrote, which the checks above keep off any port
another program is using.

## Scan Strategies

| Strategy | Label | Serving Cell | Neighbor Cells | Full Band Scan |
|----------|-------|-------------|----------------|----------------|
| `driving` (default) | Driving | Every 2s | Every 5s | — |
| `walking` | Walking | Every 2s | Every 5s | Every 300s |
| `stationary` | Stationary survey | Every 2s | Every 5s | Every 60s |
| `serving_only` | Serving cell only | Every 2s | — | — |

The profiles differ mainly in how often they run the full band scan
(AT+QSCAN, up to 2 minutes; AT#CSURVC, up to 3). The scan is the only thing
that finds cells on bands the modem is not camped on, and it blocks the serial
port — and so the serving and neighbor polls — for its whole duration. How much
that blind window costs depends on how fast you are moving:

- **driving** — Best for mobile use. Fast serving + neighbor cell polling,
  never a full scan. `strategy=wardrive`, the former name, still works and
  reports as `driving` (renamed partly because celldiag has an unrelated
  `wardrive` *mask* preset).
- **walking** — A full scan every 5 minutes, about every 400 m at walking pace;
  a 2-minute scan blinds ~170 m of that.
- **stationary** — For fixed-location surveys. A full scan every 60 s after the
  previous one finishes.
- **serving_only** — Minimal load. Only polls the serving cell.

The interval is measured from the **end** of the previous scan, so a long scan
never runs back-to-back into the next one.

A profile that asks for a full scan on a modem with no full-scan command
(no AT+QSCAN and no AT#CSURVC) still opens, and runs its serving and neighbor
polls, but warns on the message bus that the full scan will not run.

There is **no PLMN (`AT+COPS=?`) scan** in any profile; the capture loop never
issues it.

Note: the full band scan is probed at open, not assumed from the model. A
Quectel modem gets `AT+QSCAN=?` and full-scans only if it answers with a
`+QSCAN:` row and `OK` (the RM500Q-AE and RM520N-GL do; the EG25-G answers
`ERROR`). A Telit modem gets `AT#CSURVC=?` instead. Neighbor cell queries are
Quectel-only (AT+QENG).

## Tested Configurations

| Modem | Firmware | RAT | Verified |
|-------|----------|-----|----------|
| Quectel RM500Q-AE | RM500QAEAAR11A21M4G | NR5G-SA, LTE | Yes |
| Quectel EG25-G | EG25GGBR07A08M2G | LTE | Yes |
| Telit LM960A18 | 32.01.110 (Generic) | LTE | Yes |
