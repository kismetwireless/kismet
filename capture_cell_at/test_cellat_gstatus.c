/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

/*
    Selftest for the Sierra AT!GSTATUS? decode core.

    Two label sets are under test: the EM919x one the parser was written
    against ("LTE dl bw:", "PCC Rx0 RSRP:") and the one the MDM9x15/9x30
    modules (EM7305, EM7455) write ("LTE bw:", "RSRP (dBm):"). Both must give
    the same keys. The mode under test is
    "System mode:": a GSM or WCDMA reply still carries a "Cell ID:", and must
    not come out as an LTE cell.

    The EM7455 and EM7305 replies keep the modules' layout and signal values;
    the EM919x replies use the labels the parser was written against, the NR5G
    one as in the EM9 command reference. Every identifier and channel is
    synthetic: PLMN 001/01 or 001/001, placeholder TAC, cell ID, PCI and
    channel numbers.
*/

#ifdef CELL_SELFTEST

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cellat_selftest_json.h"
#include <sys/time.h>

#define JSON_BUF_MAX 4096
#define MAX_OBS 8

#include "cellat_qeng.inc"
#include "cellat_gstatus.inc"

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

static void check_has(const char *json, const char *frag, const char *what) {
    if (json_has(json, frag)) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s (expected %s)\n     in: %s\n", what, frag, json);
        g_fails++;
    }
}

static void check_lacks(const char *json, const char *frag, const char *what) {
    if (!strstr(json, frag)) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s (unexpected %s)\n     in: %s\n", what, frag, json);
        g_fails++;
    }
}

/* --- EM919x labels, LTE, idle. --- */
static const char *GSTATUS_EM919X_LTE =
    "!GSTATUS: \r\n"
    "Current Time:  4231\t\tTemperature: 36\r\n"
    "System mode:   LTE        \tPS state:    Attached\r\n"
    "LTE band:      B66    \t\tLTE dl bw:   20 MHz\r\n"
    "LTE Rx chan:   66436\t\tLTE Tx chan: 132436\r\n"
    "PCC Rx0 RSRP:  -98\t\tPCC Rx1 RSRP: -101\r\n"
    "TAC:           1a2b (6699)\r\n"
    "RSRQ (dB):     -12\t\tCell ID:     01a2b302 (27439874)\r\n"
    "SINR (dB):     8.4\r\n"
    "\r\nOK\r\n";

/* --- MDM9x30: an EM7455 (SWI9X30C_02.24.05.06) on LTE, limited service, no
 *     SIM. The module's reply with its layout and signal values; the TAC,
 *     cell ID and channel are synthetic. One "RSRP (dBm):" per receive
 *     branch, each beside its RSSI; the diversity branch (RxD) is the
 *     stronger one here. RSRQ has a decimal. --- */
static const char *GSTATUS_9X30_LTE =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  329078\t\tTemperature: 49\r\n"
    "Reset Counter: 1\t\tMode:        ONLINE         \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "LTE band:      B8     \t\tLTE bw:      10 MHz  \r\n"
    "LTE Rx chan:   3450\t\tLTE Tx chan: 4294967295\r\n"
    "LTE CA state:  NOT ASSIGNED\r\n"
    "EMM state:     Deregistered   \tLimited Service\r\n"
    "RRC state:     RRC Idle       \r\n"
    "IMS reg state: No Srv  \t\t\r\n"
    "\r\n"
    "PCC RxM RSSI:  -94\t\tRSRP (dBm):  -124\r\n"
    "PCC RxD RSSI:  -60\t\tRSRP (dBm):  -86\r\n"
    "Tx Power:      0\t\tTAC:         1a2b (6699)\r\n"
    "RSRQ (dB):     -8.0\t\tCell ID:     01a2b302 (27439874)\r\n"
    "SINR (dB):     18.2\r\n"
    "\r\n\r\nOK\r\n";

/* --- MDM9x15: an EM7305 (SWI9X15C_05.05.58.00) on LTE, no SIM. The
 *     module's reply with its layout and signal values; the TAC, cell ID
 *     and channel are synthetic (upper-case hex as the module writes it).
 *     One RSSI and one RSRP, each at the start of its line; "Bootup Time:"
 *     instead of "Reset Counter:"; RSRQ an integer. --- */
static const char *GSTATUS_9X15_LTE =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  71\t\tTemperature: 27\r\n"
    "Bootup Time:   5\t\tMode:        ONLINE         \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "LTE band:      B20    \t\tLTE bw:      10 MHz  \r\n"
    "LTE Rx chan:   6150\t\tLTE Tx chan: 65535\r\n"
    "EMM state:     Deregistered   \tLimited Service\r\n"
    "RRC state:     RRC Idle       \r\n"
    "IMS reg state: No Srv  \t\t\r\n"
    "\r\n"
    "RSSI (dBm):    -41\t\tTx Power:    0\r\n"
    "RSRP (dBm):    -68\t\tTAC:         2B3C (11068)\r\n"
    "RSRQ (dB):     -11\t\tCell ID:     01A2B302 (27439874)\r\n"
    "SINR (dB):     20.6\r\n"
    "\r\n\r\nOK\r\n";

/* --- MDM9x15 camped on GSM: an EM7305 (SWI9X15C_05.05.58.00), no SIM. The
 *     module's reply with a synthetic cell ID and channel; it reports LAC
 *     0000 here. A Cell ID, no LTE fields. --- */
static const char *GSTATUS_9X15_GSM =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  127\t\tTemperature: 27\r\n"
    "Bootup Time:   5\t\tMode:        ONLINE         \r\n"
    "System mode:   GSM        \tPS state:    Not attached \r\n"
    "GSM band:      GSM900     \r\n"
    "GSM channel:   10\r\n"
    "GMM (PS) state:DEREGISTERED   \tPLMN SEARCH    \r\n"
    "MM (CS) state: IDLE           \tNO IMSI        \r\n"
    "\r\n"
    "Serving cell:  10 (GSM 900    )\r\n"
    "RX level (dBm):-58.6875 \tLAC:         0000 (0)\r\n"
    "GPRS state:    GPRS IDLE      \tCell ID:     00002B3C (11068)\r\n"
    "\r\n\r\nOK\r\n";

/* --- WCDMA, and no service at all. --- */
static const char *GSTATUS_WCDMA =
    "!GSTATUS: \r\n"
    "System mode:   WCDMA      \tPS state:    Attached     \r\n"
    "WCDMA band:    B1     \t\tWCDMA channel: 10688\r\n"
    "LAC:           1a2b (6699)\t\tCell ID:     01a2b302 (27439874)\r\n"
    "\r\nOK\r\n";

static const char *GSTATUS_NO_SERVICE =
    "!GSTATUS: \r\n"
    "System mode:   No service \tPS state:    Not attached \r\n"
    "\r\nOK\r\n";

/* --- An LTE anchor reply with NR5G lines ahead of the LTE ones: the LTE
 *     labels must not be read out of their NR5G twins. --- */
static const char *GSTATUS_LTE_WITH_NR_FIRST =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Attached\r\n"
    "NR5G TAC:        2b3c00     \r\n"
    "NR5G RSRP (dBm): -110       \tNR5G RSRQ (dB):  -14\r\n"
    "NR5G SINR (dB):  1.5\r\n"
    "LTE band:      B3     \t\tLTE bw:      20 MHz  \r\n"
    "LTE Rx chan:   1300\r\n"
    "PCC RxM RSSI:  -65\t\tRSRP (dBm):  -95\r\n"
    "Tx Power:      0\t\tTAC:         1a2b (6699)\r\n"
    "RSRQ (dB):     -10\t\tCell ID:     01a2b302 (27439874)\r\n"
    "SINR (dB):     12.4\r\n"
    "\r\nOK\r\n";

/* --- NR5G SA, as in the EM9 command reference, and its AT!NRPCI? reply. --- */
static const char *GSTATUS_NR5G_SA =
    "!GSTATUS: \r\n"
    "Current Time:  423212         Temperature: 36\r\n"
    "System mode:   NR5G           PS state:    Not attached\r\n"
    "NR5G TAC:        1a2b00       NR5G Cell ID:    1A2B9D138 (7025054008)\r\n"
    "NR5G MCC-MNC:    001-001\r\n"
    "NR5G band:       n41          NR5G Carrier ID: 0\r\n"
    "NR5G dl bw:      20 MHz\r\n"
    "NR5G Rx chan:    499200\r\n"
    "NR5G RSRP (dBm): -104        NR5G RSRQ (dB):  -15\r\n"
    "NR5G SINR (dB):   0.5\r\n"
    "\r\nOK\r\n";

static const char *NRPCI_REPLY = "!NRPCI: 123\r\n\r\nOK\r\n";

/* --- The EM7455's AT!LTEINFO? reply to the GSTATUS_9X30_LTE poll, in its
 *     layout, with synthetic PLMN, TAC, cell ID, EARFCN and PCI. --- */
static const char *LTEINFO_9X30 =
    "\r\n!LTEINFO: \r\n"
    "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n"
    "             3450 001  01  6699 01a2b302  8 3 3  18   1  -8.0  -86.0  -60.8  42\r\n"
    "\r\n"
    "IntraFreq:                                          PCI  RSRQ   RSRP   RSSI RXLV\r\n"
    "                                                      1  -8.0  -86.0  -60.8  42\r\n"
    "\r\n"
    "InterFreq: EARFCN ThresholdLow ThresholdHi Priority PCI  RSRQ   RSRP   RSSI RXLV\r\n"
    "\r\n"
    "GSM:       ThreshL ThreshH Prio NCC ARFCN 1900 valid BSIC RSSI RXLV\r\n"
    "\r\n"
    "WCDMA:     UARFCN ThreshL ThreshH Prio PSC   RSCP  ECN0 RXLV\r\n"
    "\r\n"
    "CDMA 1x:   Chan BC Offset Phase Str\r\n"
    "\r\n"
    "CDMA HRPD: Chan BC Offset Phase Str\r\n"
    "\r\n\r\nOK\r\n";

/* --- An EN-DC reply with the NR5G Cell ID ahead of the LTE one: the LTE
 *     cell is the anchor's, not the NR leg's. --- */
static const char *GSTATUS_ENDC_NR_CID_FIRST =
    "!GSTATUS: \r\n"
    "System mode:   ENDC       \tPS state:    Attached\r\n"
    "NR5G TAC:        2b3c00     NR5G Cell ID:    1A2B9D138 (7025054008)\r\n"
    "NR5G RSRP (dBm): -110       \tNR5G RSRQ (dB):  -14\r\n"
    "LTE band:      B3     \t\tLTE bw:      20 MHz  \r\n"
    "LTE Rx chan:   1300\r\n"
    "PCC RxM RSSI:  -65\t\tRSRP (dBm):  -95\r\n"
    "Tx Power:      0\t\tTAC:         1a2b (6699)\r\n"
    "RSRQ (dB):     -10\t\tCell ID:     01a2b302 (27439874)\r\n"
    "\r\nOK\r\n";

/* --- Cell ID without its decimal: no "(...)" taken from a later line. --- */
static const char *GSTATUS_CID_NO_DECIMAL =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "RSRQ (dB):     -10\t\tCell ID:     01a2b302\r\n"
    "Tx Power:      0\t\tTAC:         1a2b (6699)\r\n"
    "\r\nOK\r\n";

/* --- A negative decimal Cell ID is not a cell. --- */
static const char *GSTATUS_CID_NEGATIVE =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "RSRQ (dB):     -10\t\tCell ID:     01a2b302 (-5)\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "\r\nOK\r\n";

/* --- Cell id widths: one past the 36-bit NCI, one past the 28-bit ECI, and a
 *     20-digit decimal that overflows 64 bits. Synthetic ids. --- */
static const char *GSTATUS_NR_CID_OVER =
    "!GSTATUS: \r\n"
    "System mode:   NR5G           PS state:    Not attached\r\n"
    "NR5G TAC:        1a2b00       NR5G Cell ID:    1000000000 (68719476736)\r\n"
    "NR5G MCC-MNC:    001-001\r\n"
    "\r\nOK\r\n";
static const char *GSTATUS_NR_CID_20DIGIT =
    "!GSTATUS: \r\n"
    "System mode:   NR5G           PS state:    Not attached\r\n"
    "NR5G TAC:        1a2b00       NR5G Cell ID:    FFFFFFFFF (99999999999999999999)\r\n"
    "NR5G MCC-MNC:    001-001\r\n"
    "\r\nOK\r\n";
static const char *GSTATUS_LTE_CID_OVER =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "RSRQ (dB):     -10\t\tCell ID:     10000000 (268435456)\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "\r\nOK\r\n";

/* --- Garbled or hostile signal values: out of range, not finite. --- */
static const char *GSTATUS_BAD_SIGNAL =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "PCC Rx0 RSRP:  1e300\r\n"
    "RSRQ (dB):     nan\t\tCell ID:     01a2b302 (27439874)\r\n"
    "SINR (dB):     -inf\r\n"
    "\r\nOK\r\n";

static const char *GSTATUS_BAD_SIGNAL_INT =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "PCC Rx0 RSRP:  99999999999999999999\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "RSRQ (dB):     -1e300\r\n"
    "SINR (dB):     infinity\r\n"
    "\r\nOK\r\n";

/* --- A garbled branch does not outrank the real one. --- */
static const char *GSTATUS_BAD_BRANCH =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "PCC RxM RSSI:  -65\t\tRSRP (dBm):  1e300\r\n"
    "PCC RxD RSSI:  -66\t\tRSRP (dBm):  -97\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "\r\nOK\r\n";

/* --- MDM9x50 (EM7565, EM7511, MC7411): RSRP per receive branch, under labels of
 *     its own. A secondary carrier's branches are not the serving cell's.
 *     Synthetic values. --- */
static const char *GSTATUS_MDM9x50_LTE =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Attached     \r\n"
    "LTE band:      B1     \t\tLTE bw:      20 MHz  \r\n"
    "LTE Rx chan:   100\t\tLTE Tx chan: 18100\r\n"
    "PCC RxM RSSI:  -70\t\tPCC RxM RSRP:  -101\r\n"
    "PCC RxD RSSI:  -68\t\tPCC RxD RSRP:  -97\r\n"
    "SCC1 RxM RSSI: -50\t\tSCC1 RxM RSRP: -80\r\n"
    "SCC1 RxD RSSI: -51\t\tSCC1 RxD RSRP: -81\r\n"
    "Tx Power:      --\t\tTAC:         1234 (4660)\r\n"
    "RSRQ (dB):     -11.0\t\tCell ID:     00ABCDE1 (11259361)\r\n"
    "SINR (dB):     9.0\r\n"
    "\r\nOK\r\n";

/* --- The same labels with the diversity branch off: it prints 0. --- */
static const char *GSTATUS_MDM9x50_ONE_BRANCH =
    "!GSTATUS: \r\n"
    "System mode:   LTE\r\n"
    "PCC RxM RSSI:  -70\t\tPCC RxM RSRP:  -101\r\n"
    "PCC RxD RSSI:  0\t\tPCC RxD RSRP:  0\r\n"
    "Tx Power:      --\t\tTAC:         1234 (4660)\r\n"
    "\r\nOK\r\n";

/* --- No "System mode:" line: keep reading it as LTE. --- */
static const char *GSTATUS_NO_MODE =
    "!GSTATUS: \r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "LTE band:      B3     \t\tLTE bw:      10 MHz  \r\n"
    "PCC RxM RSSI:  -65\t\tRSRP (dBm):  -95\r\n"
    "\r\nOK\r\n";

/* --- Netgear Nighthawk MR1100 (NTG9X50C_12.06.39.00), LTE, three-carrier
 *     aggregation. The module's layout and signal values; the cell ID, TAC,
 *     PCIs and channels are synthetic. Netgear firmware prints TAC and cell
 *     ID in decimal with no hex form, and SINR as "RSSNR (dB):". Each carrier
 *     gets its own block: the serving cell under "PCC:", the secondary cells
 *     under "SCC1:", "SCC2:", ..., which repeat the band, channel and signal
 *     labels. Here SCC2 has the strongest RSRP of the three. --- */
static const char *GSTATUS_NTG_MR1100_CA =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  1854\t\tMode:        ONLINE         \r\n"
    "System mode:   LTE        \tPS state:    Attached     \r\n"
    "EMM state:     Registered     \tNormal Service \r\n"
    "RRC state:     RRC Connected  \r\n"
    "IMS reg state: No Srv  \t\t\r\n"
    "\r\n"
    "PCC:              \r\n"
    "LTE band:         B66    \r\n"
    "LTE bw:           20 MHz  \r\n"
    "LTE Rx chan:      100\r\n"
    "RSSI (dBm):       -72.4\r\n"
    "RSRP (dBm):       -105.7\r\n"
    "RSRQ (dB):        -16.2\r\n"
    "RSSNR (dB):       -6\r\n"
    "Tx Power (dBm):   21.0\r\n"
    "LTE Cell ID:      11259361\r\n"
    "Physical Cell ID: 1\r\n"
    "TAC:              4660\r\n"
    "\r\n"
    "SCC1:             \r\n"
    "LTE band:         B2     \r\n"
    "LTE bw:           10 MHz  \r\n"
    "LTE Rx chan:      200\r\n"
    "RSSI (dBm):       -87.6\r\n"
    "RSRP (dBm):       -111.5\r\n"
    "RSRQ (dB):        -11.3\r\n"
    "Physical Cell ID: 2\r\n"
    "\r\n"
    "SCC2:             \r\n"
    "LTE band:         B12    \r\n"
    "LTE bw:           5 MHz  \r\n"
    "LTE Rx chan:      300\r\n"
    "RSSI (dBm):       -70.1\r\n"
    "RSRP (dBm):       -99.0\r\n"
    "RSRQ (dB):        -9.8\r\n"
    "Physical Cell ID: 3\r\n"
    "\r\n\r\nOK\r\n";

/* --- MR1100, LTE, not camped on a cell (reselecting, or "No Cell"): the
 *     whole PCC block is left out and the reply ends after the state lines.
 *     There is no cell to report. --- */
static const char *GSTATUS_NTG_MR1100_NO_CELL =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  453\t\tMode:        ONLINE         \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "EMM state:     Deregistered   \tAttach Needed  \r\n"
    "RRC state:     RRC Idle       \r\n"
    "IMS reg state: No Srv  \t\t\r\n"
    "\r\n\r\nOK\r\n";

/* --- Netgear AirCard 791L (NTG9X35C_02.08.59.00), LTE, limited service.
 *     The module's layout and signal values; the cell ID, TAC, PCI and
 *     channel are synthetic. Every serving-cell label carries "(cell 1)",
 *     TAC and cell ID are decimal, SINR is RSSNR, and Tx Power is empty
 *     while the module isn't transmitting. --- */
static const char *GSTATUS_NTG_AC791L =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  26602\t\tMode:        ONLINE\r\n"
    "System mode:   LTE        \tPS state:    Not attached\r\n"
    "EMM state:     Deregistered   \tLimited Service\r\n"
    "RRC state:     RRC Idle\r\n"
    "IMS reg state: No Srv  \t\tIMS mode:    Normal\r\n"
    "LTE band (cell 1):      B4\r\n"
    "LTE bw (cell 1):      20 MHz\r\n"
    "LTE Rx chan (cell 1):   100\r\n"
    "LTE Tx chan (cell 1): 4294967295\r\n"
    "RSSI (cell 1) (dBm):    -69.3\r\n"
    "RSRP (cell 1) (dBm):    -99.4\r\n"
    "RSRQ (cell 1) (dB):     -10.0\r\n"
    "RSSNR (cell 1) (dB):     3\r\n"
    "Tx Power (dBm):\r\n"
    "Cell ID (cell 1):     11259361\r\n"
    "Phy Cell ID (cell 1):     1\r\n"
    "TAC:         4660\r\n"
    "\r\nOK\r\n";

/* --- The 791L layout with a cell ID (2^28) and a PCI (504) that LTE can't
 *     have. --- */
static const char *GSTATUS_NTG_OVER =
    "\r\n!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Not attached\r\n"
    "LTE Rx chan (cell 1):   100\r\n"
    "RSRP (cell 1) (dBm):    -99.4\r\n"
    "RSSNR (cell 1) (dB):     3\r\n"
    "Cell ID (cell 1):     268435456\r\n"
    "Phy Cell ID (cell 1):     504\r\n"
    "TAC:         4660\r\n"
    "\r\nOK\r\n";

/* --- A Sierra module with no service: every field is there, none has a
 *     value. --- */
static const char *GSTATUS_NO_VALUES =
    "\r\n!GSTATUS: \r\n"
    "Current Time:  453\t\tTemperature: 36\r\n"
    "System mode:   LTE        \tPS state:    Not attached\r\n"
    "LTE band:      ---    \t\tLTE bw:      ---\r\n"
    "LTE Rx chan:   ---\t\tLTE Tx chan: ---\r\n"
    "PCC Rx0 RSRP:  ---\t\tPCC Rx1 RSRP: ---\r\n"
    "RSRQ (dB):     ---\t\tTAC:         ---\r\n"
    "SINR (dB):     0\t\tCell ID:     --- (---)\r\n"
    "\r\nOK\r\n";

/* --- No service, but not every field is blank. EM919x: a bandwidth beside
 *     "No band". MDM9x50: channel 0, an all-ones TAC and cell ID, and the signal
 *     of a cell since lost. Or all zeros. --- */
static const char *GSTATUS_NO_BAND =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "LTE band:      No band\t\tLTE bw:      1.4 MHz \r\n"
    "LTE Rx chan:   ---\t\tLTE Tx chan: ---\r\n"
    "PCC Rx0 RSSI:  --- \t\tPCC Rx0 RSRP:  --- \r\n"
    "PCC Tx Power:  ---\t\tTAC:         ---\r\n"
    "RSRQ (dB):     ---\t\tCell ID:     ---\r\n"
    "SINR (dB):     0\r\n"
    "\r\nOK\r\n";
static const char *GSTATUS_ALL_ONES =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "LTE band:      No band\t\tLTE bw:      1.4 MHz \r\n"
    "LTE Rx chan:   0\t\tLTE Tx chan: 4294967295\r\n"
    "PCC RxM RSSI:  -60\t\tRSRP (dBm):  -90\r\n"
    "Tx Power:      --\t\tTAC:         ffff (65535)\r\n"
    "RSRQ (dB):     0.0\t\tCell ID:     ffffffff (4294967295)\r\n"
    "SINR (dB):     17.6\r\n"
    "\r\nOK\r\n";
static const char *GSTATUS_ALL_ZEROS =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Not attached \r\n"
    "LTE Rx chan:   0\t\tLTE Tx chan: 18000\r\n"
    "Tx Power:      0\t\tTAC:         0000 (0)\r\n"
    "RSRQ (dB):     0.0\t\tCell ID:     00000000 (0)\r\n"
    "\r\nOK\r\n";

/* --- Early EM919x firmware, NR5G SA: "(Sub6)" in three labels, no TAC and no
 *     cell ID. The channel is made up. --- */
static const char *GSTATUS_NR5G_SUB6 =
    "!GSTATUS: \r\n"
    "System mode:   NR5G        PS state:    Not attached\r\n"
    "NR5G(Sub6) band: n41       NR5G(Sub6) bw:    20 MHz\r\n"
    "NR5G(Sub6) Rx chan: 100  NR5G(Sub6) Tx chan: ---\r\n"
    "NR5G RSRP (dBm):  -99      NR5G RSRQ (dB):    -12\r\n"
    "NR5G SINR (dB):    3.0\r\n"
    "\r\nOK\r\n";

/* --- A real cell whose channel the module does not print. --- */
static const char *GSTATUS_CHANNEL_0 =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Attached     \r\n"
    "LTE band:      B1     \t\tLTE bw:      20 MHz  \r\n"
    "LTE Rx chan:   0\t\tLTE Tx chan: 18100\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "RSRQ (dB):     -11.0\t\tCell ID:     00ABCDE1 (11259361)\r\n"
    "\r\nOK\r\n";

/* --- The same cell with a channel, not the one AT!LTEINFO? names. --- */
static const char *GSTATUS_CHANNEL_200 =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Attached     \r\n"
    "LTE Rx chan:   200\t\tLTE Tx chan: 18200\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "RSRQ (dB):     -11.0\t\tCell ID:     00ABCDE1 (11259361)\r\n"
    "\r\nOK\r\n";

/* --- MDM9x15 with a cell but "No band": the channel is all-ones. --- */
static const char *GSTATUS_CHANNEL_FFFF =
    "!GSTATUS: \r\n"
    "System mode:   LTE        \tPS state:    Attached     \r\n"
    "LTE band:      No band\t\tLTE bw:      Unknown\r\n"
    "LTE Rx chan:   65535\t\tLTE Tx chan: 65535\r\n"
    "Tx Power:      0\t\tTAC:         1234 (4660)\r\n"
    "RSRQ (dB):     -11\t\tCell ID:     00ABCDE1 (11259361)\r\n"
    "\r\nOK\r\n";

/* --- AT!LTEINFO? sent after GSTATUS_CHANNEL_0: the same cell, and another. --- */
#define LTEINFO_SERVING(cid) \
    "!LTEINFO:\r\n" \
    "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n" \
    "              100 001  01  4660 " cid "  1 5 5   9   1 -11.0  -97.0  -68.0 25\r\n" \
    "\r\nOK\r\n"

/* --- AT!LTEINFO? with no serving cell, as an EM9291 prints it: an all-ones
 *     channel and cell ID, and a PCI of 0. --- */
#define LTEINFO_NO_CELL(chan) \
    "!LTEINFO: \r\n" \
    "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n" \
    "            " chan " 151515  1515 65535 FFFFFFFF  1 5 5   0   0 -20.0 -140.0 -120.0   0\r\n" \
    "\r\nOK\r\n"

/* --- A camped cell on PCI 0, its cell ID not read yet. --- */
static const char *LTEINFO_PCI_0 =
    "!LTEINFO: \r\n"
    "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n"
    "              100 001  01 65535 FFFFFFFF  1 5 5   9   0 -11.0  -97.0  -68.0 25\r\n"
    "\r\nOK\r\n";

int main(void) {
    char obs[MAX_OBS][JSON_BUF_MAX];
    int n;

    printf("[1] EM919x labels: unchanged\n");
    n = parse_gstatus_reply(GSTATUS_EM919X_LTE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"band\":66", "band");
        check_has(obs[0], "\"bandwidth\":20", "bandwidth from LTE dl bw");
        check_has(obs[0], "\"earfcn\":66436", "earfcn");
        check_has(obs[0], "\"rsrp\":-98", "rsrp from PCC Rx0 RSRP");
        check_has(obs[0], "\"rsrq\":-12", "rsrq");
        check_has(obs[0], "\"sinr\":8", "sinr, fractional");
        check_has(obs[0], "\"tac\":6699", "tac");
        check_has(obs[0], "\"cell_id\":27439874", "cell id");
    }

    printf("\n[2] MDM9x30 labels: rsrp, bandwidth and a decimal rsrq are read\n");
    n = parse_gstatus_reply(GSTATUS_9X30_LTE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"band\":8", "band");
        check_has(obs[0], "\"bandwidth\":10", "bandwidth from LTE bw");
        check_has(obs[0], "\"earfcn\":3450", "earfcn");
        check_has(obs[0], "\"rsrp\":-86", "rsrp of the stronger branch (RxD)");
        check_lacks(obs[0], "\"rsrp\":-124", "not the weaker branch");
        check_has(obs[0], "\"rsrq\":-8", "rsrq -8.0");
        check_has(obs[0], "\"sinr\":18", "sinr");
        check_has(obs[0], "\"tac\":6699", "tac");
        check_has(obs[0], "\"cell_id\":27439874", "cell id");
    }

    printf("\n[2a] MDM9x50 labels: the stronger PCC branch, not a secondary carrier's\n");
    n = parse_gstatus_reply(GSTATUS_MDM9x50_LTE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"rsrp\":-97", "rsrp of the stronger PCC branch");
    n = parse_gstatus_reply(GSTATUS_MDM9x50_ONE_BRANCH, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"rsrp\":-101", "a branch that prints 0 is not a reading");

    printf("\n[2b] MDM9x15 labels: rsrp and bandwidth are read\n");
    n = parse_gstatus_reply(GSTATUS_9X15_LTE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"band\":20", "band");
        check_has(obs[0], "\"bandwidth\":10", "bandwidth from LTE bw");
        check_has(obs[0], "\"earfcn\":6150", "earfcn");
        check_has(obs[0], "\"rsrp\":-68", "rsrp at the start of its line");
        check_has(obs[0], "\"rsrq\":-11", "rsrq");
        check_has(obs[0], "\"sinr\":20", "sinr");
        check_has(obs[0], "\"tac\":11068", "tac, upper-case hex");
        check_has(obs[0], "\"cell_id\":27439874", "cell id");
    }

    printf("\n[3] GSM, WCDMA and no service yield no LTE cell\n");
    check(parse_gstatus_reply(GSTATUS_9X15_GSM, NULL, obs, MAX_OBS) == 0, "GSM -> none");
    check(parse_gstatus_reply(GSTATUS_WCDMA, NULL, obs, MAX_OBS) == 0, "WCDMA -> none");
    check(parse_gstatus_reply(GSTATUS_NO_SERVICE, NULL, obs, MAX_OBS) == 0,
          "no service -> none");
    check(gstatus_rat(GSTATUS_9X15_GSM) == NULL, "gstatus_rat: GSM is not LTE");

    printf("\n[4] LTE labels are not read out of NR5G ones\n");
    n = parse_gstatus_reply(GSTATUS_LTE_WITH_NR_FIRST, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rsrp\":-95", "LTE rsrp");
        check_has(obs[0], "\"rsrq\":-10", "LTE rsrq");
        check_has(obs[0], "\"sinr\":12", "LTE sinr");
        check_has(obs[0], "\"tac\":6699", "LTE tac");
        check_lacks(obs[0], "-110", "not the NR5G rsrp");
    }

    printf("\n[5] NR5G SA with its AT!NRPCI? reply\n");
    n = parse_gstatus_reply(GSTATUS_NR5G_SA, NRPCI_REPLY, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"NR\"", "rat NR");
        check_has(obs[0], "\"mcc\":\"001\"", "mcc");
        check_has(obs[0], "\"band\":41", "band");
        check_has(obs[0], "\"bandwidth\":20", "bandwidth");
        check_has(obs[0], "\"earfcn\":499200", "nr-arfcn");
        check_has(obs[0], "\"rsrp\":-104", "rsrp");
        check_has(obs[0], "\"rsrq\":-15", "rsrq");
        check_has(obs[0], "\"pci\":123", "pci from AT!NRPCI?");
        check_has(obs[0], "\"tac\":1714944", "tac");
        check_has(obs[0], "\"cell_id\":7025054008", "NR cell id");
    }

    printf("\n[6] LTE with its AT!LTEINFO? reply: pci and plmn\n");
    n = parse_gstatus_reply(GSTATUS_9X30_LTE, LTEINFO_9X30, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"pci\":1", "pci from the serving line");
        check_has(obs[0], "\"mcc\":\"001\"", "mcc from the serving line");
        check_has(obs[0], "\"mnc\":\"01\"", "mnc from the serving line");
    }

    printf("\n[7] no System mode line: still LTE\n");
    n = parse_gstatus_reply(GSTATUS_NO_MODE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"bandwidth\":10", "bandwidth");
        check_has(obs[0], "\"rsrp\":-95", "rsrp");
    }

    printf("\n[8] LTE cell id is not read out of the NR5G one\n");
    n = parse_gstatus_reply(GSTATUS_ENDC_NR_CID_FIRST, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"cell_id\":27439874", "LTE cell id");
        check_lacks(obs[0], "7025054008", "not the NR5G cell id");
    }
    n = parse_gstatus_reply(GSTATUS_CID_NO_DECIMAL, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"cell_id\"", "no decimal on the line: no cell id");
    n = parse_gstatus_reply(GSTATUS_CID_NEGATIVE, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"cell_id\"", "negative decimal: no cell id");
    n = parse_gstatus_reply(GSTATUS_NR5G_SA, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"cell_id\":7025054008", "36-bit NR decimal kept whole");
    n = parse_gstatus_reply(GSTATUS_NR_CID_OVER, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"cell_id\"", "NR decimal 2^36: no cell id");
    n = parse_gstatus_reply(GSTATUS_NR_CID_20DIGIT, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"cell_id\"", "20-digit decimal: no cell id");
    n = parse_gstatus_reply(GSTATUS_LTE_CID_OVER, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"cell_id\"", "LTE decimal 2^28: no cell id");

    printf("\n[9] out-of-range and non-finite signal values are dropped\n");
    n = parse_gstatus_reply(GSTATUS_BAD_SIGNAL, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"rsrp\"", "rsrp 1e300 dropped");
        check_lacks(obs[0], "\"rsrq\"", "rsrq nan dropped");
        check_lacks(obs[0], "\"sinr\"", "sinr -inf dropped");
        check_has(obs[0], "\"cell_id\":27439874", "cell id still read");
    }
    n = parse_gstatus_reply(GSTATUS_BAD_SIGNAL_INT, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"rsrp\"", "rsrp past LONG_MAX dropped");
        check_lacks(obs[0], "\"rsrq\"", "rsrq -1e300 dropped");
        check_lacks(obs[0], "\"sinr\"", "sinr infinity dropped");
    }
    n = parse_gstatus_reply(GSTATUS_BAD_BRANCH, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"rsrp\":-97", "garbled branch skipped");

    printf("\n[pci] NR 0..1007 from AT!NRPCI?, LTE 0..503 from AT!LTEINFO?\n");
    n = parse_gstatus_reply(GSTATUS_NR5G_SA, "!NRPCI: 1007\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 1 && json_has(obs[0], "\"pci\":1007"), "NR pci 1007 kept");
    n = parse_gstatus_reply(GSTATUS_NR5G_SA, "!NRPCI: 1008\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 1, "NR pci 1008 reply parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"pci\"", "NR pci 1008: no pci");
        check_has(obs[0], "\"cell_id\":7025054008", "rest of the NR reply still decoded");
    }
    n = parse_gstatus_reply(GSTATUS_9X30_LTE,
            "\r\n!LTEINFO: \r\n"
            "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n"
            "             3450 001  01  6699 01a2b302  8 3 3  18 504  -8.0  -86.0  -60.8  42\r\n"
            "\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 1, "LTE pci 504 reply parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"pci\"", "LTE pci 504: no pci");
        check_has(obs[0], "\"mcc\":\"001\"", "rest of the LTE serving line still decoded");
    }

    printf("\n[10] Netgear MR1100, carrier aggregation: the PCC block only, decimal ids\n");
    n = parse_gstatus_reply(GSTATUS_NTG_MR1100_CA, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"band\":66", "band of the PCC");
        check_has(obs[0], "\"bandwidth\":20", "bandwidth of the PCC");
        check_has(obs[0], "\"earfcn\":100", "earfcn of the PCC");
        check_has(obs[0], "\"rsrp\":-105", "rsrp of the PCC");
        check_lacks(obs[0], "\"rsrp\":-99", "not the stronger SCC2 rsrp");
        check_has(obs[0], "\"rsrq\":-16", "rsrq of the PCC");
        check_has(obs[0], "\"sinr\":-6", "sinr from RSSNR");
        check_has(obs[0], "\"tac\":4660", "tac, decimal");
        check_has(obs[0], "\"cell_id\":11259361", "cell id, decimal");
        check_has(obs[0], "\"pci\":1", "pci of the PCC from !GSTATUS");
    }

    printf("\n[11] Netgear MR1100, no PCC block: no cell\n");
    check(parse_gstatus_reply(GSTATUS_NTG_MR1100_NO_CELL, NULL, obs, MAX_OBS) == 0,
          "no PCC block -> none");

    printf("\n[12] Netgear AC791L, \"(cell 1)\" labels, decimal ids\n");
    n = parse_gstatus_reply(GSTATUS_NTG_AC791L, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
        check_has(obs[0], "\"band\":4", "band");
        check_has(obs[0], "\"bandwidth\":20", "bandwidth");
        check_has(obs[0], "\"earfcn\":100", "earfcn");
        check_has(obs[0], "\"rsrp\":-99", "rsrp");
        check_has(obs[0], "\"rsrq\":-10", "rsrq");
        check_has(obs[0], "\"sinr\":3", "sinr from RSSNR");
        check_has(obs[0], "\"tac\":4660", "tac, decimal");
        check_has(obs[0], "\"cell_id\":11259361", "cell id, decimal");
        check_has(obs[0], "\"pci\":1", "pci from Phy Cell ID");
    }

    printf("\n[13] Netgear, ids out of range are dropped, the rest is kept\n");
    n = parse_gstatus_reply(GSTATUS_NTG_OVER, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"cell_id\"", "LTE decimal 2^28: no cell id");
        check_lacks(obs[0], "\"pci\"", "LTE pci 504: no pci");
        check_has(obs[0], "\"tac\":4660", "tac still read");
        check_has(obs[0], "\"earfcn\":100", "earfcn still read");
    }

    printf("\n[14] no service, \"---\" in every field: no cell\n");
    check(parse_gstatus_reply(GSTATUS_NO_VALUES, NULL, obs, MAX_OBS) == 0,
          "no value in any cell field -> none");

    printf("\n[15] a TAC too long for its RAT or reserved is dropped, the rest is kept\n");
    {
        static const struct {
            const char *mode, *lines;
            const char *tac;        /* as reported, NULL for none */
        } t[] = {
            { "LTE", "RSSNR (dB): 3\r\nLTE Cell ID: 11259361\r\nTAC: 65533\r\n", "\"tac\":65533" },
            { "LTE", "RSSNR (dB): 3\r\nLTE Cell ID: 11259361\r\nTAC: 65534\r\n", NULL },
            { "LTE", "RSSNR (dB): 3\r\nLTE Cell ID: 11259361\r\nTAC: 65535\r\n", NULL },
            { "LTE", "RSSNR (dB): 3\r\nLTE Cell ID: 11259361\r\nTAC: 65536\r\n", NULL },
            { "LTE", "RSSNR (dB): 3\r\nLTE Cell ID: 11259361\r\nTAC: 4294967296\r\n", NULL },
            { "LTE", "Cell ID: 00ABCDE1 (11259361)\r\nTAC: fffd (65533)\r\n", "\"tac\":65533" },
            { "LTE", "Cell ID: 00ABCDE1 (11259361)\r\nTAC: 10000 (65536)\r\n", NULL },
            { "NR5G", "NR5G Cell ID: 0000000000ABCDE1 (11259361)\r\nNR5G TAC: fffffd\r\nNR5G Rx chan: 100\r\n", "\"tac\":16777213" },
            { "NR5G", "NR5G Cell ID: 0000000000ABCDE1 (11259361)\r\nNR5G TAC: fffffe\r\nNR5G Rx chan: 100\r\n", NULL },
            { "NR5G", "NR5G Cell ID: 0000000000ABCDE1 (11259361)\r\nNR5G TAC: ffffff\r\nNR5G Rx chan: 100\r\n", NULL },
            { "NR5G", "NR5G Cell ID: 0000000000ABCDE1 (11259361)\r\nNR5G TAC: 1000000\r\nNR5G Rx chan: 100\r\n", NULL },
        };
        for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            char reply[256];
            snprintf(reply, sizeof(reply), "!GSTATUS:\r\nSystem mode: %s\r\n"
                     "LTE Rx chan: 100\r\n%s", t[i].mode, t[i].lines);
            n = parse_gstatus_reply(reply, NULL, obs, MAX_OBS);
            check(n == 1, t[i].lines);
            if (n != 1)
                continue;
            check_has(obs[0], "\"earfcn\":100", "earfcn still read");
            if (t[i].tac != NULL)
                check_has(obs[0], t[i].tac, "the largest TAC is kept");
            else
                check_lacks(obs[0], "\"tac\"", "no tac");
        }
    }

    printf("\n[16] no service, some fields filled in: no cell\n");
    check(parse_gstatus_reply(GSTATUS_NO_BAND, NULL, obs, MAX_OBS) == 0,
          "a bandwidth beside \"No band\" -> none");
    check(parse_gstatus_reply(GSTATUS_ALL_ONES, NULL, obs, MAX_OBS) == 0,
          "all-ones TAC and cell ID with a leftover signal -> none");
    check(parse_gstatus_reply(GSTATUS_ALL_ZEROS, NULL, obs, MAX_OBS) == 0,
          "TAC 0 and cell ID 0 -> none");
    check(parse_gstatus_reply("!GSTATUS: \r\nSystem mode:   NR5G\r\n\r\nOK\r\n",
                              "!NRPCI: 1008\r\n\r\nOK\r\n", obs, MAX_OBS) == 0,
          "only a PCI out of range -> none");

    printf("\n[17] channel 0 is not a channel, the cell stands\n");
    n = parse_gstatus_reply(GSTATUS_CHANNEL_0, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"earfcn\"", "no earfcn");
        check_has(obs[0], "\"cell_id\":11259361", "cell id still read");
        check_has(obs[0], "\"tac\":4660", "tac still read");
        check_has(obs[0], "\"band\":1", "band still read");
    }
    n = parse_gstatus_reply(GSTATUS_CHANNEL_0, LTEINFO_SERVING("00ABCDE1"), obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"earfcn\":100", "earfcn from AT!LTEINFO? of the same cell");
    n = parse_gstatus_reply(GSTATUS_CHANNEL_0, LTEINFO_SERVING("00ABCDE2"), obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_lacks(obs[0], "\"earfcn\"", "no earfcn from AT!LTEINFO? of another cell");
    n = parse_gstatus_reply(GSTATUS_CHANNEL_200, LTEINFO_SERVING("00ABCDE1"), obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1)
        check_has(obs[0], "\"earfcn\":200", "a channel !GSTATUS prints is kept");
    n = parse_gstatus_reply(GSTATUS_CHANNEL_FFFF, NULL, obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"earfcn\"", "65535: no earfcn");
        check_has(obs[0], "\"tac\":4660", "tac still read");
    }

    printf("\n[17b] AT!LTEINFO? without a serving cell: its PCI 0 is a filler\n");
    check(parse_gstatus_reply(GSTATUS_ALL_ONES, LTEINFO_NO_CELL("4294967295"), obs, MAX_OBS) == 0,
          "no cell in either reply -> none");
    check(parse_gstatus_reply(GSTATUS_ALL_ONES, LTEINFO_NO_CELL("65535"), obs, MAX_OBS) == 0,
          "the same with a 16-bit channel -> none");
    n = parse_gstatus_reply(GSTATUS_CHANNEL_200, LTEINFO_NO_CELL("4294967295"), obs, MAX_OBS);
    check(n == 1, "the cell was lost between the two commands: one observation");
    if (n == 1) {
        check_lacks(obs[0], "\"pci\"", "no pci");
        check_has(obs[0], "\"cell_id\":11259361", "cell id still read");
        check_has(obs[0], "\"earfcn\":200", "channel still read");
    }
    n = parse_gstatus_reply(GSTATUS_CHANNEL_200, LTEINFO_PCI_0, obs, MAX_OBS);
    check(n == 1 && json_has(obs[0], "\"pci\":0"), "a real PCI 0 is kept");

    printf("\n[18] early EM919x NR5G SA: \"(Sub6)\" labels\n");
    n = parse_gstatus_reply(GSTATUS_NR5G_SUB6, "!NRPCI: 1\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"NR\"", "rat NR");
        check_has(obs[0], "\"band\":41", "band");
        check_has(obs[0], "\"bandwidth\":20", "bandwidth");
        check_has(obs[0], "\"earfcn\":100", "channel");
        check_has(obs[0], "\"pci\":1", "pci from AT!NRPCI?");
    }
    /* A line the modem broke off can leave another reply's digits after a label */
    n = parse_gstatus_reply("!GSTATUS: \r\n"
                            "System mode:   NR5G\r\n"
                            "NR5G(Sub6) band: 1025      NR5G(Sub6) bw:    401 MHz\r\n"
                            "NR5G(Sub6) Rx chan: 100\r\n"
                            "\r\nOK\r\n", "!NRPCI: 1\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 1, "one observation parsed");
    if (n == 1) {
        check_lacks(obs[0], "\"band\"", "no NR band above 1024");
        check_lacks(obs[0], "\"bandwidth\"", "no bandwidth above 400 MHz");
    }

    printf("\n%s (%d failures)\n", g_fails ? "FAILED" : "PASSED", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
