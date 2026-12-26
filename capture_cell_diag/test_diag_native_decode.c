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

    Selftest for diag_native_decode -- the C-callable surface over the diagspec
    cell_observation legs.

    THE POINT OF THIS TEST IS THE LANGUAGE IT IS WRITTEN IN. The legs are C++,
    and the decode must be reachable from the HELPER, which is C:
    capture_cell_diag.c decodes in-process and ships only decoded JSON upstream.
    This file is a pure-C translation unit (no C++ headers, no
    C++ types) that calls diag_native_decode() and checks real payloads decode
    correctly. If it compiles as C, links, and passes, the C entry points work.

    It also pins the two routing behaviours a caller depends on:
      * a log code with no leg returns -1 ("no native leg") -- distinct from
      * a code with a leg that legitimately found nothing, which returns 0.
    Collapsing those two would hide an uncovered code behind "found nothing".

    Expected values are generated from the committed real-capture fixtures via the
    helper-side A/B harness, not hand-transcribed.

    Build: see the selftest rule in Makefile.in (links the C++ legs + -lstdc++).
*/

#ifdef CELL_SELFTEST

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diag_hdlc.h"
#include "diag_inventory.h"
#include "diag_logstream.h"
#include "diag_native_decode.h"

typedef struct {
    const char *rat;
    uint16_t log_code;
    int32_t pci;
    int32_t earfcn;
    bool is_serving;
    bool has_rsrp;
    double rsrp;
    bool has_rsrq;
    double rsrq;
    bool has_identity;
    const char *mcc;
    const char *mnc;
    uint32_t tac;
    /* 64-bit to match diag_native_obs_t: NR NCI is 36 bits. A uint32_t
     * here would make the EXPECTATION truncate too, so a real widening bug in
     * the leg would compare equal against an equally-broken expected value. */
    uint64_t cell_id;
} expect_t;

#define MAX_OBS 64

static size_t unhex(const char *h, uint8_t *out, size_t out_sz) {
    size_t n = 0;
    for (size_t i = 0; h[i] && h[i + 1] && n < out_sz; i += 2) {
        int hi = h[i] >= 'a' ? h[i] - 'a' + 10 : h[i] - '0';
        int lo = h[i + 1] >= 'a' ? h[i + 1] - 'a' + 10 : h[i + 1] - '0';
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

/* LTE idle neighbors, SDX62 -- 3 cells, exercises the multi-cell walk
 * Source fixture: lte_ml1_neighbor_b192_rm520ngl_sdx62_232B.bin (232 B) */
static const char *kHex_b192_rm520ngl_sdx62 =
        "010200461a023c00d0070000230000000208000060d4010060d40100000000000408000090d4010090d4010000000000"
        "0508000080d5010080d50100000000001b38a800d00700000300000002000000022550007bb44700022550001c71e40a"
        "ae70c411f7010000ddb90f00000000003500340060d4010060d4010000000000040000007dd447009994490099944900"
        "9658c20ccc30c30cf7010000deb90f00000000003500340090d4010090d4010000000000050000005664450056644500"
        "566445008514d2088d34d208e1010000d9090f00000000003500340080d5010080d5010000000000";
static const expect_t kExp_b192_rm520ngl_sdx62[] = {
        {"LTE", 0xB192, 2, 2000, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
        {"LTE", 0xB192, 4, 2000, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
        {"LTE", 0xB192, 5, 2000, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
};
/* LTE idle neighbors, MDM9207 -- a different chipset generation
 * Source fixture: lte_ml1_neighbor_b192_eg25g_mdm9207_96B_v4.bin (96 B) */
static const char *kHex_b192_eg25g_mdm9207 =
        "010202001a021c00d0070000210000000a1000000000000000000000000000001b044000d00700000100000006000000"
        "42244400c0033c0042244400bdf4220bb2f4d20b960100001eb10c000000000025003000b2560300b256030000000000";
static const expect_t kExp_b192_eg25g_mdm9207[] = {
        {"LTE", 0xB192, 6, 2000, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
};
/* Response version 1 (MDM9600), built by hand: a 4 byte carrier header and
 * 40 byte cells. PCI 1 and 2, EARFCN 100. Read with the later 52 byte cells it
 * gives cells that are not there. */
static const char *kHex_b192_v1_synthetic =
        "010100001b01580064000200010000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000002000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b192_v1_synthetic[] = {
        {"LTE", 0xB192, 1, 100, false, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB192, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};
/* LTE connected neighbors, sp_ver=40 body-derived-count branch, 2 cells
 * Source fixture: lte_ml1_conn_neighbor_b195_lv55_sdx55_168B_v40.bin (168 B) */
static const char *kHex_b195_lv55_sdx55_168B =
        "010292ff1e283000c403010022010000d15400000f100000853502008535020000000000101000007935020079350200"
        "000000001f287400c403010002c853010f00000007744000eaa33e0007744000a184c2099c84120a620100004a110b00"
        "000000003500370085350200853502000000000010000000411444005224450052244500db6c43100411441062010000"
        "4a110b000000000035003700793502007935020000000000";
static const expect_t kExp_b195_lv55_sdx55_168B[] = {
        {"LTE", 0xB195, 15, 66500, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
        {"LTE", 0xB195, 16, 66500, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
};
/* Response version 1 (MDM9600), built by hand: a 4 byte carrier header with
 * a flag above the cell count, and 40 byte cells. PCI 1 and 2, EARFCN 100. Read
 * with the later 52 byte cells it gives cells that are not there. */
static const char *kHex_b195_v1_synthetic =
        "010100001f01580064004200010000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000002000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b195_v1_synthetic[] = {
        {"LTE", 0xB195, 1, 100, false, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB195, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};
/* LTE SIB1 identity -- the only code carrying MCC/MNC/TAC/CellID; v20 branch
 * Source fixture: lte_rrc_sib1_ident_b0c0_eg25g_mdm9207_v20.bin (56 B) */
static const char *kHex_b0c0_ident_eg25g_v20 =
        "140e30001300ec130000a5fe0202000000250068400600312340abcde182352c8020610b089848c306e38263f4228070"
        "0964760000000000";
static const expect_t kExp_b0c0_ident_eg25g_v20[] = {
        {"LTE", 0xB0C0, 19, 5100, false, false, 0.0, false, 0.0, true, "001", "001", 4660, 11259361},
};
/* LTE SIB1 identity -- the v>=25 variable-header branch
 * Source fixture: lte_rrc_sib1_ident_b0c0_rm520ngl_sdx62_v27.bin (53 B) */
static const char *kHex_b0c0_ident_rm520ngl =
        "1b1010106000140050140000054e03020000002000484006003234501234569181822103108ac21bac1524a80c030292"
        "ccba000000";
static const expect_t kExp_b0c0_ident_rm520ngl[] = {
        {"LTE", 0xB0C0, 20, 5200, false, false, 0.0, false, 0.0, true, "001", "001", 9029, 1193046},
};
/* LTE SIB1 identity -- wire version 0x06 (MDM9x15, e.g. Sierra EM7305), which
 * shares v7's 17-byte header: pci u16@4, earfcn u16@6, sfn u16@8, channel @10
 * (0x02 = BCCH-DL-SCH), SIB bitmap u32@11, length u16@15. Fully synthetic:
 * a hand-encoded SIB1 for PLMN 001/01, TAC 0x1234, cell 0xABCDE1, band 1,
 * PCI 1, EARFCN 100. kismetwireless/kismet#792. */
static const char *kHex_b0c0_ident_v6_synthetic =
        "0609b10001006400450102020000000f004040040312340abcde181800103000";
static const expect_t kExp_b0c0_ident_v6_synthetic[] = {
        {"LTE", 0xB0C0, 1, 100, false, false, 0.0, false, 0.0, true, "001", "01", 4660, 11259361},
};
/* NR SIB1 identity -- 0xB821 v12, BCCH-DL-SCH (pdu_id 2), 23-byte header.
 * SYNTHETIC, built for this test: PLMN 001/01, TAC 0x1234, NCI 0xABCDE1,
 * PCI 7, NR-ARFCN 100; the PDU is a UPER BCCH-DL-SCH-Message carrying only
 * cellAccessRelatedInfo. Like the 0xB0C0 SIB1 rows, it is an identity-only
 * row: no signal, not marked serving. */
static const char *kHex_b821_sib1_v12_synthetic =
        "0c0000000f000007006400000000000002000000000e00400008200201001234000abcde18";
static const expect_t kExp_b821_sib1_v12_synthetic[] = {
        {"NR", 0xB821, 7, 100, false, false, 0.0, false, 0.0, true, "001", "01", 0x1234, 0xABCDE1},
};
/* The same SIB1 behind the version 19 header (32 bytes), so the same row. */
static const char *kHex_b821_sib1_v19_synthetic =
        "130000000f0000070000000000000000006400000000000002020000000e0000400008200201001234000abcde18";
static const expect_t kExp_b821_sib1_v19_synthetic[] = {
        {"NR", 0xB821, 7, 100, false, false, 0.0, false, 0.0, true, "001", "01", 0x1234, 0xABCDE1},
};
/* NR meas, v7 SDX55 -- carries a serving flag AND an absent-rsrp sentinel cell
 * Source fixture: nr5g_meas_db_update_b97f_rm500q_sdx55_168B.bin (168 B) */
static const char *kHex_b97f_rm500q_sdx55_v7 =
        "0700020001140000ac000000f4ffffff20a1070002000200000000000000000000000000ffffffffffff0000ffffffff"
        "0200fe020100000000cdffff00f9ffff0000000000000000000000004b63074584d6f80cb8ccffff14cdffff14cdffff"
        "e6f8ffff000000000000000004007e000100000000baffff00ecffff0200000000000000000000009747dd782f13f90c"
        "00baffff00baffff00baffff80eaffff0000000000000000";
static const expect_t kExp_b97f_rm500q_sdx55_v7[] = {
        {"NR", 0xB97F, 2, 500000, true, true, -102, true, -14, false, "", "", 0, 0},
        {"NR", 0xB97F, 4, 500000, false, false, 0, true, -40, false, "", "", 0, 0},
};
/* NR meas, v9 SDX62 -- 4 cells with fractional /128 rsrp/rsrq
 * Source fixture: nr5g_meas_db_update_b97f_rm520ngl_sdx62_v9_292B.bin (292 B) */
static const char *kHex_b97f_rm520ngl_v9 =
        "090002000000f12501140000681100005100000000c40900000405000001000055c8ffff67c3ffffffffffffffff0000"
        "ffffffff0500be00010000003ec6ffff8ef6ffff010000000000000000000000801f71aefa6bd01009c3ffff1cc6ffff"
        "3ec6ffff8ef6fffff2c7ffff97f8ffff0600a6000100000010c3ffff27f5ffff010000000000000000000000a3cc2504"
        "5b6c851061c1ffff00b2ffff10c3ffff27f5ffff00000000000000000a004e01010000000ac5ffff16f6ffff00000000"
        "0000000000000000ccae36a7a252d01000b2ffff1bc5ffff0ac5ffff16f6ffff00000000000000000f00be0001000000"
        "86c3ffff93f4ffff0000000000000000000000004c7c78dad552d010e6c0ffff86c3ffff86c3ffff93f4ffff00000000"
        "00000000";
static const expect_t kExp_b97f_rm520ngl_v9[] = {
        {"NR", 0xB97F, 5, 640000, true, true, -115.515625, true, -18.890625, false, "", "", 0, 0},
        {"NR", 0xB97F, 6, 640000, false, true, -121.875, true, -21.6953125, false, "", "", 0, 0},
        {"NR", 0xB97F, 10, 640000, false, true, -117.921875, true, -19.828125, false, "", "", 0, 0},
        {"NR", 0xB97F, 15, 640000, false, true, -120.953125, true, -22.8515625, false, "", "", 0, 0},
};

/* v59 SDX62 -- BITPACKED 12-bit rsrp/rsrq at cell+44/+56, PCI at cell+8, and the
 * only version with a grounded serving flag (bit15 of the PCI word)
 * Source fixture: lte_ml1_serving_b193_rm520ngl_sdx62_164B_v59.bin (164 B) */
static const char *kHex_b193_rm520ngl_sdx62_v59 =
        "01018df8193ba0006400000001000000030000000001ffff01800000fa2600000a0900008504d817fbde1200b7344700"
        "730400006009960000702300b7744b0079e4a1033a00000079e49107cd4a160000000000cd020000fbfff9ff00000000"
        "350036000000000000000000ef3e0000a01300000000000000000000a4c5050000000000280000000c00000000000000"
        "00000000b0c44700000000000000000079000000";
static const expect_t kExp_b193_rm520ngl_sdx62_v59[] = {
        {"LTE", 0xB193, 1, 100, true, true, -104.56, true, -22.44, false, "", "", 0, 0},
};
/* v48 SDX55, THREE cells -- the ONLY 12-byte carrier header, so the array both
 * starts and is STRIDED 4 B later. Signal absent on every cell: the x16 scale
 * holds on SINGLE-cell records but reads +1947 dBm on a multi-cell one, so the
 * leg withholds it and ships the verified identity. The 1-vs-3 cell contrast
 * is what separates the two candidate stride derivations -- they are
 * identical at num_cells == 1
 * Source fixture: lte_ml1_serving_b193_m2000_sdx55_440B_v48_3cell.bin (440 B) */
static const char *kHex_b193_m2000_sdx55_v48_3cell =
        "01015f201930b4016400000003000f0000010203011000009e120000489a010024cdf0149eb21300e6745000fb844e00"
        "e3d44f000675280007d54f00d34c430ee43cd30de490030eda221700da4a1700e4020000f8fff7fff8fff7ff23002400"
        "290029000000ff7f8d3d0200c2f30100eccc0100c1d6010076010000b2010000d9be0100c3ba010035000000e4000000"
        "a2010000710200007affffff09020000020000009e160000489a010024cdf0149e0a1100e6944300fbb44400e3d44f00"
        "21241c0042a443002bac900009c400002bac0002d7821700da921700f0020000f8fff7fff8fff7ff2300240029002900"
        "0000ff7f5c2100005c21000070e000006bc6000007000000050000002c3c000032000000350000002b000000a2010000"
        "6202000075ffffff09020000030000009e1a0000489a010024cdf0149e6e1100e6244b00fb344600e3d44f0077242300"
        "b2b4490046185108853c210485145207d66a1700d4aa1700ed020000f8fff7fff8fff7ff23002400290029000000ff7f"
        "ab350000bc990000856401008210010027000000780000007750010065f800003500000085000000a50100004b020000"
        "75ffffff0c020000";
static const expect_t kExp_b193_m2000_sdx55_v48_3cell[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0.0, false, 0.0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
        {"LTE", 0xB193, 3, 100, false, false, 0.0, false, 0.0, false, "", "", 0, 0},
};
/* v18 MDM9207 (EG25-G) -- NO cell array at all; the serving cell is packed inline
 * in the carrier header. Its signal is v6's x16 block at +8: expected values
 * pinned from a reference decode of the same bytes.
 * Source fixture: lte_ml1_serving_b193_eg25g_mdm9207_100B_v18.bin (100 B) */
static const char *kHex_b193_eg25g_mdm9207_v18 =
        "0101ff00191260006400000001100000410600004aad0600a5560b1241ba11006ed43c00cde346006ea48b2e9e78a20b"
        "bacce93d73020000000008002500300000000000ea2b0000973100007c020100190000001100000063a600003a000000"
        "ba000000";
static const expect_t kExp_b193_eg25g_mdm9207_v18[] = {
        {"LTE", 0xB193, 1, 100, true, true, -109.12, true, -18.38, false, "", "", 0, 0},
};
/* v3 MDM9200 -- v6's 84 B small-header layout one chipset generation earlier: u16 EARFCN, inline serving cell, v6's x16 signal block
 * 84 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v3_synthetic =
        "01019811190350006400010081e8380b3ace0a048100000000304b00b3344b00b30400000515541005b1c2473e020000"
        "220008002f002f0000000000f30600006cca01002cc401006e454b00776a010084b10100";
static const expect_t kExp_b193_v3_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -104.81, true, -13.69, false, "", "", 0, 0},
};
/* v6 MDM9625 -- the small-header layout: inline serving cell, x16 signal block
 * 84 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v6_synthetic =
        "01012c961906500064000100f055df06d5b7810ff0a915006a15550051a556006ac5114729a5941229390c5d0e030000"
        "f2fff5ff29002900000000002bc95c01556d6800c7250300b4cf00009d580000b0170300";
static const expect_t kExp_b193_v6_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -93.38, true, -11.44, false, "", "", 0, 0},
};
/* v22 MDM9240 -- decoded through v35's layout
 * 496 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v22_synthetic =
        "0101300c1916ec0164000000010000000110000000260000c4650300e2b20110002a12008a6449009604000000604900"
        "96d450431c710400007004001cf52847000000003d020000010001002a00290000000000af8f0100554d0300dcf80100"
        "000000001a0100001a010000cd9a0100000000001c0100007b0000000d00000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000";
static const expect_t kExp_b193_v22_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -106.62, true, -12.25, false, "", "", 0, 0},
};
/* v35 MDM9x50 / SDX12 -- single-cell only
 * 512 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v35_synthetic =
        "010100001923fc01640000000100030001100000ff2600005c5f0800ae2ffc17ff221500484555005405000000402d00"
        "54155500545115155101000054514514b41a160000000000c3020000fafff8ff270029000000e896bd58320051e38700"
        "733d030000000000fd3f0000e66f00007d2b0300f1010000540100000d1200007c140000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v35_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -94.75, true, -8.75, false, "", "", 0, 0},
};
/* v36 SDX20 -- x16 signal on a single-cell record, a different geometry from the v59 family
 * 528 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v36_synthetic =
        "010125df19240c026400000001000300011000000026000070410200b8200110002e14000b9550000905000000b02800"
        "0be55000de78530ff5000000f5d4e30eeda2160000000000ed020000f8fff9ff2b002b000000a86fd2580000d4b30000"
        "9b720100000000003a00000080000000885401000000000026000000f5000000a0f9ffffd1fcffff0000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v36_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -99.31, true, -16.12, false, "", "", 0, 0},
};
/* v40 SDX24 -- a fixed 4 x 132 B cell array, single-cell only
 * 544 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v40_synthetic =
        "0101b0e319281c02640000000100030001100000b0270000405208002029841db08b11003be447006204000060099600"
        "00e01f007e744700d144030dd0000000d144730d51721300000000006e020000fffffdff340037000000d8d549580000"
        "ad9200009a60010000000000000000000000000000000000000000002f000000d1000000ebfbffff1cfbffff00000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000";
static const expect_t kExp_b193_v40_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -108.12, true, -16.56, false, "", "", 0, 0},
};
/* v41 SDX50M -- v35's layout with 4 bytes inserted
 * 576 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v41_synthetic =
        "0101482619293c026400000001000300011000006b270000182504008c125a1b6b2714000af54e00ec04000060099600"
        "0090280009955000238d241222010000238d3412a76a140000000000a7020000fcfffdff000000003600390000000000"
        "000050f39a9446008f1045008101030000000000000000000000000000000000000000000000000023010000d0160000"
        "931200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v41_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -99.44, true, -11.81, false, "", "", 0, 0},
};
/* v50 SDX55 -- v59-family bitpacked fields, single-cell serving
 * 180 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v50_synthetic =
        "0101ac361932b0006400000001000000030000000001ffff01100000b32600008e1c0100478e9815b39e1200a7a44600"
        "6a04000091f44b0000702200a7744a000821f40eef000000082154105fda1100000000005f020000feff000000000000"
        "3600360000000000000000006f290100a65e01000000000000000000cfac010000000000000000000000000000000000"
        "000000000000000000000000000000000801000083000000a90000000000000000000000";
static const expect_t kExp_b193_v50_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -105.56, true, -13.69, false, "", "", 0, 0},
};
/* v56 -- v59-family bitpacked fields, single-cell serving
 * 180 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v56_synthetic =
        "01019a041938b0006400000001000000030000000001ffff0180000080260000aaab0200d5550114805e1300d7444900"
        "940400006009960000702500d7644d000821b40bbb000000082164108fca14000000000099020000fdfffcff00000000"
        "330035000000000000000000770d0100fb5400000000000000000000cb32010000000000000000000000000000000000"
        "00000000000000000000000000000000080100008e000000d2f8ffff0000000000000000";
static const expect_t kExp_b193_v56_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -102.62, true, -13.62, false, "", "", 0, 0},
};
/* v57 SDX62 -- v56's layout under a new number
 * 180 B. The v56 record above with the subpacket version changed: same
 * cell, so the same expected row. */
static const char *kHex_b193_v57_synthetic =
        "01019a041939b0006400000001000000030000000001ffff0180000080260000aaab0200d5550114805e1300d7444900"
        "940400006009960000702500d7644d000821b40bbb000000082164108fca14000000000099020000fdfffcff00000000"
        "330035000000000000000000770d0100fb5400000000000000000000cb32010000000000000000000000000000000000"
        "00000000000000000000000000000000080100008e000000d2f8ffff0000000000000000";
static const expect_t kExp_b193_v57_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -102.62, true, -13.62, false, "", "", 0, 0},
};
/* v57, two cells: 344 B = 16 + 2 x 164. Synthetic identities (PCI 1 and 2);
 * a multi-cell record carries identity only. */
static const char *kHex_b193_v57_2cell_synthetic =
        "01019a04193954016400000002000000030000000001ffff0180000080260000aaab0200d5550114805e1300d7444900"
        "940400006009960000702500d7644d000821b40bbb000000082164108fca14000000000099020000fdfffcff00000000"
        "330035000000000000000000770d0100fb5400000000000000000000cb32010000000000000000000000000000000000"
        "00000000000000000000000000000000080100008e000000d2f8ffff0000000000000000030000000001ffff02800000"
        "80260000aaab0200d5550114805e1300d7444900940400006009960000702500d7644d000821b40bbb00000008216410"
        "8fca14000000000099020000fdfffcff00000000330035000000000000000000770d0100fb5400000000000000000000"
        "cb3201000000000000000000000000000000000000000000000000000000000000000000080100008e000000d2f8ffff"
        "0000000000000000";
static const expect_t kExp_b193_v57_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};
/* v60 SDX72 -- v59 family on a new chipset
 * 164 B. Synthetic identity (PCI 1, EARFCN 100) over a real
 * record's measured signal bytes; expected rows from a reference decode of
 * these exact bytes. */
static const char *kHex_b193_v60_synthetic =
        "0101e7c1193ca0006400000009000000030000000001ffff01800000ad2400000044070000a26b05adb80e00aee33c00"
        "ce0300006009960000e01400cee33c0031c4100ee1000000e184130e3c6a0d00000000003c02000006000e0000000000"
        "390039000000000000000000494200002d9300000000000000000000a621070000000000000000000000000000000000"
        "00000000388443000000000000000000e1000000";
static const expect_t kExp_b193_v60_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -119.12, true, -15.94, false, "", "", 0, 0},
};
/* v2 MDM9600 -- the serving cell inline, on scales of its own
 * 72 B, built by hand: PCI 1, EARFCN 100, RSRP raw 648, RSRQ raw 284. */
static const char *kHex_b193_v2_synthetic =
        "0101e7c11902440064000100000000000000000000000000880200001c0100008e000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v2_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -100.5, true, -12.25, false, "", "", 0, 0},
};
/* v66 SDX72 -- v60 with a 144 byte cell
 * 160 B: the v60 record above with the cell shortened and the version and size
 * changed, so the same expected row. */
static const char *kHex_b193_v66_synthetic =
        "0101e7c119429c006400000009000000030000000001ffff01800000ad2400000044070000a26b05adb80e00aee33c00"
        "ce0300006009960000e01400cee33c0031c4100ee1000000e184130e3c6a0d00000000003c02000006000e0000000000"
        "390039000000000000000000494200002d9300000000000000000000a621070000000000000000000000000000000000"
        "00000000388443000000000000000000";
static const expect_t kExp_b193_v66_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, true, -119.12, true, -15.94, false, "", "", 0, 0},
};
/* v66, two cells: 304 B = 16 + 2 x 144. PCI 1 and 2; a multi-cell record
 * carries identity only. The second cell is found only with the right cell size. */
static const char *kHex_b193_v66_2cell_synthetic =
        "0101e7c119422c01640000000a000000030000000001ffff01800000ad2400000044070000a26b05adb80e00aee33c00"
        "ce0300006009960000e01400cee33c0031c4100ee1000000e184130e3c6a0d00000000003c02000006000e0000000000"
        "390039000000000000000000494200002d9300000000000000000000a621070000000000000000000000000000000000"
        "00000000388443000000000000000000030000000001ffff02000000ad2400000044070000a26b05adb80e00aee33c00"
        "ce0300006009960000e01400cee33c0031c4100ee1000000e184130e3c6a0d00000000003c02000006000e0000000000"
        "390039000000000000000000494200002d9300000000000000000000a621070000000000000000000000000000000000"
        "00000000388443000000000000000000";
static const expect_t kExp_b193_v66_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};
/* v40 SDX24, TWO cells -- the fixed 4 x 132 B slots, cell[1] in slot 1
 * 544 B. Synthetic identity (PCIs 1 and 2, EARFCN 100) over a real
 * record's bytes. Multi-cell rows carry identity only, no signal. A stride
 * derived from the count, (len - 8) / 2, would read cell[1] from the
 * zero-filled slots and report PCI 0. */
static const char *kHex_b193_v40_2cell_synthetic =
        "0101180019281c0264000000020003000110000011080000fe4608007f238c0011ec18003cd665005c06000060099600"
        "00d03d005dc6650014516412260100002699b41087bb1c000000000097030000ebffeaff25002300000000f38d0b1000"
        "72ce1d0041b9020000000000340700001d0e00001e770200000000007400000026010000750800006f0b000000000000"
        "0000000002000000110c0000fe4608007f238c00113818003cf661005c0600006009960000f039001ff66100d450c30d"
        "dc000000dc70c30d9a1b1d0000000000a3030000ebffeaff25002300000000f3e4e50c00ffd309003859020000000000"
        "7500000049000000a62401000000000074000000dc000000850800007b0b000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000";
static const expect_t kExp_b193_v40_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};

/* v60 SDX72, TWO cells -- count-driven, v59's 148 B stride, count in bits0..2
 * 312 B (164 + 148). Synthetic identity (PCIs 1 and 2, EARFCN 100) over a
 * real record's bytes. Multi-cell rows carry identity only, no signal. */
static const char *kHex_b193_v60_2cell_synthetic =
        "01010100193c340164000000020000000f00000000010203018000009f0f0000b04d0900d8a6fc1c9f671300d6144800"
        "8fc44f00fad449009e942500d9e44c00f4d0b30aab08640ff4d0330fa5ba1400ba4a1300a5020000feff0100fcff0100"
        "38003900370038000000000036ea0000ad63000044ce0000b1cc0000dde10600d75d0700c300000056000000f0000000"
        "ca000000f5144d00fe644f0036000000f40000000f00000000010203020000009f130000b64d0900dba6fc1c9f5b1200"
        "d67441008f844500fad44900f163210096644900b0c082066874a104b0c0020ba67a1300bb3a1300a6020000feff0100"
        "fcff0100380039003700380000000000006c0000c41f0000c81b00007e0e0000bb190600809105003a00000009000000"
        "0900000005000000c0f446006f64450036000000b0000000";
static const expect_t kExp_b193_v60_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};

/* v35 MDM9x50, TWO cells -- four fixed 124 B slots, like v40's 132 B
 * 512 B (16 + 4 x 124). Synthetic identity (PCIs 1 and 2, EARFCN 100) over a
 * real record's bytes. A stride derived from the count, (len - 8) / 2 = 248,
 * reads cell 1 from the zero-filled slots and reports PCI 0. */
static const char *kHex_b193_v35_2cell_synthetic =
        "0101808a1923fc01640000000200030001100000f4090000649d0300b2cea10ff4891300e2144b00b104000000202600"
        "e2344e00fbec430cc4000000fbec530fa86a150000000000ad020000fafffbff280029000000186e3bcf0000a8640000"
        "bf40010000000000fa0000007b000000c75201001b000000fb000000e6ffffffdafcffff000000000000000002000000"
        "f40d0000649d0300b2cea10ff4551300d5c44b00bc04000000502500d5344e00e79cf30ccf000000e79c530fad6a1500"
        "00000000ad020000fafffbff280029000000186eddb800002a820000bf40010000000000000000000000000000000000"
        "1b000000e7000000e6ffffffd1fcffff0000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v35_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};

/* v36 SDX20, TWO cells -- four fixed 128 B slots
 * 528 B (16 + 4 x 128). Synthetic identity (PCIs 1 and 2, EARFCN 100) over a
 * real record's bytes. The derived stride, 256, reports a PCI 0 cell 1. */
static const char *kHex_b193_v36_2cell_synthetic =
        "010170a219240c026400000002000f0001100000d3150000724c060039269b0ed35d150057553d00d5a3560018752d00"
        "57d55300d450630ee61c840ce698330d437b0d002483180043030000f3ff0c002b0033000000984367d2000096560100"
        "c0aa0100065d01006b00000093000000a3600100bf3a010075ffffffe6000000f6fbffff59fdffffccfeffff43fbffff"
        "02000000d3190000724c060039269b0ed3911600a42540000244550068453200a4d5530037dd841118e5431237dd340d"
        "2d530d001b2318002d030000f3ff0c002b0033000000a84346e20b0023f00400c0aa0100065d0100cb0100002b010000"
        "e29e0100bdd6010075ffffff370100002cfcffff90fdfffffefeffffb2fbffff00000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v36_2cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};

/* v41 SDX50M, THREE cells -- four fixed 140 B slots
 * 576 B (16 + 4 x 140) whatever the count says. Synthetic identity (PCIs 1-3,
 * EARFCN 100) over a real record's bytes. The derived stride, 560 / 3 = 186,
 * lands mid-slot and reports PCIs read from non-PCI bytes. */
static const char *kHex_b193_v41_3cell_synthetic =
        "0101acfc19293c026400000003000f00011000009b08000098330300cc99d9049b0c10000224400005a43e0005843d00"
        "c833180003544000cc30230dd2f0520ad248d30df7810f00ef190f00f701000006000700070009003700390039003a00"
        "000088cedec60000b9040100be920100b03e010077000000b0000000a77001009e380100f5ffffffd2000000a3fcffff"
        "59feffffc9fbffff82fbffff020000009b0c000098330300cc99d9049b0c0f0002943a0005743d0005843d00af331400"
        "c3333c007ef8a1088a7072098a28a20805020f00fbc90e000502000007000700070009003700390039003a00000088ce"
        "8322000074340000710801009f1601004700000045000000912001009d380100f5ffffff8a000000acfcffff59feffff"
        "c9fbffff82fbffff030000009b1000009a330300cd99d9049bcc0d000274390005b4370005843d005473110097233a00"
        "2cb0100771fce00371c41108073a0f00fcb10e000702000006000700070009003700390039003a00000080ce950b0000"
        "b8360000420a010068ba0000010000002500000000e800003c6e0000f5ffffff71000000acfcffff5ffeffffc9fbffff"
        "82fbffff0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
static const expect_t kExp_b193_v41_3cell_synthetic[] = {
        {"LTE", 0xB193, 1, 100, true, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 2, 100, false, false, 0, false, 0, false, "", "", 0, 0},
        {"LTE", 0xB193, 3, 100, false, false, 0, false, 0, false, "", "", 0, 0},
};

static bool check(const char *name, uint16_t code, const char *hex,
        const expect_t *exp, size_t n_exp) {
    uint8_t payload[4096];
    size_t len = unhex(hex, payload, sizeof(payload));

    diag_native_obs_t got[MAX_OBS];
    int n = diag_native_decode(code, payload, len, got, MAX_OBS);

    if (n < 0) {
        printf("FAIL[%s]: no native leg for 0x%04X\n", name, code);
        return false;
    }
    if ((size_t)n != n_exp) {
        printf("FAIL[%s]: %d observation(s), expected %zu\n", name, n, n_exp);
        return false;
    }
    for (size_t i = 0; i < n_exp; i++) {
        const diag_native_obs_t *g = &got[i];
        const expect_t *e = &exp[i];
        bool same =
            strcmp(g->rat, e->rat) == 0 && g->log_code == e->log_code &&
            g->pci == e->pci && g->earfcn == e->earfcn &&
            g->is_serving == e->is_serving &&
            g->has_rsrp == e->has_rsrp && g->has_rsrq == e->has_rsrq &&
            (!e->has_rsrp || g->rsrp == e->rsrp) &&
            (!e->has_rsrq || g->rsrq == e->rsrq) &&
            g->has_identity == e->has_identity &&
            (!e->has_identity ||
             (strcmp(g->mcc, e->mcc) == 0 && strcmp(g->mnc, e->mnc) == 0 &&
              g->tac == e->tac && g->cell_id == e->cell_id));
        if (!same) {
            printf("FAIL[%s] obs %zu:\n", name, i);
            printf("  got  rat=%s code=0x%04X pci=%d earfcn=%d serving=%d "
                   "rsrp=%s%.10g rsrq=%s%.10g ident=%d %s/%s tac=%u cid=%llu\n",
                   g->rat, g->log_code, g->pci, g->earfcn, (int)g->is_serving,
                   g->has_rsrp ? "" : "(absent)", g->rsrp,
                   g->has_rsrq ? "" : "(absent)", g->rsrq,
                   (int)g->has_identity, g->mcc, g->mnc, g->tac,
                   (unsigned long long)g->cell_id);
            printf("  want rat=%s code=0x%04X pci=%d earfcn=%d serving=%d "
                   "rsrp=%s%.10g rsrq=%s%.10g ident=%d %s/%s tac=%u cid=%llu\n",
                   e->rat, e->log_code, e->pci, e->earfcn, (int)e->is_serving,
                   e->has_rsrp ? "" : "(absent)", e->rsrp,
                   e->has_rsrq ? "" : "(absent)", e->rsrq,
                   (int)e->has_identity, e->mcc, e->mnc, e->tac,
                   (unsigned long long)e->cell_id);
            return false;
        }
    }
    printf("PASS[%s]: %d observation(s) decoded natively from C\n", name, n);
    return true;
}

/* A code with no leg must be DISTINGUISHABLE from a code with a leg that found
 * nothing -- the census routes on that difference (undecoded vs decoded). If
 * both returned 0, every record of an uncovered code would read as decoded.
 *
 * The no-leg exemplar is 0xB197. Of the cell codes carried in
 * DIAG_TARGET_CODES, 0xB192/0xB195/0xB0C0/0xB97F/0xB193/0xB17F/0xB821 have a
 * native leg. 0xB197 is a genuine no-leg case rather than a placeholder: it is
 * LTE serving-cell config, which only feeds the sib1 map's cell-config cache
 * (diag_native_cell_config_learn) and emits no observation of its own, so
 * diag_native_decode must keep declining it outright. (0xB821 was the
 * exemplar until its MeasurementReport rows became a native leg.)
 *
 * Keeping a REAL no-leg code here matters. Without one, the -1-vs-0
 * distinction would go untested. */
static bool check_routing_contract(void) {
    uint8_t junk[64];
    memset(junk, 0, sizeof(junk));
    diag_native_obs_t got[MAX_OBS];

    if (diag_native_has_leg(0xB197)) {
        printf("FAIL[routing]: 0xB197 unexpectedly reports a native cell leg\n");
        return false;
    }
    if (diag_native_decode(0xB197, junk, sizeof(junk), got, MAX_OBS) != -1) {
        printf("FAIL[routing]: no-leg 0xB197 did not return -1\n");
        return false;
    }
    /* 0xB821 has a leg: junk must decode to 0 (ran, found nothing). */
    if (!diag_native_has_leg(0xB821) ||
            diag_native_decode(0xB821, junk, sizeof(junk), got, MAX_OBS) != 0) {
        printf("FAIL[routing]: 0xB821 is not a leg returning 0 on junk\n");
        return false;
    }
    /* ...and codes with a leg must answer the other way, or this test would keep
     * passing against a build that silently lost the 0xB193 leg. */
    if (!diag_native_has_leg(0xB193)) {
        printf("FAIL[routing]: 0xB193 does not report a native leg\n");
        return false;
    }
    if (!diag_native_has_leg(0xB192)) {
        printf("FAIL[routing]: 0xB192 does not report a native leg\n");
        return false;
    }
    /* A code with a leg fed an unparseable payload must return 0 (decoded,
     * found nothing), NOT -1 -- otherwise it would be counted as uncovered. */
    if (diag_native_decode(0xB192, junk, sizeof(junk), got, MAX_OBS) != 0) {
        printf("FAIL[routing]: 0xB192 (has a leg) on junk did not return 0\n");
        return false;
    }
    printf("PASS[routing]: -1 (no leg) and 0 (leg found nothing) stay distinct\n");
    return true;
}

/* Truncation must be reported, not overflow the caller's buffer. */
static bool check_capacity_clamp(void) {
    uint8_t payload[4096];
    size_t len = unhex(kHex_b192_rm520ngl_sdx62, payload, sizeof(payload));
    diag_native_obs_t got[1];
    int n = diag_native_decode(0xB192, payload, len, got, 1);
    if (n != 1) {
        printf("FAIL[clamp]: wrote %d into a 1-slot buffer, expected 1\n", n);
        return false;
    }
    printf("PASS[clamp]: a 3-cell record clamps to the caller's 1-slot buffer\n");
    return true;
}


/* ---- GNSS position fix (0x1476) -- the SECOND entry point ------------------
 *
 * Not a fifth cell code: diag_native_decode_gps_fix() has its own output type
 * (see diag_native_decode.h for why folding it into diag_native_obs_t would make
 * "no measurement" readable as a value).
 *
 * These payloads are BUILT, not hex blobs, because the thing under test is an
 * OFFSET REGIME and the records are 291..2477 bytes of mostly zeros. 0x1476
 * lands lat/lon/alt at three different offset triples keyed on the
 * (version, payload_size) PAIR:
 *
 *   `_POS_FMT` v1/v2/v10        (default)                  lat@40 lon@48 alt@56
 *   mdm9600 gpsOne              version==2 && size==797     lat@36 lon@44 alt@52
 *   v13 (SDX55) / v24 (SDX62+)  version>=13 && size>=407    lat@49 lon@57 alt@65
 *   / v30 (SDX72)
 *
 * and the REFERENCE MODEM USES THE LAST ONE: all 16 0x1476 records in the
 * RM520N-GL capture are version=24. A leg reading the first regime's offsets on
 * a v24 record gets lat=0.0 and a ~1e185 lon, which the validity gate rejects --
 * so it emits ZERO fixes on the reference modem where 16 are there, and "no
 * fixes" is indistinguishable from "no sky view". That is a silent regression,
 * which is why the regimes are pinned here.
 *
 * v24 and mdm9600 both matter for a second reason: `plain_v2_291` and
 * `mdm9600_797` share version byte 2, so a gate keyed on the version alone
 * routes one of them into the other's offsets.
 *
 * Expected values generated from the diagspec 0x1476 fixture builder
 * (enrichment/py/diag_0x1476_fixture.py::build_all_regimes), not hand-
 * transcribed. Coordinates are fabricated, not real locations.
 */

/* Store an IEEE-754 double / float little-endian at `off`. memcpy, not a cast:
 * a *(double*)(buf+off) store is an alignment + strict-aliasing violation, and
 * these offsets (49, 57, 65) are deliberately unaligned. */
static void put_f64(uint8_t *buf, size_t off, double v) { memcpy(buf + off, &v, 8); }
static void put_f32(uint8_t *buf, size_t off, float v) { memcpy(buf + off, &v, 4); }
static void put_u8(uint8_t *buf, size_t off, uint8_t v) { buf[off] = v; }

/* One GNSS expectation: the (decision, coordinates) tuple. `valid` is IN the
 * tuple because the reject decision is half the contract and the more dangerous
 * half -- a wrong-regime leg fails by emitting nothing, not by emitting a wrong
 * number, so a coordinates-only compare cannot see it. */
typedef struct {
    const char *name;
    uint8_t version;
    size_t size;
    size_t lat_off, lon_off, alt_off;
    double lat_rad, lon_rad;
    float alt_m;
    bool want_valid;
    double want_lat_deg, want_lon_deg, want_alt_m;
    /* The gps_week to plant (0 == a valid time solution) and the decline
     * reason the tap must attribute. Zero-filled fields mean "valid time, and
     * DIAG_NATIVE_GPS_DECLINE_NONE" -- correct for every want_valid case. */
    uint16_t gps_week;
    diag_native_gps_decline_t want_reason;
} gnss_case_t;

/* Offset of the u16le gps_week for a given (version, size), mirroring the
 * generated diag_0x1476_t::fix_gps_week() regime resolution exactly (mdm9600
 * 19, v13+ 32, else 23). The test plants gps_week itself so a NO_TIME case is a
 * real seed-position payload, not a mocked reason. */
static size_t gps_week_offset(uint8_t version, size_t size) {
    if (version == 2 && size == 797) return 19;          /* mdm9600 gpsOne */
    if (version >= 13 && size >= 407) return 32;         /* v13/v24 (SDX55+) */
    return 23;                                           /* plain _POS_FMT */
}

/* pi as the exact IEEE-754 double (M_PI), so the placeholder cases below land on
 * exactly the expected coordinates. */
#define GNSS_PI 3.141592653589793

static const gnss_case_t kGnssCases[] = {
    /* plain `_POS_FMT` -- the regime the .ksy's seq models. */
    {"plain_v7",     7,  291, 40, 48, 56,  0.5, -1.0,  100.0f, true,
      28.64788975654116, -57.29577951308232, 100.0},
    {"plain_v2_291", 2,  291, 40, 48, 56,  0.75, -1.25, 1424.5f, true,
      42.97183463481174, -71.6197243913529, 1424.5},
    /* v24 = the reference modem (RM520N-GL / SDX62) -- 9 bytes LATER. */
    {"v24_sdx62",   24, 1575, 49, 57, 65,  0.75, -1.25, 1424.5f, true,
      42.97183463481174, -71.6197243913529, 1424.5},
    /* v13 = SDX55: same header offsets, different version AND size, so a leg
     * that hardcoded one of the two passes on the other. */
    {"v13_sdx55",   13, 2477, 49, 57, 65, -0.5, 2.0,   50.25f, true,
      -28.64788975654116, 114.59155902616465, 50.25},
    /* v30 = SDX72: the v24 layout, 1245 + 30*N bytes. The version allowlist
     * once refused it, so every fix from such a modem was dropped. 1245 is the
     * N = 0 edge, 1305 has two satellite rows. */
    {"v30_sdx72",   30, 1245, 49, 57, 65,  0.5, -1.0,  100.0f, true,
      28.64788975654116, -57.29577951308232, 100.0},
    {"v30_sdx72_2sv", 30, 1305, 49, 57, 65, -0.5, 2.0, 50.25f, true,
      -28.64788975654116, 114.59155902616465, 50.25},
    /* ...and its size rule: off the 30-byte satellite stride is not v30. */
    {"reject_v30_stride", 30, 1250, 49, 57, 65, 0.5, -1.0, 100.0f, false,
      0, 0, 0, 0, DIAG_NATIVE_GPS_DECLINE_UNPARSEABLE},
    /* mdm9600: the only regime that reads EARLIER than the seq (no fake_align). */
    {"mdm9600_797",  2,  797, 36, 44, 52,  0.5, -1.0,  1418.0f, true,
      28.64788975654116, -57.29577951308232, 1418.0,
      /* A real week: the mdm9600 layout refuses week 0 (its structural
       * guard), and this leg declines such a record UNPARSEABLE. */
      1397, DIAG_NATIVE_GPS_DECLINE_NONE},
    /* ...and that guard, pinned: the same record at week 0 is refused, not a
     * fix. */
    {"reject_mdm9600_week0", 2, 797, 36, 44, 52, 0.5, -1.0, 1418.0f, false,
      0, 0, 0, 0, DIAG_NATIVE_GPS_DECLINE_UNPARSEABLE},
    /* Vendor "no fix" placeholders -- must be REJECTED, or Kismet geo-tags every
     * cell in the run at a fabricated coordinate: Qualcomm's Nevada default
     * (38, -117) and the Telit no-antenna sentinel (5.5, 6.6). Each reject also
     * pins WHICH gate refused, so a leg that rejects for the wrong reason (and
     * thus mis-counts the tap's opposite-findings split) is caught. */
    {"reject_nevada_v24", 24, 1575, 49, 57, 65,
      38.0 * GNSS_PI / 180.0, -117.0 * GNSS_PI / 180.0, 1000.0f, false, 0, 0, 0,
      0, DIAG_NATIVE_GPS_DECLINE_PLACEHOLDER},
    {"reject_telit_plain", 7, 291, 40, 48, 56,
      5.5 * GNSS_PI / 180.0, 6.6 * GNSS_PI / 180.0, 0.0f, false, 0, 0, 0,
      0, DIAG_NATIVE_GPS_DECLINE_PLACEHOLDER},
    /* (0,0): the generic "value unavailable" sentinel. It fails the coordinate
     * magnitude gate (|0| is not > 1) BEFORE the placeholder gate, so its reason
     * is NO_POSITION, matching gps_gate_verdict's ordering -- not PLACEHOLDER,
     * even though is_placeholder_position would also catch it. */
    {"reject_zero_v24", 24, 1575, 49, 57, 65, 0.0, 0.0, 0.0f, false, 0, 0, 0,
      0, DIAG_NATIVE_GPS_DECLINE_NO_POSITION},
    /* Seed position: plausible degrees but gps_week==0xFFFF, so ONLY the
     * time-solution gate can reject it. The coordinate gates pass -- that is the
     * whole point -- so this is the case a single decline counter would fold in
     * with benign no-sky-view, 215 km apart. Same coords as v24_sdx62. */
    {"reject_seedpos_v24_notime", 24, 1575, 49, 57, 65, 0.75, -1.25, 1424.5f,
      false, 0, 0, 0, 0xFFFF, DIAG_NATIVE_GPS_DECLINE_NO_TIME},
};

/* Exact compare, no epsilon. Both sides evaluate (rad * 180.0) / pi in that
 * order, so the last ulp agrees; a tolerance would be wide enough to hide the
 * off-by-9-bytes read these cases exist to catch. */
static bool check_gnss(const gnss_case_t *c) {
    uint8_t *buf = (uint8_t *) calloc(1, c->size);
    if (buf == NULL) { printf("  FAIL %s: calloc\n", c->name); return false; }
    put_u8(buf, 0, c->version);
    put_f64(buf, c->lat_off, c->lat_rad);
    put_f64(buf, c->lon_off, c->lon_rad);
    put_f32(buf, c->alt_off, c->alt_m);
    /* Plant gps_week at its regime offset (0 by default == valid time). */
    { size_t wo = gps_week_offset(c->version, c->size);
      buf[wo] = (uint8_t)(c->gps_week & 0xFF);
      buf[wo + 1] = (uint8_t)((c->gps_week >> 8) & 0xFF); }

    diag_native_gps_fix_t fix;
    /* NULL tracker: the per-record verdict, no staleness reference. */
    int rc = diag_native_decode_gps_fix(NULL, 0x1476, buf, c->size, &fix);
    free(buf);

    bool ok = true;
    if (rc < 0) {
        printf("  FAIL %s: 0x1476 reported no native GNSS leg (rc=%d)\n", c->name, rc);
        return false;
    }
    if (fix.valid != c->want_valid || rc != (c->want_valid ? 1 : 0)) {
        printf("  FAIL %s: valid=%d rc=%d, want valid=%d\n",
               c->name, (int) fix.valid, rc, (int) c->want_valid);
        return false;
    }
    /* The decline reason must be the exact gate that refused (and
     * DIAG_NATIVE_GPS_DECLINE_NONE on an accepted fix). This is what keeps the
     * tap's opposite findings -- benign no_position vs a 215 km seed position --
     * from collapsing back into one number. */
    if (fix.decline_reason != c->want_reason) {
        printf("  FAIL %s: decline_reason=%d, want %d\n",
               c->name, (int) fix.decline_reason, (int) c->want_reason);
        ok = false;
    }
    if (c->want_valid) {
        if (fix.lat_deg != c->want_lat_deg || fix.lon_deg != c->want_lon_deg ||
                fix.alt_m != c->want_alt_m) {
            printf("  FAIL %s: got %.17g,%.17g alt=%.17g want %.17g,%.17g alt=%.17g\n",
                   c->name, fix.lat_deg, fix.lon_deg, fix.alt_m,
                   c->want_lat_deg, c->want_lon_deg, c->want_alt_m);
            ok = false;
        }
    }
    if (ok)
        printf("  ok   %s (v%u, %zuB, lat@%zu)\n", c->name, c->version, c->size, c->lat_off);
    return ok;
}

/* The GNSS routing contract, and the reason it is separate from the cell one:
 * the two entry points must DISAGREE about which codes they own. 0x1476 has no
 * cell leg and 0xB192 has no GNSS leg; if either surface claimed the other's
 * codes, the caller would route a record into a decoder that reads it as a
 * different structure entirely. 0x14D8 must be claimed by NEITHER -- see
 * diag_native_decode.h for why there is deliberately no leg for it. */
static bool check_gnss_routing_contract(void) {
    bool ok = true;
    diag_native_gps_fix_t fix;
    uint8_t dummy[64];
    memset(dummy, 0, sizeof(dummy));

    if (!diag_native_has_gps_leg(0x1476)) {
        printf("  FAIL routing: 0x1476 should have a GNSS leg\n"); ok = false;
    }
    if (diag_native_has_gps_leg(0x14D8)) {
        printf("  FAIL routing: 0x14D8 must NOT have a GNSS leg -- it is the\n"
               "       thermal log and carries no position\n");
        ok = false;
    }
    if (diag_native_has_gps_leg(0xB192) || diag_native_has_leg(0x1476)) {
        printf("  FAIL routing: the cell and GNSS surfaces overlap\n"); ok = false;
    }
    /* A no-leg code returns -1 ("no leg"), never 0 ("leg ran, no fix"). */
    if (diag_native_decode_gps_fix(NULL, 0x14D8, dummy, sizeof(dummy), &fix) != -1) {
        printf("  FAIL routing: 0x14D8 gps decode should return -1\n"); ok = false;
    }
    /* ...and -1 still leaves out_fix fully written, so a caller that ignores the
     * return value reads "no fix", not stack garbage. */
    if (fix.valid) {
        printf("  FAIL routing: out_fix not cleared on the no-leg path\n"); ok = false;
    }
    /* A payload far too short for any regime declines, it does not crash: a
     * malformed record is a no-fix, in the UNPARSEABLE bucket. */
    if (diag_native_decode_gps_fix(NULL, 0x1476, dummy, 4, &fix) != 0 || fix.valid ||
            fix.decline_reason != DIAG_NATIVE_GPS_DECLINE_UNPARSEABLE) {
        printf("  FAIL routing: a 4-byte 0x1476 should decline UNPARSEABLE, not fix "
               "(valid=%d reason=%d)\n", (int) fix.valid, (int) fix.decline_reason);
        ok = false;
    }
    if (ok)
        printf("  ok   gnss routing contract (-1 no-leg vs 0 declined; 0x14D8 unclaimed)\n");
    return ok;
}

/* Which declines the census gates rather than counts silent: the engine-on,
 * no-current-fix ones, including a frozen re-serve of the last fix. */
static bool check_gnss_decline_gated(void) {
    static const struct { diag_native_gps_decline_t r; int gated; } k[] = {
        {DIAG_NATIVE_GPS_DECLINE_NONE, 0},
        {DIAG_NATIVE_GPS_DECLINE_UNPARSEABLE, 0},
        {DIAG_NATIVE_GPS_DECLINE_NO_POSITION, 1},
        {DIAG_NATIVE_GPS_DECLINE_PLACEHOLDER, 1},
        {DIAG_NATIVE_GPS_DECLINE_NO_TIME, 0},
        {DIAG_NATIVE_GPS_DECLINE_STALE, 0},
        {DIAG_NATIVE_GPS_DECLINE_ALTITUDE, 0},
        {DIAG_NATIVE_GPS_DECLINE_JUMP, 0},
        {DIAG_NATIVE_GPS_DECLINE_FROZEN, 1},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        if (diag_native_gps_decline_gated(k[i].r) != k[i].gated) {
            printf("  FAIL decline gated: reason %d gated=%d, want %d\n",
                   (int) k[i].r, diag_native_gps_decline_gated(k[i].r), k[i].gated);
            ok = false;
        }
    }
    if (ok)
        printf("  ok   gnss census gating (no_position, placeholder, frozen)\n");
    return ok;
}

/* The GNSS freshness tracker contract.
 *
 * The staleness gate is the one GNSS gate the per-record cases above cannot
 * reach: it judges a fix against the newest GNSS clock the STREAM carried
 * before it. What is pinned HERE is the C ABI around the leg's FreshnessTracker
 * -- that the handle actually reaches the leg, that NULL is inert, that reset
 * forgets, and the decline names.
 *
 * The stream is the measured RM500Q-AE shape: a v13 record re-served 13.68 h
 * after it was live, at the same coordinates, between live ones. */
static void put_u16(uint8_t *b, size_t off, uint16_t v) {
    b[off] = (uint8_t)(v & 0xFF); b[off + 1] = (uint8_t)(v >> 8);
}
static void put_u32(uint8_t *b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; i++) b[off + i] = (uint8_t)(v >> (8 * i));
}

/* A v13 (SDX55, 2477 B) record at a plausible fictional position, week 2430. */
static uint8_t *v13_record(uint32_t tow_ms) {
    uint8_t *b = (uint8_t *) calloc(1, 2477);
    if (b == NULL) return NULL;
    put_u8(b, 0, 13);
    put_u16(b, 32, 2430);          /* fix_gps_week, v13 base 32 */
    put_u32(b, 34, tow_ms);        /* fix_gps_tow_ms, base + 2  */
    put_f64(b, 49, 0.75);
    put_f64(b, 57, -1.25);
    put_f32(b, 65, 1424.5f);
    return b;
}

static int judge(diag_native_gnss_tracker_t *t, uint32_t tow_ms,
                 diag_native_gps_fix_t *fix) {
    uint8_t *b = v13_record(tow_ms);
    if (b == NULL) return -2;
    int rc = diag_native_decode_gps_fix(t, 0x1476, b, 2477, fix);
    free(b);
    return rc;
}

static bool check_gnss_tracker_contract(void) {
    bool ok = true;
    const uint32_t live = 90600000u, stale = 90600000u - 49246000u;  /* 13.68 h */
    diag_native_gps_fix_t fix;

    if (diag_native_gnss_default_max_fix_age_ms() != 60000) {
        printf("  FAIL tracker: default bound %lld ms, want 60000\n",
               (long long) diag_native_gnss_default_max_fix_age_ms());
        ok = false;
    }
    diag_native_gnss_tracker_t *t =
        diag_native_gnss_tracker_new(diag_native_gnss_default_max_fix_age_ms());
    if (t == NULL) {
        printf("  FAIL tracker: _new returned NULL\n");
        return false;
    }
    /* live seeds the reference (the warm-up hole: counted, accepted)... */
    if (judge(t, live, &fix) != 1 || !fix.valid ||
            diag_native_gnss_tracker_unjudged(t) != 1) {
        printf("  FAIL tracker: the seeding live fix must be accepted and counted "
               "unjudged (valid=%d unjudged=%llu)\n", (int) fix.valid,
               (unsigned long long) diag_native_gnss_tracker_unjudged(t));
        ok = false;
    }
    /* ...so the re-served copy is refused, under its OWN reason... */
    if (judge(t, stale, &fix) != 0 || fix.valid ||
            fix.decline_reason != DIAG_NATIVE_GPS_DECLINE_STALE) {
        printf("  FAIL tracker: a 13.68 h old re-served fix must decline STALE "
               "(valid=%d reason=%d)\n", (int) fix.valid, (int) fix.decline_reason);
        ok = false;
    }
    /* ...while the next live one is kept, and the hole stays one record wide. */
    if (judge(t, live + 1000u, &fix) != 1 || !fix.valid ||
            diag_native_gnss_tracker_unjudged(t) != 1) {
        printf("  FAIL tracker: a live fix after the stale one must be accepted\n");
        ok = false;
    }
    /* NULL is inert: the same stale record, per record, is a fix. That is the
     * gap -- and why a capture source must pass its tracker. */
    if (judge(NULL, stale, &fix) != 1 || !fix.valid) {
        printf("  FAIL tracker: a NULL tracker must leave staleness inert\n");
        ok = false;
    }
    /* reset forgets: the stale record seeds a fresh reference and slips. */
    diag_native_gnss_tracker_reset(t);
    if (diag_native_gnss_tracker_unjudged(t) != 0 ||
            judge(t, stale, &fix) != 1 || !fix.valid ||
            diag_native_gnss_tracker_unjudged(t) != 1) {
        printf("  FAIL tracker: reset must forget the reference and the count\n");
        ok = false;
    }
    diag_native_gnss_tracker_free(t);
    diag_native_gnss_tracker_free(NULL);   /* a no-op, like the sib1 map */
    if (diag_native_gnss_tracker_unjudged(NULL) != 0) {
        printf("  FAIL tracker: unjudged(NULL) must be 0\n");
        ok = false;
    }

    /* The decline names, verbatim. */
    static const struct { diag_native_gps_decline_t r; const char *want; } kNames[] = {
        {DIAG_NATIVE_GPS_DECLINE_UNPARSEABLE, "unparseable"},
        {DIAG_NATIVE_GPS_DECLINE_NO_POSITION, "no_position"},
        {DIAG_NATIVE_GPS_DECLINE_PLACEHOLDER, "placeholder_position"},
        {DIAG_NATIVE_GPS_DECLINE_NO_TIME, "no_time_solution"},
        {DIAG_NATIVE_GPS_DECLINE_STALE, "stale_fix"},
        {DIAG_NATIVE_GPS_DECLINE_ALTITUDE, "implausible_altitude"},
        {DIAG_NATIVE_GPS_DECLINE_JUMP, "implausible_jump"},
    };
    for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
        const char *got = diag_native_gps_decline_name(kNames[i].r);
        if (got == NULL || strcmp(got, kNames[i].want) != 0) {
            printf("  FAIL tracker: decline %d named %s, want %s\n", (int) kNames[i].r,
                   got ? got : "(null)", kNames[i].want);
            ok = false;
        }
    }
    if (diag_native_gps_decline_name(DIAG_NATIVE_GPS_DECLINE_NONE) != NULL) {
        printf("  FAIL tracker: DECLINE_NONE must have no name\n");
        ok = false;
    }
    if (ok)
        printf("  ok   gnss freshness tracker (stale refused, NULL inert, reset, names)\n");
    return ok;
}

/* The frozen-clock contract: a receiver with GPS time and no current fix
 * re-serves its last known position on ONE frozen clock. With no live fix in
 * the stream the stale arm has no newer clock to compare with, so only the run
 * itself can refuse it -- by its record count, or by how long it lasted in the
 * record's own DIAG time.
 *
 * The fixture is its own, at round synthetic degrees (10, 20), not v13_record's
 * position: same v13 layout and offsets. log_time is the raw LOG_F ts64 (Q16,
 * 1.25 ms units), so one second is 800 << 16 ticks. */
#define FZ_SEC ((uint64_t) 800 << 16)
#define FZ_T0 ((uint64_t) 1000000 << 16)

static uint8_t *frozen_fixture(uint16_t week, uint32_t tow_ms) {
    uint8_t *b = (uint8_t *) calloc(1, 2477);
    if (b == NULL) return NULL;
    put_u8(b, 0, 13);
    put_u16(b, 32, week);                     /* fix_gps_week, v13 base 32 */
    put_u32(b, 34, tow_ms);                   /* fix_gps_tow_ms, base + 2  */
    put_f64(b, 49, 10.0 * 3.14159265358979323846 / 180.0);
    put_f64(b, 57, 20.0 * 3.14159265358979323846 / 180.0);
    put_f32(b, 65, 100.0f);
    return b;
}

/* One record into the tracker; returns the decline (NONE = accepted), or -1 on
 * an allocation / contract failure. */
static int fz(diag_native_gnss_tracker_t *t, uint16_t week, uint32_t tow_ms,
              uint64_t log_time) {
    diag_native_gps_fix_t fix;
    uint8_t *b = frozen_fixture(week, tow_ms);
    if (b == NULL) return -1;
    int rc = diag_native_decode_gps_fix_at(t, 0x1476, log_time, b, 2477, &fix);
    free(b);
    if (rc < 0) return -1;
    if ((rc == 1) != fix.valid) return -1;
    return (int) fix.decline_reason;
}

static bool fz_expect(const char *what, int got, int want) {
    if (got == want) return true;
    printf("  FAIL frozen: %s: decline %d, want %d\n", what, got, want);
    return false;
}

static bool check_gnss_frozen_clock(void) {
    bool ok = true;
    const int NONE = DIAG_NATIVE_GPS_DECLINE_NONE;
    const int FROZEN = DIAG_NATIVE_GPS_DECLINE_FROZEN;
    const uint32_t tow = 40000000u;
    diag_native_gnss_tracker_t *t =
        diag_native_gnss_tracker_new(diag_native_gnss_default_max_fix_age_ms());
    if (t == NULL) {
        printf("  FAIL frozen: _new returned NULL\n");
        return false;
    }

    /* Count arm, untimed (log_time 0): copies 1..7 pass, the 8th is frozen. */
    for (int i = 1; i <= 7; i++)
        ok &= fz_expect("untimed copy 1..7 of one clock", fz(t, 2430, tow, 0), NONE);
    ok &= fz_expect("untimed 8th copy of one clock", fz(t, 2430, tow, 0), FROZEN);
    ok &= fz_expect("untimed 9th copy stays frozen", fz(t, 2430, tow, 0), FROZEN);
    /* A new clock starts a new run. */
    ok &= fz_expect("a new clock after a frozen run", fz(t, 2430, tow + 1000u, 0), NONE);

    /* A live run of 7 (sub-second burst / two engines' pair repeats) survives. */
    diag_native_gnss_tracker_reset(t);
    for (int i = 0; i < 7; i++)
        ok &= fz_expect("7 copies inside 0.7 s",
                        fz(t, 2430, tow, FZ_T0 + (uint64_t) i * (FZ_SEC / 10)), NONE);

    /* A clockless record (week 0xFFFF) neither extends nor breaks a run. */
    diag_native_gnss_tracker_reset(t);
    for (int i = 0; i < 4; i++)
        ok &= fz_expect("4 copies before a clockless record", fz(t, 2430, tow, 0), NONE);
    ok &= fz_expect("the clockless record", fz(t, 0xFFFF, tow, 0),
                    DIAG_NATIVE_GPS_DECLINE_NO_TIME);
    for (int i = 0; i < 3; i++)
        ok &= fz_expect("copies 5..7 after it", fz(t, 2430, tow, 0), NONE);
    ok &= fz_expect("copy 8 spans the clockless record", fz(t, 2430, tow, 0), FROZEN);

    /* Span arm: three copies, the third > 3 s after the first, is frozen. */
    diag_native_gnss_tracker_reset(t);
    ok &= fz_expect("span: first copy", fz(t, 2430, tow, FZ_T0), NONE);
    ok &= fz_expect("span: copy at +2.5 s", fz(t, 2430, tow, FZ_T0 + FZ_SEC * 5 / 2), NONE);
    ok &= fz_expect("span: copy at +3.5 s", fz(t, 2430, tow, FZ_T0 + FZ_SEC * 7 / 2), FROZEN);

    /* Exactly the bound is not over it; one tick more is. */
    diag_native_gnss_tracker_reset(t);
    ok &= fz_expect("bound: first copy", fz(t, 2430, tow, FZ_T0), NONE);
    ok &= fz_expect("bound: copy at exactly +3 s", fz(t, 2430, tow, FZ_T0 + 3 * FZ_SEC), NONE);
    ok &= fz_expect("bound: copy one tick past +3 s",
                    fz(t, 2430, tow, FZ_T0 + 3 * FZ_SEC + 1), FROZEN);

    /* A log_time BEHIND the run's start restarts the span there, so a counter
     * reset never reads as frozen. */
    diag_native_gnss_tracker_reset(t);
    ok &= fz_expect("reset: first copy", fz(t, 2430, tow, FZ_T0), NONE);
    ok &= fz_expect("reset: copy at +2.9 s", fz(t, 2430, tow, FZ_T0 + FZ_SEC * 29 / 10), NONE);
    ok &= fz_expect("reset: copy 100 s BEHIND the start",
                    fz(t, 2430, tow, FZ_T0 - 100 * FZ_SEC), NONE);
    ok &= fz_expect("reset: copy 2.9 s after the restart",
                    fz(t, 2430, tow, FZ_T0 - 100 * FZ_SEC + FZ_SEC * 29 / 10), NONE);

    /* log_time 0 is "no timestamp": a long-lived run of 3 with no stamps passes. */
    diag_native_gnss_tracker_reset(t);
    for (int i = 0; i < 3; i++)
        ok &= fz_expect("untimed run of 3", fz(t, 2430, tow, 0), NONE);

    /* ...and an untimed record INSIDE a timed run neither starts nor moves its
     * span: timed, untimed, timed +1 s is a 1 s run, not one from tick 0. */
    diag_native_gnss_tracker_reset(t);
    ok &= fz_expect("mixed: timed copy", fz(t, 2430, tow, FZ_T0), NONE);
    ok &= fz_expect("mixed: untimed copy", fz(t, 2430, tow, 0), NONE);
    ok &= fz_expect("mixed: timed copy +1 s", fz(t, 2430, tow, FZ_T0 + FZ_SEC), NONE);

    /* A new clock forgets the old run's start. */
    diag_native_gnss_tracker_reset(t);
    ok &= fz_expect("new clock: first", fz(t, 2430, tow, FZ_T0), NONE);
    ok &= fz_expect("new clock: second clock +5 s later",
                    fz(t, 2430, tow + 5000u, FZ_T0 + 5 * FZ_SEC), NONE);
    ok &= fz_expect("new clock: its copy +1 s later",
                    fz(t, 2430, tow + 5000u, FZ_T0 + 6 * FZ_SEC), NONE);

    /* reset forgets the run: 7 copies, reset, 7 more all pass. */
    diag_native_gnss_tracker_reset(t);
    for (int i = 0; i < 7; i++) (void) fz(t, 2430, tow, 0);
    diag_native_gnss_tracker_reset(t);
    for (int i = 0; i < 7; i++)
        ok &= fz_expect("7 copies after a reset", fz(t, 2430, tow, 0), NONE);

    /* The legacy entry point is log_time 0: the count arm still works there. */
    diag_native_gnss_tracker_reset(t);
    {
        diag_native_gps_fix_t fix;
        int last = -1;
        for (int i = 0; i < 8; i++) {
            uint8_t *b = frozen_fixture(2430, tow);
            if (b == NULL) { ok = false; break; }
            (void) diag_native_decode_gps_fix(t, 0x1476, b, 2477, &fix);
            free(b);
            last = (int) fix.decline_reason;
        }
        ok &= fz_expect("legacy entry point, 8th copy", last, FROZEN);
    }
    diag_native_gnss_tracker_free(t);

    const char *name = diag_native_gps_decline_name(DIAG_NATIVE_GPS_DECLINE_FROZEN);
    if (name == NULL || strcmp(name, "frozen_clock") != 0) {
        printf("  FAIL frozen: FROZEN named %s, want frozen_clock\n", name ? name : "(null)");
        ok = false;
    }
    if (ok)
        printf("  ok   gnss frozen clock (count arm 8, span arm > 3 s, bound, reset, "
               "clockless, untimed, name)\n");
    return ok;
}

/* The capture source's tap, replayed from wire bytes (#8413). Three copies of
 * one GNSS clock go out as HDLC LOG_F frames, through diag_logstream, into
 * diag_native_decode_gps_record() -- the call native_tap_cb makes with each
 * record. Three is below the count arm's 8, so only the span arm can refuse
 * the third copy, and only if the frame's ts64 survives every hand-off. The
 * same stream stamped 0 is the control: nothing is refused. Fed in 1000-byte
 * reads, so frames straddle feeds as they do on a live port. */
#define TAP_MAX 8

typedef struct {
    diag_native_gnss_tracker_t *t;
    int n;
    int reason[TAP_MAX];
    uint64_t ts[TAP_MAX];
} tap_replay_t;

static void tap_replay_cb(const diag_log_record_t *rec, void *user) {
    tap_replay_t *r = (tap_replay_t *) user;
    diag_native_gps_fix_t fix;
    if (r->n >= TAP_MAX)
        return;
    int rc = diag_native_decode_gps_record(r->t, rec, &fix);
    r->ts[r->n] = rec->ts64;
    r->reason[r->n++] = rc < 0 ? -1 : (int) fix.decline_reason;
}

/* One 0x1476 LOG_F frame on the wire, payload frozen_fixture(), stamped `ts`:
 * escape(body || crc16_le(body)) || 0x7E. Framed here rather than with
 * diag_hdlc_build(), which is the command builder and caps a body at 1 KiB. */
static size_t tap_frame(uint64_t ts, uint8_t *wire, size_t cap) {
    const size_t plen = 2477, total = 16 + plen;
    uint8_t *payload = frozen_fixture(2430, 40000000u);
    uint8_t *body = (uint8_t *) calloc(1, total + 2);
    size_t n = 0;
    if (payload != NULL && body != NULL && cap >= 2 * (total + 2) + 1) {
        body[0] = 0x10;                                   /* LOG_F */
        put_u16(body, 2, (uint16_t) (total - 4));         /* outer_len */
        put_u16(body, 4, (uint16_t) (total - 4));         /* inner_len */
        put_u16(body, 6, 0x1476);
        for (int i = 0; i < 8; i++)
            body[8 + i] = (uint8_t) (ts >> (8 * i));
        memcpy(body + 16, payload, plen);
        put_u16(body, total, diag_hdlc_crc16(body, total));
        for (size_t i = 0; i < total + 2; i++) {
            if (body[i] == 0x7E || body[i] == 0x7D) {
                wire[n++] = 0x7D;
                wire[n++] = (uint8_t) (body[i] ^ 0x20);
            } else {
                wire[n++] = body[i];
            }
        }
        wire[n++] = 0x7E;
    }
    free(payload);
    free(body);
    return n;
}

static bool tap_replay(const char *what, const uint64_t *ts, int n,
                       tap_replay_t *r) {
    static diag_logstream_t s;            /* 64 KiB of buffers: not on the stack */
    const size_t cap = 8192;
    uint8_t *wire = (uint8_t *) malloc(cap * (size_t) n);
    size_t len = 0;
    if (wire == NULL)
        return false;
    for (int i = 0; i < n; i++) {
        size_t w = tap_frame(ts[i], wire + len, cap);
        if (w == 0) {
            printf("  FAIL tap replay: %s: frame %d did not build\n", what, i);
            free(wire);
            return false;
        }
        len += w;
    }
    diag_logstream_init(&s);
    for (size_t off = 0; off < len; off += 1000)
        diag_logstream_feed(&s, wire + off, len - off < 1000 ? len - off : 1000,
                            tap_replay_cb, r);
    diag_logstream_flush(&s, tap_replay_cb, r);
    free(wire);
    if (r->n != n) {
        printf("  FAIL tap replay: %s: %d records reached the tap, want %d\n",
               what, r->n, n);
        return false;
    }
    return true;
}

static bool check_gnss_tap_replay(void) {
    bool ok = true;
    const int NONE = DIAG_NATIVE_GPS_DECLINE_NONE;
    const int FROZEN = DIAG_NATIVE_GPS_DECLINE_FROZEN;
    const uint64_t timed[3] = {FZ_T0, FZ_T0 + FZ_SEC * 5 / 2, FZ_T0 + FZ_SEC * 7 / 2};
    const uint64_t untimed[3] = {0, 0, 0};
    tap_replay_t r;

    memset(&r, 0, sizeof(r));
    r.t = diag_native_gnss_tracker_new(diag_native_gnss_default_max_fix_age_ms());
    if (r.t == NULL || !tap_replay("timed", timed, 3, &r)) {
        diag_native_gnss_tracker_free(r.t);
        return false;
    }
    for (int i = 0; i < 3; i++)
        if (r.ts[i] != timed[i]) {
            printf("  FAIL tap replay: record %d reached the tap with ts64 %llu, "
                   "want %llu\n", i, (unsigned long long) r.ts[i],
                   (unsigned long long) timed[i]);
            ok = false;
        }
    ok &= fz_expect("tap replay: first copy", r.reason[0], NONE);
    ok &= fz_expect("tap replay: copy at +2.5 s", r.reason[1], NONE);
    ok &= fz_expect("tap replay: copy at +3.5 s (span arm)", r.reason[2], FROZEN);
    diag_native_gnss_tracker_free(r.t);

    memset(&r, 0, sizeof(r));
    r.t = diag_native_gnss_tracker_new(diag_native_gnss_default_max_fix_age_ms());
    if (r.t == NULL || !tap_replay("untimed", untimed, 3, &r)) {
        diag_native_gnss_tracker_free(r.t);
        return false;
    }
    for (int i = 0; i < 3; i++)
        ok &= fz_expect("tap replay control: untimed copy", r.reason[i], NONE);
    diag_native_gnss_tracker_free(r.t);

    diag_native_gps_fix_t fix;
    fix.decline_reason = DIAG_NATIVE_GPS_DECLINE_STALE;
    if (diag_native_decode_gps_record(NULL, NULL, &fix) != -1 ||
            fix.decline_reason != DIAG_NATIVE_GPS_DECLINE_STALE) {
        printf("  FAIL tap replay: a NULL record must return -1, out_fix untouched\n");
        ok = false;
    }
    if (ok)
        printf("  ok   gnss tap replay (wire -> logstream -> gps_record: span arm "
               "from the frame's ts64, untimed control, NULL)\n");
    return ok;
}

/* The cross-record SIB1 map contract.
 *
 * WHY THIS IS HERE AND NOT IN A REPLAY TEST. Changing diag_native_sib1_learn
 * from first-write-wins to LAST-write-wins leaves a replay green: in the replay
 * fixtures no (pci, earfcn) key is ever seen carrying two DIFFERENT SIB1
 * identities, so the two policies are observationally identical there. An
 * end-to-end replay simply cannot distinguish them.
 *
 * The return value can. First-write-wins means a repeated key is a NO-OP,
 * which diag_native_sib1_learn reports as 0 ("ran, inserted nothing"). Last-write-wins overwrites and reports 1. So feeding the
 * SAME record twice separates the policies with no second identity needed --
 * which is what makes this checkable at all without a synthetic capture. */
static bool check_sib1_map_contract(void) {
    bool ok = true;
    uint8_t dummy[64];
    memset(dummy, 0, sizeof(dummy));

    /* The identity-source set is NOT the cell-leg set. 0xB0C0 and 0xB821 are in
     * both: 0xB821 seeds the map (SIB1 identity, MIB scs) for every record, and
     * emits a cell observation only for a UL-DCCH MeasurementReport. Routing identity learning on
     * diag_native_has_leg() alone would still be wrong for any identity-only
     * code, which is why the two predicates stay separate. */
    if (!diag_native_is_identity_source(0xB0C0) ||
            !diag_native_is_identity_source(0xB821)) {
        printf("  FAIL sib1: 0xB0C0 and 0xB821 must both be identity sources\n");
        ok = false;
    }
    if (!diag_native_has_leg(0xB821)) {
        printf("  FAIL sib1: 0xB821 must have a cell-observation leg -- it emits an\n"
               "       NR serving row per MeasurementReport\n");
        ok = false;
    }
    if (diag_native_is_identity_source(0xB193) ||
            diag_native_is_identity_source(0x1476)) {
        printf("  FAIL sib1: a measurement/GNSS code claimed to be an identity source\n");
        ok = false;
    }

    diag_native_sib1_map_t *map = diag_native_sib1_map_new();
    if (map == NULL) {
        printf("  FAIL sib1: map allocation failed\n");
        return false;
    }

    if (diag_native_sib1_map_size(map) != 0) {
        printf("  FAIL sib1: a fresh map is not empty\n"); ok = false;
    }
    /* A non-identity code returns -1 ("not an identity source"), never 0 ("ran,
     * learned nothing") -- the same three-way contract the decode surfaces keep.
     * Collapsing them would make "this code cannot seed identity" indistinguishable
     * from "this record happened not to carry SIB1". */
    if (diag_native_sib1_learn(map, 0xB193, dummy, sizeof(dummy)) != -1) {
        printf("  FAIL sib1: learn() on a non-identity code should return -1\n");
        ok = false;
    }
    /* A real identity code with a garbage payload declines: 0, not -1. */
    if (diag_native_sib1_learn(map, 0xB0C0, dummy, sizeof(dummy)) != 0) {
        printf("  FAIL sib1: learn() on a garbage 0xB0C0 should return 0\n");
        ok = false;
    }
    if (diag_native_sib1_map_size(map) != 0) {
        printf("  FAIL sib1: a declined record still grew the map\n"); ok = false;
    }

    /* The real 0xB0C0 SIB1 record the check() cases above already pin. */
    uint8_t b0c0[1024];
    size_t b0c0_len = unhex(kHex_b0c0_ident_rm520ngl, b0c0, sizeof(b0c0));
    int first = diag_native_sib1_learn(map, 0xB0C0, b0c0, b0c0_len);
    int second = diag_native_sib1_learn(map, 0xB0C0, b0c0, b0c0_len);
    if (first != 1) {
        printf("  FAIL sib1: a SIB1-bearing 0xB0C0 did not insert a key (got %d)\n",
               first);
        ok = false;
    }
    if (second != 0) {
        printf("  FAIL sib1: FIRST-write-wins violated -- re-learning the same key\n"
               "       returned %d, expected 0. First-write-wins makes a repeat\n"
               "       a no-op; last-write-wins reports 1 and is what this\n"
               "       catches\n", second);
        ok = false;
    }
    if (diag_native_sib1_map_size(map) != 1) {
        printf("  FAIL sib1: map size %zu after learning one key twice\n",
               diag_native_sib1_map_size(map));
        ok = false;
    }

    /* Enrichment: a bare measurement on that key gains identity; one on an
     * unknown key does not; and an observation that ALREADY carries identity is
     * left alone (a 0xB0C0 identity row is never enriched). */
    diag_native_obs_t hit;
    memset(&hit, 0, sizeof(hit));
    diag_native_obs_t seed[8];
    int n = diag_native_decode(0xB0C0, b0c0, b0c0_len, seed, 8);
    if (n < 1) {
        printf("  FAIL sib1: could not re-decode the seed record\n");
        ok = false;
    } else {
        hit.pci = seed[0].pci;
        hit.earfcn = seed[0].earfcn;
        if (!diag_native_sib1_enrich(map, &hit)) {
            printf("  FAIL sib1: a measurement on a known (pci=%d, earfcn=%d) was\n"
                   "       not enriched\n", hit.pci, hit.earfcn);
            ok = false;
        } else if (!hit.has_identity || hit.cell_id != seed[0].cell_id ||
                   strcmp(hit.mcc, seed[0].mcc) != 0 ||
                   strcmp(hit.mnc, seed[0].mnc) != 0 || hit.tac != seed[0].tac) {
            printf("  FAIL sib1: enriched fields differ from the seed record\n");
            ok = false;
        }
        /* Re-enriching an already-identity-bearing observation must be a no-op --
         * only MEASUREMENT rows are enriched. */
        if (diag_native_sib1_enrich(map, &hit)) {
            printf("  FAIL sib1: enriched an observation that already had identity\n");
            ok = false;
        }
        diag_native_obs_t miss;
        memset(&miss, 0, sizeof(miss));
        miss.pci = seed[0].pci + 1;
        miss.earfcn = seed[0].earfcn;
        if (diag_native_sib1_enrich(map, &miss) || miss.has_identity) {
            printf("  FAIL sib1: enriched an UNKNOWN key -- identity would be\n"
                   "       fabricated for a cell no SIB1 ever described\n");
            ok = false;
        }
    }

    /* A NULL map must no-op, not crash: allocation failure is explicitly
     * non-fatal in capture_cell_diag.c (capture beats diagnostics). */
    diag_native_obs_t nullcase;
    memset(&nullcase, 0, sizeof(nullcase));
    if (diag_native_sib1_learn(NULL, 0xB0C0, b0c0, b0c0_len) != 0 ||
            diag_native_sib1_enrich(NULL, &nullcase) ||
            diag_native_sib1_map_size(NULL) != 0) {
        printf("  FAIL sib1: a NULL map is not a safe no-op\n");
        ok = false;
    }

    diag_native_sib1_map_free(map);
    diag_native_sib1_map_free(NULL);   /* must tolerate NULL, like free() */

    if (ok)
        printf("  ok   sib1 map contract (source set, -1 vs 0, first-write-wins,\n"
               "       enrich hit/miss/already-identity, NULL-safe)\n");
    return ok;
}

/* ---- LTE MeasurementReport neighbours --------------------------------------
 *
 * The one native output that depends on EARLIER records: a report's neighbours
 * are joined against the measConfig a previous RRCConnectionReconfiguration
 * set up, held in the sib1 map and updated by diag_native_sib1_learn(0xB0C0).
 * The diagspec join itself is pinned by diagspec's own tests; this pins the shim
 * around it -- that learn() feeds the state, that the rows come out flagged and
 * shaped for the renderer, and the -1 / 0 / NULL-map contract.
 *
 * Payloads: real tshark-pinned bodies (a Band 66 reconfiguration whose measId 1
 * carrier is signalled in carrierFreq-v9e0, and a measId 1 report of PCI 15)
 * framed in a v20 0xB0C0 header. A release is its first byte only (DL-DCCH c1 5):
 * the state machine reads nothing else of it. */
static const char *kHex_b0c0_v20_reconfig_b66_v9e0 =
    "140e00000a005014000000000700000000a10020105588c0057fffac90009c1023840568c0ce"
    "201d850440c0961c16d40318906b4a07c82f989f41bea47d8afb844affffb800014ca07c82f9"
    "89f41bea47d8afb8680030021280e11e000092281f20be627d06fa91f62bee1a000c00c4a13a"
    "b582002c82066940f905f313e837d48fb15f70d00060060052050b2e1082e004b7b01011625a"
    "1b8c08b0a105ca000020088021846410ca31a006800d1c0428809c40";
static const char *kHex_b0c0_v20_report_meas_id_1 =
    "140e00000a005014000000000900000000130008302514003da93042002148a93124a5a6c4f0";
/* Synthetic (diagspec's MeasurementReport fixture encoder): measId 1, a cgi-Info
 * neighbour PCI 17 (001/01, TAC 0x1234, CI 0x0ABCDE1) and a PCI-only PCI 18. */
static const char *kHex_b0c0_v20_report_cgi =
    "140e00000a005014000000000900000000130008103c50184500100855e6f0891a24e09348a0";
static const char *kHex_b0c0_v20_release =
    "140e00000a00501400000000070000000003002800" "00";

static bool check_lte_meas_neighbours(void) {
    bool ok = true;
    uint8_t rc[512], mr[128], rel[64], cgi[128];
    size_t rc_len = unhex(kHex_b0c0_v20_reconfig_b66_v9e0, rc, sizeof(rc));
    size_t mr_len = unhex(kHex_b0c0_v20_report_meas_id_1, mr, sizeof(mr));
    size_t rel_len = unhex(kHex_b0c0_v20_release, rel, sizeof(rel));
    size_t cgi_len = unhex(kHex_b0c0_v20_report_cgi, cgi, sizeof(cgi));
    diag_native_obs_t got[8];

    diag_native_sib1_map_t *map = diag_native_sib1_map_new();
    if (map == NULL) { printf("  FAIL meas: map allocation\n"); return false; }

    /* Not 0xB0C0: -1, the "not this entry point's code" answer. */
    if (diag_native_lte_meas_neighbours(map, 0xB193, mr, mr_len, got, 8) != -1) {
        printf("  FAIL meas: a non-0xB0C0 code should return -1\n"); ok = false;
    }
    /* Report before any reconfiguration: measId 1 is unmapped, the PCI-only
     * neighbour is omitted -- 0, never a guessed carrier. */
    if (diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 8) != 0) {
        printf("  FAIL meas: an unmapped report emitted a row\n"); ok = false;
    }
    /* learn() is what feeds the state: the reconfiguration carries no SIB1, so
     * it inserts no identity key (0) and must still configure measId 1. */
    if (diag_native_sib1_learn(map, 0xB0C0, rc, rc_len) != 0) {
        printf("  FAIL meas: a reconfiguration inserted a SIB1 key\n"); ok = false;
    }
    int n = diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 8);
    if (n != 1) {
        printf("  FAIL meas: mapped report gave %d row(s), want 1\n", n); ok = false;
    } else {
        const diag_native_obs_t *o = &got[0];
        if (!o->meas_neighbour || o->earfcn_absent || o->has_identity ||
                o->is_serving || o->log_code != 0xB0C0 || strcmp(o->rat, "LTE") != 0 ||
                o->pci != 15 || o->earfcn != 66600 ||
                !o->has_rsrp || o->rsrp != -99.0 || !o->has_rsrq || o->rsrq != -14.0) {
            printf("  FAIL meas: row fields (pci %d earfcn %d nb %d absent %d id %d)\n",
                   o->pci, o->earfcn, o->meas_neighbour, o->earfcn_absent,
                   o->has_identity);
            ok = false;
        }
        /* A PCI-only row carries no identity, so SIB1 enrichment may reach it
         * (miss here: the map holds no SIB1 for (15, 66600)). */
        if (diag_native_sib1_enrich(map, &got[0])) {
            printf("  FAIL meas: enrich hit on an empty SIB1 map\n"); ok = false;
        }
    }
    /* Capacity: max_obs 0 writes nothing. */
    if (diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 0) != 0) {
        printf("  FAIL meas: max_obs 0 should return 0\n"); ok = false;
    }
    /* A NULL map knows no carriers. */
    if (diag_native_lte_meas_neighbours(NULL, 0xB0C0, mr, mr_len, got, 8) != 0) {
        printf("  FAIL meas: a NULL map mapped a carrier\n"); ok = false;
    }
    /* ...but a cgi-Info neighbour keys on its own identity: with no carrier it
     * is still emitted, with NO earfcn and the report's own CGI (so enrich,
     * which skips rows that carry identity, can never overwrite it). The
     * PCI-only neighbour beside it is omitted. */
    n = diag_native_lte_meas_neighbours(NULL, 0xB0C0, cgi, cgi_len, got, 8);
    if (n != 1) {
        printf("  FAIL meas: unmapped CGI report gave %d row(s), want 1\n", n);
        ok = false;
    } else if (!got[0].meas_neighbour || !got[0].earfcn_absent ||
               !got[0].has_identity || got[0].pci != 17 ||
               strcmp(got[0].mcc, "001") != 0 || strcmp(got[0].mnc, "01") != 0 ||
               got[0].tac != 0x1234 || got[0].cell_id != 0x0ABCDE1 ||
               !got[0].has_rsrp || got[0].rsrp != -101.0 || got[0].has_rsrq) {
        printf("  FAIL meas: CGI row (pci %d absent %d id %d mcc %s tac %u)\n",
               got[0].pci, got[0].earfcn_absent, got[0].has_identity, got[0].mcc,
               (unsigned)got[0].tac);
        ok = false;
    }
    /* rrcConnectionRelease clears the measConfig. */
    diag_native_sib1_learn(map, 0xB0C0, rel, rel_len);
    if (diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 8) != 0) {
        printf("  FAIL meas: a release did not clear the measId map\n"); ok = false;
    }
    diag_native_sib1_map_free(map);

    if (ok)
        printf("  ok   lte meas neighbours (learn feeds the join, -1 vs 0, "
               "release clears, NULL-safe)\n");
    return ok;
}

/* The census gate on 0xB0C0 (diag_native_decode_ex's *gated). An idle UE
 * logs mostly paging on 0xB0C0, and a paging message can never yield a cell,
 * so a leg that reports such a record merely "decoded, emitted nothing" makes
 * the census call a healthy decoder silent. Gated is: the parse completed AND
 * the channel is not BCCH-DL-SCH, or the BCCH-DL-SCH message is a
 * SystemInformation (SIB2+). A channel value the version's table can't name
 * counts as not BCCH-DL-SCH when the table names BCCH-DL-SCH elsewhere.
 * Everything else -- a SIB1, a BCCH record with nothing in it, an unnamed
 * channel on a version whose table lacks BCCH-DL-SCH, a refusal -- must stay
 * ungated, or the gate would hide a broken SIB1 decoder.
 *
 * Both records are synthetic: a v20 header with PCI 1 (u16, bytes 4..5) and
 * EARFCN 100 (u32, bytes 6..9), little-endian, and a zero frame number.
 *
 * PCCH: byte[12] = 5 = PCCH, carrying a paging record with a zero S-TMSI. */
static const char *kHex_b0c0_v20_pcch =
    "140e30000100640000000000050000000007004002" "0000000000";
/* BCCH-DL-SCH: byte[12] = 2, with msg_length 0. */
static const char *kHex_b0c0_v20_bcch_empty =
    "140e3000010064000000000002020000000000";

typedef struct {
    const char *name;
    const char *hex;
    size_t trim;          /* bytes cut off the end (a truncated record) */
    int want_rows;        /* -1: any n >= 1 */
    bool want_refused;
    bool want_gated;
    int set_at;           /* byte to overwrite with set_val, -1 for none */
    uint8_t set_val;
} gated_case_t;

static bool check_b0c0_gated(void) {
    static const gated_case_t cases[] = {
        {"pcch_paging",         NULL, 0,  0, false, true,  -1, 0},
        {"dl_dcch_release",     NULL, 0,  0, false, true,  -1, 0},
        {"ul_dcch_report",      NULL, 0,  0, false, true,  -1, 0},
        {"bcch_sib1_v20",       NULL, 0, -1, false, false, -1, 0},
        {"bcch_sib1_v27",       NULL, 0, -1, false, false, -1, 0},
        {"bcch_empty_pdu",      NULL, 0,  0, false, false, -1, 0},
        {"pcch_truncated",      NULL, 3,  0, true,  false, -1, 0},
        /* The v20 SIB1 with its PDU's first byte made a SystemInformation
         * (c1.systemInformation, bits 00): SIB2+, never an identity. */
        {"bcch_system_info",    NULL, 0,  0, false, true,  19, 0x00},
        /* The same SIB1 under version 13, whose table has no BCCH-DL-SCH
         * entry: it may be a SIB1 the leg can't decode, so the census must
         * keep seeing it. */
        {"sib1_v13_unmapped",   NULL, 0,  0, false, false,  0, 0x0D},
        /* Channel values the table doesn't name, on versions whose tables do
         * name BCCH-DL-SCH (v20 at 2, v27 at 3): v20 channel 1 (the MIB) and
         * channel 3, and v27 channel 1, can't be a SIB1. */
        {"mib_v20_chan1",       NULL, 0,  0, false, true,  12, 0x01},
        {"v20_chan3",           NULL, 0,  0, false, true,  12, 0x03},
        {"v27_chan1",           NULL, 0,  0, false, true,  14, 0x01},
        /* The 53-byte v27 SIB1 cut to 19 and 20 bytes: too short for the
         * sib_mask, so the mask's low half reads as msg_length 2 and the "PDU"
         * is the mask's zero high half. Not a SystemInformation; ungated. */
        {"v27_trunc_19",        NULL, 34, 0, false, false, -1, 0},
        {"v27_trunc_20",        NULL, 33, 0, false, false, -1, 0},
        /* Cut inside the non-v20 length field: the header overruns the
         * record, so it is refused before msg_length is ever read. */
        {"v27_trunc_16",        NULL, 37, 0, true,  false, -1, 0},
    };
    const char *hex[] = {kHex_b0c0_v20_pcch, kHex_b0c0_v20_release,
                         kHex_b0c0_v20_report_meas_id_1, kHex_b0c0_ident_eg25g_v20,
                         kHex_b0c0_ident_rm520ngl, kHex_b0c0_v20_bcch_empty,
                         kHex_b0c0_v20_pcch, kHex_b0c0_ident_eg25g_v20,
                         kHex_b0c0_ident_eg25g_v20, kHex_b0c0_ident_eg25g_v20,
                         kHex_b0c0_ident_eg25g_v20, kHex_b0c0_ident_rm520ngl,
                         kHex_b0c0_ident_rm520ngl, kHex_b0c0_ident_rm520ngl,
                         kHex_b0c0_ident_rm520ngl};
    _Static_assert(sizeof(hex) / sizeof(hex[0]) == sizeof(cases) / sizeof(cases[0]),
                   "one fixture per case");
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const gated_case_t *c = &cases[i];
        uint8_t buf[512];
        size_t len = unhex(hex[i], buf, sizeof(buf));
        len = len > c->trim ? len - c->trim : 0;
        if (c->set_at >= 0 && (size_t) c->set_at < len)
            buf[c->set_at] = c->set_val;
        diag_native_obs_t got[MAX_OBS];
        bool refused = !c->want_refused, gated = !c->want_gated;
        int n = diag_native_decode_ex(0xB0C0, buf, len, got, MAX_OBS, &refused, &gated);
        bool rows_ok = c->want_rows < 0 ? n >= 1 : n == c->want_rows;
        if (!rows_ok || refused != c->want_refused || gated != c->want_gated) {
            printf("  FAIL b0c0_gated %s: n=%d refused=%d gated=%d, want n=%d "
                   "refused=%d gated=%d\n", c->name, n, (int) refused, (int) gated,
                   c->want_rows, (int) c->want_refused, (int) c->want_gated);
            ok = false;
        }
    }

    /* Another code never gates, and the NULL out-params stay NULL-safe. */
    uint8_t pcch[64];
    size_t plen = unhex(kHex_b0c0_v20_pcch, pcch, sizeof(pcch));
    diag_native_obs_t got[MAX_OBS];
    bool gated = true;
    (void) diag_native_decode_ex(0xB192, pcch, plen, got, MAX_OBS, NULL, &gated);
    if (gated) {
        printf("  FAIL b0c0_gated: 0xB192 reported gated\n");
        ok = false;
    }
    if (diag_native_decode_ex(0xB0C0, pcch, plen, got, MAX_OBS, NULL, NULL) != 0) {
        printf("  FAIL b0c0_gated: NULL refused/gated changed the row count\n");
        ok = false;
    }
    gated = true;
    if (diag_native_decode_ex(0x1234, pcch, plen, got, MAX_OBS, NULL, &gated) != -1 ||
            gated) {
        printf("  FAIL b0c0_gated: a code with no leg must return -1, ungated\n");
        ok = false;
    }
    return ok;
}

/* The census over a stream of 0xB0C0 records, tallied the way native_tap_cb
 * tallies them: an idle UE's paging plus one MIB (v20 channel 1) is a healthy
 * leg, not a silent one; a key whose SIB1 decodes emitted nothing still is. */
static void census_feed(diag_inventory_t *inv, const uint8_t *buf, size_t len) {
    diag_native_obs_t got[MAX_OBS];
    bool refused = false, gated = false;
    int n = diag_native_decode_ex(0xB0C0, buf, len, got, MAX_OBS, &refused, &gated);
    if (gated && n <= 0)
        diag_inventory_record_gated(inv, 0xB0C0, buf[0]);
    else
        diag_inventory_record(inv, 0xB0C0, buf[0], refused ? 0 : 1,
                              n > 0 ? (uint64_t) n : 0, 0);
}

static bool census_silent_total(diag_inventory_t *inv, int want) {
    char line[4096];
    char needle[64];
    int w = diag_inventory_wire(inv, 1.0, line, sizeof(line));
    snprintf(needle, sizeof(needle), "\"silent_total\":%d,", want);
    if (w < 0 || (size_t) w >= sizeof(line) || strstr(line, needle) == NULL) {
        printf("  FAIL b0c0_census: want silent_total %d in %s\n", want,
               w < 0 ? "(no line)" : line);
        return false;
    }
    return true;
}

static bool check_b0c0_census(void) {
    bool ok = true;
    uint8_t pcch[64], mib[128];
    size_t plen = unhex(kHex_b0c0_v20_pcch, pcch, sizeof(pcch));
    size_t mlen = unhex(kHex_b0c0_ident_eg25g_v20, mib, sizeof(mib));
    mib[12] = 0x01;

    diag_inventory_t *inv = diag_inventory_new(0, 0);
    if (inv == NULL) {
        printf("  FAIL b0c0_census: no inventory\n");
        return false;
    }
    for (int i = 0; i < 21; i++)
        census_feed(inv, pcch, plen);
    ok &= census_silent_total(inv, 0);
    census_feed(inv, mib, mlen);
    ok &= census_silent_total(inv, 0);
    diag_inventory_free(inv);

    /* A SIB1 that decodes but finds no identity is a silence: v20 SIB1 with
     * its PDU's first byte made a messageClassExtension (bit 0 set) never
     * gates. */
    uint8_t ext[128];
    size_t elen = unhex(kHex_b0c0_ident_eg25g_v20, ext, sizeof(ext));
    ext[19] = 0x80;
    inv = diag_inventory_new(0, 0);
    if (inv == NULL)
        return false;
    for (int i = 0; i < 21; i++)
        census_feed(inv, pcch, plen);
    census_feed(inv, ext, elen);
    ok &= census_silent_total(inv, 1);
    diag_inventory_free(inv);
    return ok;
}

/* 0xB17F decode: one v0x05 record is one cell with rsrp/rsrq/rssi;
 * a search-mode record (earfcn 0) emits nothing. Payload built by the harness
 * that captured the b17f_enriched_rssi serialization string, with RSRQ in bits
 * 0..9 of u32@20 as the v13 layout has it (raw 0x138 -> -10.5;
 * earlier it sat in bits 20..29, the pre-v13 reading). */
static bool check_b17f_decode(void) {
    static const char *hex =
        "05000000d007000010060000f2040000000000003801000000f00900000000000000000000000000";
    uint8_t payload[64];
    size_t len = unhex(hex, payload, sizeof(payload));
    diag_native_obs_t got[4];
    int n = diag_native_decode(0xB17F, payload, len, got, 4);
    if (n != 1 || strcmp(got[0].rat, "LTE") != 0 || got[0].log_code != 0xB17F ||
        got[0].pci != 16 || got[0].earfcn != 2000 || got[0].is_serving ||
        !got[0].has_rsrp || got[0].rsrp != -100.875 ||
        !got[0].has_rsrq || got[0].rsrq != -10.5 ||
        !got[0].has_rssi || got[0].rssi != -70.25 || got[0].has_identity) {
        printf("FAIL[b17f_decode]: n=%d pci=%d earfcn=%d rsrp=%g rsrq=%g rssi=%g\n",
               n, n > 0 ? got[0].pci : -1, n > 0 ? got[0].earfcn : -1,
               n > 0 ? got[0].rsrp : 0.0, n > 0 ? got[0].rsrq : 0.0,
               n > 0 ? got[0].rssi : 0.0);
        return false;
    }
    memset(payload + 4, 0, 4);           /* earfcn 0: search mode */
    n = diag_native_decode(0xB17F, payload, len, got, 4);
    if (n != 0) {
        printf("FAIL[b17f_decode]: search-mode record emitted %d obs\n", n);
        return false;
    }
    printf("  ok b17f decode (1 cell with rssi; search mode -> 0)\n");
    return true;
}

/* 0xB193 wideband rssi: present on the single-cell v18 record, at the value
 * the same-tick 0xB17F record reports for that cell (-70.8125 dBm) rounded to
 * 2 dp as the leg rounds it, and absent on v59 and on the v48 multi-cell
 * record, whose rssi slots are ungrounded.
 * check() does not compare rssi, so without this an rssi on those rows -- or a
 * v18 rssi read from the wrong slot -- would pass. */
static bool check_b193_rssi(void) {
    const struct {
        const char *name;
        const char *hex;
        bool has_rssi;
        double rssi;
    } cases[] = {
        {"v18", kHex_b193_eg25g_mdm9207_v18, true, -70.81},
        {"v59", kHex_b193_rm520ngl_sdx62_v59, false, 0.0},
        {"v48_3cell", kHex_b193_m2000_sdx55_v48_3cell, false, 0.0},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t payload[1024];
        size_t len = unhex(cases[i].hex, payload, sizeof(payload));
        diag_native_obs_t got[8];
        int n = diag_native_decode(0xB193, payload, len, got, 8);
        if (n < 1) {
            printf("FAIL[b193_rssi]: %s decoded %d obs\n", cases[i].name, n);
            ok = false;
            continue;
        }
        for (int k = 0; k < n; k++) {
            if (got[k].has_rssi != cases[i].has_rssi ||
                (cases[i].has_rssi && got[k].rssi != cases[i].rssi)) {
                printf("FAIL[b193_rssi]: %s cell %d has_rssi=%d rssi=%g, want %d %g\n",
                       cases[i].name, k, got[k].has_rssi, got[k].rssi,
                       cases[i].has_rssi, cases[i].rssi);
                ok = false;
            }
        }
    }
    if (ok)
        printf("  ok b193 rssi (v18 -70.81; v59 and v48 multi-cell absent)\n");

    /* The same v18 record with its subpacket declared to end at sp+44, just
     * before the rssi slot: the bytes after it aren't the subpacket's, so rssi
     * is absent while the cell and its rsrp still decode. */
    uint8_t shortsp[1024];
    size_t slen = unhex(kHex_b193_eg25g_mdm9207_v18, shortsp, sizeof(shortsp));
    shortsp[6] = 48;
    shortsp[7] = 0;
    diag_native_obs_t sgot[8];
    int sn = diag_native_decode(0xB193, shortsp, slen, sgot, 8);
    if (sn != 1 || sgot[0].has_rssi || !sgot[0].has_rsrp) {
        printf("FAIL[b193_rssi]: v18 short subpacket decoded %d obs, has_rssi=%d has_rsrp=%d, "
               "want 1 0 1\n", sn, sn > 0 ? sgot[0].has_rssi : -1, sn > 0 ? sgot[0].has_rsrp : -1);
        ok = false;
    } else {
        printf("  ok b193 rssi absent past the declared subpacket end\n");
    }

    return ok;
}

/* ---- Serializer parity -------------------------------------------------------
 *
 * diag_native_obs_to_json must reproduce, byte-for-byte, the pinned
 * cell_observation line for each observation -- including the per-code key
 * ordering. The expected strings below are fixed, with fixed
 * IMEI/captured_at/log_tick, so any drift in the renderer fails here.
 *
 * Obs structs are built by hand rather than decoded, so this isolates the RENDER
 * step from the decode legs (which check() already pins) -- a serializer bug and
 * a decode bug cannot mask each other. */

#define SER_IMEI  "000000000000001"
#define SER_CA    1719873600.5
#define SER_LT    60345938315396ULL

static bool check_serialize_one(const char *name, const diag_native_obs_t *o,
                                const char *expect) {
    char buf[1024];
    int n = diag_native_obs_to_json(o, SER_IMEI, SER_CA, SER_LT, buf, sizeof(buf));
    if (n < 0) {
        printf("  FAIL serialize %s: returned -1 (no serialization)\n", name);
        return false;
    }
    if ((size_t)n != strlen(expect) || strcmp(buf, expect) != 0) {
        printf("  FAIL serialize %s:\n    got:  %s\n    want: %s\n", name, buf, expect);
        return false;
    }
    printf("  ok serialize %s (%d bytes)\n", name, n);
    return true;
}

static bool check_serialize(void) {
    bool ok = true;

    /* 0xB193 serving, rsrp+rsrq present (x16 fractional dBm), no identity.
     * prov sits between earfcn and rsrp -- the branch unique to this code. */
    diag_native_obs_t b193s;
    memset(&b193s, 0, sizeof(b193s));
    b193s.rat = "LTE"; b193s.log_code = 0xB193; b193s.pci = 1; b193s.earfcn = 5230;
    b193s.is_serving = true;
    b193s.has_rsrp = true; b193s.rsrp = -105.5625;
    b193s.has_rsrq = true; b193s.rsrq = -11.25;
    ok &= check_serialize_one("b193_serving",  &b193s,
        "{\"rat\":\"LTE\",\"pci\":1,\"earfcn\":5230,\"prov\":{\"src\":\"diag\","
        "\"origin\":\"0xB193\",\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-105.5625,\"rsrq\":-11.25,"
        "\"observation_type\":\"serving\",\"is_serving\":true,\"band\":13,\"duplex\":\"FDD\"}");

    /* Same cell with wideband rssi: it follows rsrq and precedes
     * observation_type. */
    diag_native_obs_t b193r = b193s;
    b193r.has_rssi = true; b193r.rssi = -70.81;
    b193r.earfcn = 100;  /* synthetic channel, not b193s's */
    ok &= check_serialize_one("b193_serving_rssi", &b193r,
        "{\"rat\":\"LTE\",\"pci\":1,\"earfcn\":100,\"prov\":{\"src\":\"diag\","
        "\"origin\":\"0xB193\",\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-105.5625,\"rsrq\":-11.25,\"rssi\":-70.81,"
        "\"observation_type\":\"serving\",\"is_serving\":true,\"band\":1,\"duplex\":\"FDD\"}");

    /* 0xB193 neighbour, rsrp/rsrq ABSENT (version without a grounded scale),
     * enriched with SIB1 identity appended last. */
    diag_native_obs_t b193n;
    memset(&b193n, 0, sizeof(b193n));
    b193n.rat = "LTE"; b193n.log_code = 0xB193; b193n.pci = 16; b193n.earfcn = 66500;
    b193n.is_serving = false;
    b193n.has_identity = true;
    strcpy(b193n.mcc, "001"); strcpy(b193n.mnc, "003");
    b193n.tac = 1234; b193n.cell_id = 173696769;
    ok &= check_serialize_one("b193_enriched_norsrp", &b193n,
        "{\"rat\":\"LTE\",\"pci\":16,\"earfcn\":66500,\"prov\":{\"src\":\"diag\","
        "\"origin\":\"0xB193\",\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"observation_type\":\"observation\","
        "\"is_serving\":false,\"mcc\":\"001\",\"mnc\":\"003\",\"tac\":1234,"
        "\"cell_id\":173696769,\"band\":66,\"duplex\":\"FDD\"}");

    /* 0x512F GSM SI3: no pci/earfcn, identity inline, tac == lac, prov last,
     * no band/duplex. Synthetic values. A 2-digit
     * MNC keeps its leading zero; a 3-digit one is three characters. */
    diag_native_obs_t gsm2;
    memset(&gsm2, 0, sizeof(gsm2));
    gsm2.rat = "GSM"; gsm2.log_code = 0x512F; gsm2.is_serving = false;
    gsm2.has_identity = true;
    strcpy(gsm2.mcc, "001"); strcpy(gsm2.mnc, "01");
    gsm2.tac = 4660; gsm2.cell_id = 22136;
    ok &= check_serialize_one("512f_si3_mnc2", &gsm2,
        "{\"rat\":\"GSM\",\"mcc\":\"001\",\"mnc\":\"01\",\"lac\":4660,\"tac\":4660,"
        "\"cell_id\":22136,\"observation_type\":\"observation\",\"is_serving\":false,"
        "\"prov\":{\"src\":\"diag\",\"origin\":\"0x512F\",\"imei\":\"000000000000001\","
        "\"captured_at\":1719873600.5,\"log_tick\":60345938315396}}");
    diag_native_obs_t gsm3 = gsm2;
    strcpy(gsm3.mcc, "234"); strcpy(gsm3.mnc, "015");
    gsm3.tac = 1; gsm3.cell_id = 65535;
    ok &= check_serialize_one("512f_si3_mnc3", &gsm3,
        "{\"rat\":\"GSM\",\"mcc\":\"234\",\"mnc\":\"015\",\"lac\":1,\"tac\":1,"
        "\"cell_id\":65535,\"observation_type\":\"observation\",\"is_serving\":false,"
        "\"prov\":{\"src\":\"diag\",\"origin\":\"0x512F\",\"imei\":\"000000000000001\","
        "\"captured_at\":1719873600.5,\"log_tick\":60345938315396}}");

    /* 0xB192 with identity: prov after is_serving, then enrich (mnc keeps its
     * leading zero -- a string, not an int). */
    diag_native_obs_t b192;
    memset(&b192, 0, sizeof(b192));
    b192.rat = "LTE"; b192.log_code = 0xB192; b192.pci = 42; b192.earfcn = 2050;
    b192.is_serving = false;
    b192.has_identity = true;
    strcpy(b192.mcc, "001"); strcpy(b192.mnc, "01");
    b192.tac = 5; b192.cell_id = 7;
    ok &= check_serialize_one("b192_enriched", &b192,
        "{\"rat\":\"LTE\",\"pci\":42,\"earfcn\":2050,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB192\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"mcc\":\"001\",\"mnc\":\"01\",\"tac\":5,"
        "\"cell_id\":7,\"band\":4,\"duplex\":\"FDD\"}");

    /* 0xB0C0: identity is INLINE (mid-dict) and prov is LAST -- the branch whose
     * key order differs most from the measurement codes. */
    diag_native_obs_t b0c0;
    memset(&b0c0, 0, sizeof(b0c0));
    b0c0.rat = "LTE"; b0c0.log_code = 0xB0C0; b0c0.pci = 7; b0c0.earfcn = 2050;
    b0c0.is_serving = false;
    b0c0.has_identity = true;
    strcpy(b0c0.mcc, "001"); strcpy(b0c0.mnc, "002");
    b0c0.tac = 23130; b0c0.cell_id = 173694465;
    ok &= check_serialize_one("b0c0_inline_identity", &b0c0,
        "{\"rat\":\"LTE\",\"pci\":7,\"earfcn\":2050,\"mcc\":\"001\",\"mnc\":\"002\","
        "\"tac\":23130,\"cell_id\":173694465,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB0C0\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"band\":4,\"duplex\":\"FDD\"}");

    /* 0xB0C0 MeasurementReport neighbour: its own key order -- prov
     * right after is_serving, THEN earfcn/rsrp/rsrq, then identity. Every LTE
     * string here ends in band/duplex: they are rendered last on every LTE
     * row. */
    diag_native_obs_t b0c0n;
    memset(&b0c0n, 0, sizeof(b0c0n));
    b0c0n.rat = "LTE"; b0c0n.log_code = 0xB0C0; b0c0n.meas_neighbour = true;
    b0c0n.pci = 15; b0c0n.earfcn = 66600;
    b0c0n.has_rsrp = true; b0c0n.rsrp = -99.0;
    b0c0n.has_rsrq = true; b0c0n.rsrq = -14.0;
    ok &= check_serialize_one("b0c0_meas_neighbour", &b0c0n,
        "{\"rat\":\"LTE\",\"pci\":15,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB0C0\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"earfcn\":66600,\"rsrp\":-99.0,\"rsrq\":-14.0,\"band\":66,\"duplex\":\"FDD\"}");

    /* ...and a cgi-Info neighbour whose measId did not map: NO earfcn key at
     * all, identity from the report itself. */
    diag_native_obs_t b0c0c;
    memset(&b0c0c, 0, sizeof(b0c0c));
    b0c0c.rat = "LTE"; b0c0c.log_code = 0xB0C0; b0c0c.meas_neighbour = true;
    b0c0c.pci = 17; b0c0c.earfcn_absent = true;
    b0c0c.has_rsrp = true; b0c0c.rsrp = -101.0;
    b0c0c.has_identity = true;
    strcpy(b0c0c.mcc, "001"); strcpy(b0c0c.mnc, "01");
    b0c0c.tac = 4660; b0c0c.cell_id = 11259361;
    ok &= check_serialize_one("b0c0_meas_neighbour_cgi_no_earfcn", &b0c0c,
        "{\"rat\":\"LTE\",\"pci\":17,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB0C0\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-101.0,\"mcc\":\"001\",\"mnc\":\"01\","
        "\"tac\":4660,\"cell_id\":11259361}");

    /* 0xB195 with an INTEGER-valued rsrp -- pins that json.dumps renders a float
     * -114.0 as "-114.0" (the strip-but-keep-one-digit rule), not "-114". */
    diag_native_obs_t b195;
    memset(&b195, 0, sizeof(b195));
    b195.rat = "LTE"; b195.log_code = 0xB195; b195.pci = 100; b195.earfcn = 900;
    b195.is_serving = false;
    b195.has_rsrp = true; b195.rsrp = -114.0;
    ok &= check_serialize_one("b195_rsrp_integer", &b195,
        "{\"rat\":\"LTE\",\"pci\":100,\"earfcn\":900,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB195\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-114.0,\"band\":2,\"duplex\":\"FDD\"}");

    /* 0xB17F: prov after is_serving, then rsrp/rsrq/rssi, then enriched
     * identity, then band/duplex.
     * Captured from result_to_observations(0xB17F, parse_0xb17f(payload)) with
     * a one-entry sib1_map; payload in check_b17f_decode below. */
    diag_native_obs_t b17f;
    memset(&b17f, 0, sizeof(b17f));
    b17f.rat = "LTE"; b17f.log_code = 0xB17F; b17f.pci = 16; b17f.earfcn = 2000;
    b17f.has_rsrp = true; b17f.rsrp = -100.875;
    b17f.has_rsrq = true; b17f.rsrq = -10.5;
    b17f.has_rssi = true; b17f.rssi = -70.25;
    b17f.has_identity = true;
    strcpy(b17f.mcc, "001"); strcpy(b17f.mnc, "001");
    b17f.tac = 4660; b17f.cell_id = 11259361;
    ok &= check_serialize_one("b17f_enriched_rssi", &b17f,
        "{\"rat\":\"LTE\",\"pci\":16,\"earfcn\":2000,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB17F\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-100.875,\"rsrq\":-10.5,"
        "\"rssi\":-70.25,\"mcc\":\"001\",\"mnc\":\"001\",\"tac\":4660,"
        "\"cell_id\":11259361,\"band\":4,\"duplex\":\"FDD\"}");

    /* band/duplex edges: an SDL band must read "SDL", never "FDD";
     * an EARFCN in no band (the 4950..5009 hole) gets NEITHER key. */
    diag_native_obs_t sdl;
    memset(&sdl, 0, sizeof(sdl));
    sdl.rat = "LTE"; sdl.log_code = 0xB192; sdl.pci = 3; sdl.earfcn = 9700;
    ok &= check_serialize_one("b192_band29_sdl", &sdl,
        "{\"rat\":\"LTE\",\"pci\":3,\"earfcn\":9700,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB192\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"band\":29,\"duplex\":\"SDL\"}");
    diag_native_obs_t hole;
    memset(&hole, 0, sizeof(hole));
    hole.rat = "LTE"; hole.log_code = 0xB192; hole.pci = 3; hole.earfcn = 5000;
    ok &= check_serialize_one("b192_band0_omitted", &hole,
        "{\"rat\":\"LTE\",\"pci\":3,\"earfcn\":5000,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB192\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396}}");

    /* 0xB97F NR serving, rsrp+rsrq present, rat "NR". */
    diag_native_obs_t b97f;
    memset(&b97f, 0, sizeof(b97f));
    b97f.rat = "NR"; b97f.log_code = 0xB97F; b97f.pci = 500; b97f.earfcn = 650000;
    b97f.is_serving = true;
    b97f.has_rsrp = true; b97f.rsrp = -95.9375;
    b97f.has_rsrq = true; b97f.rsrq = -8.0;
    ok &= check_serialize_one("b97f_nr_serving", &b97f,
        "{\"rat\":\"NR\",\"pci\":500,\"earfcn\":650000,\"observation_type\":\"serving\","
        "\"is_serving\":true,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB97F\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-95.9375,\"rsrq\":-8.0}");

    /* 0xB821 NR SIB1: identity-only, no signal, not serving. The same branch
     * as the MeasurementReport row; the identity follows prov. Synthetic
     * values (PLMN 001/01, TAC 0x1234, NCI 0xABCDE1). */
    diag_native_obs_t b821i;
    memset(&b821i, 0, sizeof(b821i));
    b821i.rat = "NR"; b821i.log_code = 0xB821; b821i.pci = 7; b821i.earfcn = 100;
    b821i.is_serving = false;
    b821i.has_identity = true;
    strcpy(b821i.mcc, "001"); strcpy(b821i.mnc, "01");
    b821i.tac = 0x1234; b821i.cell_id = 0xABCDE1;
    ok &= check_serialize_one("b821_nr_sib1_identity", &b821i,
        "{\"rat\":\"NR\",\"pci\":7,\"earfcn\":100,\"observation_type\":\"observation\","
        "\"is_serving\":false,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB821\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"mcc\":\"001\",\"mnc\":\"01\",\"tac\":4660,"
        "\"cell_id\":11259361}");

    /* A code with no cell-observation serialization must decline, not emit an
     * empty/partial line. 0xB197 feeds the cell-config cache, never a row. */
    diag_native_obs_t none;
    memset(&none, 0, sizeof(none));
    none.rat = "LTE"; none.log_code = 0xB197; none.pci = 1; none.earfcn = 1;
    char nb[64];
    if (diag_native_obs_to_json(&none, SER_IMEI, SER_CA, SER_LT, nb, sizeof(nb)) != -1) {
        printf("  FAIL serialize: 0xB197 should return -1 (no observation leg)\n");
        ok = false;
    }

    /* Truncation is reported snprintf-style: too-small buffer -> return >= out_len,
     * and the caller must not emit. */
    char tiny[16];
    int tn = diag_native_obs_to_json(&b193s, SER_IMEI, SER_CA, SER_LT, tiny, sizeof(tiny));
    if (tn < (int)sizeof(tiny)) {
        printf("  FAIL serialize: truncation not reported (got %d, buf %zu)\n",
               tn, sizeof(tiny));
        ok = false;
    }

    printf("%s serialize: pinned bytes across 7 code branches "
           "(+ decline + truncation)\n", ok ? "  ok" : "  FAIL");
    return ok;
}

/* The 0xB197 cell-config cache and the 0xB97F beam keys, through the
 * learn -> attach -> render path the helper runs. The 0xB197 payload is the
 * SHAPE of a live RM500Q-AE record with a synthetic identity (EARFCN 66436,
 * the first B66 channel, truncated to its low 16 bits 900; PCI 9; 100 RB,
 * 2 ports);
 * diagspec's own tests pin the cache itself. */
static const char *kHex_b197_rm500q = "02643000840300000942000000000000df050000a4596d0000000000000030a800000200";

static bool check_cell_config_and_beams(void) {
    bool ok = true;
    uint8_t p[64];
    size_t n = unhex(kHex_b197_rm500q, p, sizeof(p));
    diag_native_sib1_map_t *map = diag_native_sib1_map_new();

    if (diag_native_cell_config_learn(map, 0xB193, p, n) != -1) {
        printf("  FAIL cell_config: a non-0xB197 code must return -1\n");
        ok = false;
    }
    if (diag_native_cell_config_learn(map, 0xB197, p, n) != 1) {
        printf("  FAIL cell_config: the RM500Q 0xB197 did not cache\n");
        ok = false;
    }
    if (diag_native_sib1_map_size(map) != 0) {
        printf("  FAIL cell_config: 0xB197 must not add a SIB1 identity\n");
        ok = false;
    }

    /* An NR row is never attached, and must not enter the alias guard. */
    diag_native_obs_t nr;
    memset(&nr, 0, sizeof(nr));
    nr.rat = "NR"; nr.log_code = 0xB97F; nr.pci = 9; nr.earfcn = 900;
    if (diag_native_lte_cell_config(map, &nr) || nr.has_bandwidth_rb) {
        printf("  FAIL cell_config: attached to an NR row\n");
        ok = false;
    }

    /* The live case: the LTE row carries the FULL earfcn, 0xB197 the low 16. */
    diag_native_obs_t o;
    memset(&o, 0, sizeof(o));
    o.rat = "LTE"; o.log_code = 0xB193; o.pci = 9; o.earfcn = 66436;
    o.is_serving = true;
    if (!diag_native_lte_cell_config(map, &o)) {
        printf("  FAIL cell_config: 66436 did not find the 900-keyed config\n");
        ok = false;
    }
    ok &= check_serialize_one("b193_cell_config_b66", &o,
        "{\"rat\":\"LTE\",\"pci\":9,\"earfcn\":66436,\"prov\":{\"src\":\"diag\","
        "\"origin\":\"0xB193\",\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"observation_type\":\"serving\","
        "\"is_serving\":true,\"band\":66,\"duplex\":\"FDD\",\"bandwidth_rb\":100,"
        "\"bandwidth\":20,\"tx_antennas\":2}");

    /* Alias guard: a second full EARFCN under the same key (B2 900) gets
     * nothing, and from then on neither does 66436. */
    diag_native_obs_t b3 = o;
    b3.earfcn = 900; b3.has_bandwidth_rb = false; b3.has_tx_antennas = false;
    diag_native_obs_t again = b3;
    again.earfcn = 66436;
    if (diag_native_lte_cell_config(map, &b3) || diag_native_lte_cell_config(map, &again)) {
        printf("  FAIL cell_config: the alias guard did not drop the config\n");
        ok = false;
    }
    diag_native_sib1_map_free(map);

    /* 0xB97F serving row with an 84-B beam. rsrp/rsrp_a need 7 decimals, which
     * a fixed %.6f renderer would round, and rsrq_a is -43.0, which must keep its .0. */
    diag_native_obs_t b;
    memset(&b, 0, sizeof(b));
    b.rat = "NR"; b.log_code = 0xB97F; b.pci = 5; b.earfcn = 524190;
    b.is_serving = true;
    b.has_rsrp = true; b.rsrp = -108.5078125;
    b.has_rsrq = true; b.rsrq = -15.296875;
    b.has_beam = true; b.beam_ssb_index = 4;
    b.has_beam_rsrp_a = true; b.beam_rsrp_a = -84.1640625;
    b.has_beam_rsrp_b = true; b.beam_rsrp_b = -86.1796875;
    b.has_beam_rsrq_a = true; b.beam_rsrq_a = -43.0;
    b.has_beam_rsrq_b = true; b.beam_rsrq_b = -16.2265625;
    b.has_serving_ssb_index = true; b.serving_ssb_index = 4;
    b.has_ssb_periodicity_ms = true; b.ssb_periodicity_ms = 20;
    ok &= check_serialize_one("b97f_beams_ssb", &b,
        "{\"rat\":\"NR\",\"pci\":5,\"earfcn\":524190,\"observation_type\":\"serving\","
        "\"is_serving\":true,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB97F\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"rsrp\":-108.5078125,\"rsrq\":-15.296875,"
        "\"beams\":[{\"ssb_index\":4,\"rsrp_a\":-84.1640625,\"rsrp_b\":-86.1796875,"
        "\"rsrq_a\":-43.0,\"rsrq_b\":-16.2265625}],\"serving_ssb_index\":4,"
        "\"ssb_periodicity_ms\":20}");

    if (ok)
        printf("  ok   0xB197 cell config + 0xB97F beams, learn -> attach -> render\n");
    return ok;
}

/* The live GSMTAP framer through the C surface, against a pinned expected
 * frame for the same payload. */
static bool check_gsmtap_frame(void) {
    bool ok = true;
    static const char *kWant =
        "02040d0013ec0000000003ea0500000068400600312340abcde182352c8020610b"
        "089848c306e38263f42280700964760000000000";
    uint8_t payload[256], want[256], frame[512];
    size_t len = unhex(kHex_b0c0_ident_eg25g_v20, payload, sizeof(payload));
    size_t wlen = unhex(kWant, want, sizeof(want));
    int n = diag_native_gsmtap_frame(0xB0C0, payload, len, frame, sizeof(frame));
    if (n != (int)wlen || memcmp(frame, want, wlen) != 0) {
        printf("FAIL gsmtap_frame: 0xB0C0 frame is %d bytes, want %zu, or differs\n",
               n, wlen);
        ok = false;
    }
    /* Too small an output buffer declines; it never truncates a frame. */
    if (diag_native_gsmtap_frame(0xB0C0, payload, len, frame, wlen - 1) != 0) {
        printf("FAIL gsmtap_frame: a short buffer did not decline\n");
        ok = false;
    }
    /* A payload that does not parse is a decline (0), not "no framer". */
    if (diag_native_gsmtap_frame(0xB0C0, payload, 3, frame, sizeof(frame)) != 0) {
        printf("FAIL gsmtap_frame: a 3-byte 0xB0C0 was not declined\n");
        ok = false;
    }
    /* 0xB0C0 wire version 0x06 (MDM9x15) in connected mode: channel types
     * 5..8 are DL-CCCH, DL-DCCH, UL-CCCH and UL-DCCH, as on v7, and each
     * frames under its own GSMTAP LTE-RRC sub-type with the PDU unchanged.
     * Channel 3 was never seen on v6, so it stays unnamed and is declined.
     * Synthetic record: PCI 1, EARFCN 100, SFN 0x145, SIB mask 0, a 6-byte
     * PDU. kismetwireless/kismet#792. */
    static const struct { uint8_t ct; int sub; } v6ch[] = {
        { 0x05, 0 }, { 0x06, 1 }, { 0x07, 2 }, { 0x08, 3 }, { 0x03, -1 },
    };
    for (size_t i = 0; i < sizeof(v6ch) / sizeof(v6ch[0]); i++) {
        static const uint8_t pdu[6] = { 0x50, 0x12, 0x34, 0x56, 0x78, 0x96 };
        uint8_t rec[23] = { 0x06, 0x09, 0xB1, 0x00, 0x01, 0x00, 0x64, 0x00,
                            0x45, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06,
                            0x00 };
        rec[10] = v6ch[i].ct;
        memcpy(rec + 17, pdu, sizeof(pdu));
        int m = diag_native_gsmtap_frame(0xB0C0, rec, sizeof(rec), frame,
                                         sizeof(frame));
        if (v6ch[i].sub < 0) {
            if (m != 0) {
                printf("FAIL gsmtap_frame: v6 ct 0x%02X framed (%d), want declined\n",
                       v6ch[i].ct, m);
                ok = false;
            }
            continue;
        }
        if (m != 16 + (int)sizeof(pdu) || frame[12] != (uint8_t)v6ch[i].sub ||
                memcmp(frame + 16, pdu, sizeof(pdu)) != 0) {
            printf("FAIL gsmtap_frame: v6 ct 0x%02X -> %d bytes, sub-type %d,"
                   " want %zu bytes, sub-type %d\n", v6ch[i].ct, m,
                   m > 12 ? frame[12] : -1, 16 + sizeof(pdu), v6ch[i].sub);
            ok = false;
        }
    }
    /* v6 and v7 always carry the SIB bitmap. A record the parse lays out
     * without it is either cut short of the bitmap (the "PDU" is then the
     * bitmap's high half) or one whose bitmap low half equals len - 13 (the
     * header is then read 4 bytes short): both are declined, not framed. */
    {
        uint8_t sib[64];
        size_t sl = unhex(kHex_b0c0_ident_v6_synthetic, sib, sizeof(sib));
        for (size_t cut = 15; cut <= 16 && cut <= sl; cut++) {
            for (uint8_t ver = 0x06; ver <= 0x07; ver++) {
                sib[0] = ver;
                int m = diag_native_gsmtap_frame(0xB0C0, sib, cut, frame, sizeof(frame));
                if (m != 0) {
                    printf("FAIL gsmtap_frame: v%u record cut to %zu bytes framed (%d),"
                           " want declined\n", (unsigned)ver, cut, m);
                    ok = false;
                }
            }
        }
        uint8_t rec[23] = { 0x07, 0x09, 0xB1, 0x00, 0x01, 0x00, 0x64, 0x00,
                            0x45, 0x01, 0x05, 23 - 13, 0x00, 0x00, 0x00, 0x06,
                            0x00, 0x50, 0x12, 0x34, 0x56, 0x78, 0x96 };
        for (uint8_t ver = 0x06; ver <= 0x07; ver++) {
            rec[0] = ver;
            int m = diag_native_gsmtap_frame(0xB0C0, rec, sizeof(rec), frame, sizeof(frame));
            if (m != 0) {
                printf("FAIL gsmtap_frame: v%u bitmap low half == len - 13 framed (%d),"
                       " want declined\n", (unsigned)ver, m);
                ok = false;
            }
        }
        /* v2 has no bitmap: its 13-byte header still frames. */
        static const uint8_t v2[19] = { 0x02, 0x09, 0xB1, 0x00, 0x01, 0x00, 0x64,
                                        0x00, 0x45, 0x01, 0x04, 0x06, 0x00, 0x40,
                                        0x00, 0x00, 0x00, 0x00, 0x00 };
        int m = diag_native_gsmtap_frame(0xB0C0, v2, sizeof(v2), frame, sizeof(frame));
        if (m != 16 + 6 || memcmp(frame + 16, v2 + 13, 6) != 0) {
            printf("FAIL gsmtap_frame: v2 PCCH -> %d bytes, want %d\n", m, 16 + 6);
            ok = false;
        }
    }
    /* LTE NAS, synthetic, with pinned frames: an EMM INFORMATION (07 61)
     * behind the NAS-OTA wrapper
     * frames on 0xB0E2 (downlink) and 0xB0ED (uplink flag set); 0xB0E1 frames
     * its protected PDU with the SEC_HEADER sub-type; and an Attach reject
     * with its mandatory EMM cause missing fails the TS 24.301 structure
     * check, so it is declined. */
    static const struct { uint16_t code; const char *in, *want; } nas[] = {
        { 0xB0E2, "010905000761", "020412000000000000000000000000000761" },
        { 0xB0ED, "010905000761", "020412004000000000000000000000000761" },
        { 0xB0E1, "010905002700000000055201c1",
          "020412004000000000000000010000002700000000055201c1" },
        { 0xB0E2, "010905000744", NULL },
    };
    for (size_t i = 0; i < sizeof(nas) / sizeof(nas[0]); i++) {
        uint8_t in[64], w[64];
        size_t il = unhex(nas[i].in, in, sizeof(in));
        int m = diag_native_gsmtap_frame(nas[i].code, in, il, frame, sizeof(frame));
        if (nas[i].want == NULL) {
            if (m != 0) {
                printf("FAIL gsmtap_frame: 0x%04X %s framed (%d), want declined\n",
                       nas[i].code, nas[i].in, m);
                ok = false;
            }
            continue;
        }
        size_t wl = unhex(nas[i].want, w, sizeof(w));
        if (m != (int)wl || memcmp(frame, w, wl) != 0) {
            printf("FAIL gsmtap_frame: 0x%04X %s -> %d bytes, want %zu, or differs\n",
                   nas[i].code, nas[i].in, m, wl);
            ok = false;
        }
    }
    /* A measurement code is no candidate: -1, and every eligible code
     * (0xB0C0 and the five NAS codes) has a framer. */
    if (diag_native_gsmtap_frame(0xB193, payload, len, frame, sizeof(frame)) != -1 ||
            diag_native_has_gsmtap_framer(0xB193)) {
        printf("FAIL gsmtap_frame: 0xB193 claims a native framer\n");
        ok = false;
    }
    static const uint16_t all[] = { 0xB0E1, 0xB0E2, 0xB0E3, 0xB0EC, 0xB0ED };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (!diag_native_has_gsmtap_framer(all[i])) {
            printf("FAIL gsmtap_frame: 0x%04X has no native framer\n", all[i]);
            ok = false;
        }
    }
    if (!diag_native_has_gsmtap_framer(0xB0C0)) {
        printf("FAIL gsmtap_frame: 0xB0C0 has no framer\n");
        ok = false;
    }
    return ok;
}

/* The NR SIB1 cell config: 0xB821 SIB1 -> the map's NR config cache
 * -> an NR row's band / carrier_scs / bandwidth_rb / bandwidth. The record is
 * the fixture nr5g_b821_rm500q_sdx55_v9_sib1.bin (RM500Q-AE SDX55,
 * n41, 245 PRB at 30 kHz = 90 MHz). The variant differs in byte 65 only: its
 * first DL carrierBandwidth is rewritten to 200 PRB, which has no TS 38.101
 * Table 5.3.2-1 entry, so the decode gives no MHz and `bandwidth` must be
 * omitted, not rendered as a sentinel. diagspec's own tests pin the leg at
 * every PDU length; this pins the shim's cache and render. */
static const char *kHex_b821_sib1_rm500q_n41 =
    "090000000f9000130040ef07002800640002020000007b006e80160a0800c00400d158048d15"
    "9e28200300200789a0abcdef02000c50010810c04b082802200002f46407330f9b8201000000"
    "8400020834601440350a22010400005e9e3901ccda41203bd81aa8332012017bc11b84370c6e"
    "20dc51b8c37206e48df64be20fac78809300330118080c020100001395ee430000";
static const char *kHex_b821_sib1_rm500q_n41_nrb200 =
    "090000000f9000130040ef07002800640002020000007b006e80160a0800c00400d158048d15"
    "9e28200300200789a0abcdef02000c50010810c04b082802200002c76407330f9b8201000000"
    "8400020834601440350a22010400005e9e3901ccda41203bd81aa8332012017bc11b84370c6e"
    "20dc51b8c37206e48df64be20fac78809300330118080c020100001395ee430000";

/* Render obs and require the line to END with `tail` (the identity keys before
 * it are the record's own and pinned elsewhere). */
static bool check_render_tail(const char *name, const diag_native_obs_t *o,
                              const char *tail) {
    char buf[1024];
    int n = diag_native_obs_to_json(o, SER_IMEI, SER_CA, SER_LT, buf, sizeof(buf));
    size_t tl = strlen(tail);
    if (n < 0 || (size_t)n >= sizeof(buf) || (size_t)n < tl ||
            strcmp(buf + n - tl, tail) != 0) {
        printf("  FAIL nr_cell_config %s:\n    got:  %s\n    want: ...%s\n",
               name, n < 0 ? "(-1)" : buf, tail);
        return false;
    }
    return true;
}

static bool check_nr_cell_config(void) {
    bool ok = true;
    uint8_t sib1[256], nrb200[256];
    size_t sib1_len = unhex(kHex_b821_sib1_rm500q_n41, sib1, sizeof(sib1));
    size_t nrb200_len = unhex(kHex_b821_sib1_rm500q_n41_nrb200, nrb200, sizeof(nrb200));
    diag_native_sib1_map_t *map = diag_native_sib1_map_new();

    /* The n41 serving cell, as a later 0xB97F would report it. */
    diag_native_obs_t row;
    memset(&row, 0, sizeof(row));
    row.rat = "NR"; row.log_code = 0xB97F; row.pci = 19; row.earfcn = 520000;
    row.is_serving = true;

    if (diag_native_sib1_learn(map, 0xB821, sib1, sib1_len) != 1) {
        printf("  FAIL nr_cell_config: the n41 SIB1 did not insert its identity\n");
        ok = false;
    }
    diag_native_obs_t a = row;
    (void)diag_native_sib1_enrich(map, &a);
    if (!a.has_nr_band || a.nr_band != 41 || !a.has_nr_carrier_scs ||
            a.nr_carrier_scs != 30 || !a.has_nr_bandwidth_rb ||
            a.nr_bandwidth_rb != 245 || !a.has_nr_bandwidth || a.nr_bandwidth != 90) {
        printf("  FAIL nr_cell_config: the n41 row did not get band 41, 30 kHz, "
               "245 PRB, 90 MHz\n");
        ok = false;
    }
    ok &= check_render_tail("n41_full", &a,
        ",\"band\":41,\"carrier_scs\":30,\"bandwidth_rb\":245,\"bandwidth\":90}");

    /* A different cell gets nothing; so does an LTE row on the SAME
     * (pci, earfcn) -- it may pick up the shared identity, never the NR config. */
    diag_native_obs_t other = row;
    other.pci = 20;
    (void)diag_native_sib1_enrich(map, &other);
    diag_native_obs_t lte = row;
    lte.rat = "LTE"; lte.log_code = 0xB193;
    (void)diag_native_sib1_enrich(map, &lte);
    if (other.has_nr_band || other.has_nr_bandwidth_rb || lte.has_nr_band ||
            lte.has_nr_carrier_scs || lte.has_nr_bandwidth_rb || lte.has_nr_bandwidth) {
        printf("  FAIL nr_cell_config: config attached to another cell or an LTE row\n");
        ok = false;
    }
    diag_native_sib1_map_free(map);

    /* Non-table N_RB, learned first: bandwidth_rb rides and `bandwidth` is
     * ABSENT. The complete SIB1 learned after it changes nothing: one snapshot
     * per cell, first write wins. */
    map = diag_native_sib1_map_new();
    if (diag_native_sib1_learn(map, 0xB821, nrb200, nrb200_len) != 1 ||
            diag_native_sib1_learn(map, 0xB821, sib1, sib1_len) != 0) {
        printf("  FAIL nr_cell_config: the 200-PRB variant then the original did not "
               "learn 1 then 0\n");
        ok = false;
    }
    diag_native_obs_t b = row;
    (void)diag_native_sib1_enrich(map, &b);
    if (!b.has_nr_bandwidth_rb || b.nr_bandwidth_rb != 200 || b.has_nr_bandwidth) {
        printf("  FAIL nr_cell_config: 200 PRB must ride with no MHz (got rb %d/%d, "
               "MHz %d/%d)\n", b.has_nr_bandwidth_rb, b.nr_bandwidth_rb,
               b.has_nr_bandwidth, b.nr_bandwidth);
        ok = false;
    }
    ok &= check_render_tail("nrb200_no_mhz", &b,
        ",\"band\":41,\"carrier_scs\":30,\"bandwidth_rb\":200}");
    diag_native_sib1_map_free(map);

    /* Key order on the one NR row that carries everything: identity, scs, then
     * the config, as _enrich -> add_nr_scs -> add_nr_cell_config emit them. A
     * field the SIB1 did not bind is skipped on its own. */
    diag_native_obs_t m;
    memset(&m, 0, sizeof(m));
    m.rat = "NR"; m.log_code = 0xB821; m.pci = 7; m.earfcn = 632064;
    m.is_serving = true;
    m.has_sinr = true; m.sinr = 12.5;
    m.has_scs = true; m.scs = 30;
    m.has_nr_carrier_scs = true; m.nr_carrier_scs = 30;
    m.has_nr_bandwidth_rb = true; m.nr_bandwidth_rb = 273;
    m.has_nr_bandwidth = true; m.nr_bandwidth = 100;
    ok &= check_serialize_one("b821_nr_cell_config_no_band", &m,
        "{\"rat\":\"NR\",\"pci\":7,\"earfcn\":632064,\"observation_type\":\"serving\","
        "\"is_serving\":true,\"prov\":{\"src\":\"diag\",\"origin\":\"0xB821\","
        "\"imei\":\"000000000000001\",\"captured_at\":1719873600.5,"
        "\"log_tick\":60345938315396},\"sinr\":12.5,\"scs\":30,\"carrier_scs\":30,"
        "\"bandwidth_rb\":273,\"bandwidth\":100}");

    if (ok)
        printf("  ok   NR SIB1 cell config: learn -> attach -> render, absent MHz, "
               "first write wins, no LTE leak\n");
    return ok;
}

/* ---- Cell security events -------------------------------------------------
 *
 * PDUs are built bit by bit from the TS 36.331 / 24.301 layouts and framed in
 * a v20 0xB0C0 header (PCI 10, EARFCN 5200) or a 4-byte EMM OTA header. The
 * SIB1 uses the 001/01 test PLMN. */
typedef struct {
    uint8_t b[64];
    size_t bits;
} bitw_t;

static void bw(bitw_t *w, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--) {
        if (w->bits / 8 >= sizeof(w->b))
            return;
        if ((v >> i) & 1)
            w->b[w->bits / 8] |= (uint8_t)(0x80 >> (w->bits % 8));
        w->bits++;
    }
}

static size_t bw_len(const bitw_t *w, size_t min_len) {
    size_t n = (w->bits + 7) / 8;
    return n < min_len ? min_len : n;
}

static size_t b0c0_v20(uint8_t chan, const uint8_t *pdu, size_t pdu_len,
                       uint8_t *out, size_t out_sz) {
    static const uint8_t head[12] = {0x14, 0x0e, 0x00, 0x00, 0x0a, 0x00, 0x50, 0x14,
                                     0x00, 0x00, 0x00, 0x00};
    if (19 + pdu_len > out_sz)
        return 0;
    memcpy(out, head, 12);
    out[12] = chan;
    memset(out + 13, 0, 4);
    out[17] = (uint8_t)(pdu_len & 0xff);
    out[18] = (uint8_t)(pdu_len >> 8);
    memcpy(out + 19, pdu, pdu_len);
    return 19 + pdu_len;
}

#define V20_BCCH_DL_SCH 2
#define V20_DL_DCCH     7
#define V20_UL_CCCH     8

static char sec_lines[8][1024];
static int sec_count;

static void sec_collect(void *ctx, const char *json) {
    (void)ctx;
    if (sec_count < 8)
        snprintf(sec_lines[sec_count], sizeof(sec_lines[0]), "%s", json);
    sec_count++;
}

static int sec_feed(diag_native_security_t *st, uint16_t code, const uint8_t *p, size_t n) {
    sec_count = 0;
    memset(sec_lines, 0, sizeof(sec_lines));
    return diag_native_security_feed(st, code, p, n, "000000000000001", 1.5, 7,
                                     sec_collect, NULL);
}

static size_t smc_pdu(uint8_t *out, int cipher, int integ) {
    bitw_t w;
    memset(&w, 0, sizeof(w));
    bw(&w, 0, 1); bw(&w, 6, 4);          /* DL-DCCH c1 securityModeCommand */
    bw(&w, 1, 2);                        /* transaction id */
    bw(&w, 0, 1); bw(&w, 0, 2);          /* c1, securityModeCommand-r8 */
    bw(&w, 0, 1);                        /* no nonCriticalExtension */
    bw(&w, 0, 1);                        /* SecurityConfigSMC extension bit */
    bw(&w, 0, 1); bw(&w, (uint64_t)cipher, 3);
    bw(&w, 0, 1); bw(&w, (uint64_t)integ, 3);
    size_t n = bw_len(&w, 3);
    memcpy(out, w.b, n);
    return n;
}

static size_t release_pdu(uint8_t *out, int rat_choice, uint64_t arfcn, int arfcn_bits) {
    bitw_t w;
    memset(&w, 0, sizeof(w));
    bw(&w, 0, 1); bw(&w, 5, 4);          /* DL-DCCH c1 rrcConnectionRelease */
    bw(&w, 0, 2);
    bw(&w, 0, 1); bw(&w, 0, 2);          /* c1, rrcConnectionRelease-r8 */
    bw(&w, rat_choice >= 0 ? 4 : 0, 3);  /* redirectedCarrierInfo present */
    bw(&w, 1, 2);                        /* releaseCause other */
    if (rat_choice >= 0) {
        bw(&w, 0, 1); bw(&w, (uint64_t)rat_choice, 3);
        bw(&w, arfcn, arfcn_bits);
        if (rat_choice == 1) {
            bw(&w, 0, 1);                /* dcs1800 */
            bw(&w, 0, 2);                /* followingARFCNs explicitList */
            bw(&w, 0, 5);                /* empty */
        }
    }
    size_t n = bw_len(&w, 4);
    memcpy(out, w.b, n);
    return n;
}

static size_t sib1_pdu(uint8_t *out, int sched_count) {
    bitw_t w;
    memset(&w, 0, sizeof(w));
    bw(&w, 0, 1); bw(&w, 1, 1);          /* BCCH-DL-SCH c1 SIB1 */
    bw(&w, 0, 3);                        /* no p-Max, tdd-Config, extension */
    bw(&w, 0, 1);                        /* no csg-Identity */
    bw(&w, 0, 3);                        /* one PLMN */
    bw(&w, 1, 1); bw(&w, 0, 4); bw(&w, 0, 4); bw(&w, 1, 4);   /* MCC 001 */
    bw(&w, 0, 1); bw(&w, 0, 4); bw(&w, 1, 4);                 /* MNC 01 */
    bw(&w, 1, 1);                        /* notReserved */
    bw(&w, 0x1234, 16);                  /* TAC */
    bw(&w, 0x0ABCDE1, 28);               /* cellIdentity */
    bw(&w, 1, 1); bw(&w, 0, 1); bw(&w, 0, 1);
    bw(&w, 0, 1); bw(&w, 6, 6);          /* cellSelectionInfo */
    bw(&w, 1, 6);                        /* band 2 */
    bw(&w, (uint64_t)(sched_count - 1), 5);
    for (int i = 0; i < 8; i++)
        bw(&w, 0, 8);                    /* the SchedulingInfo bodies and the rest */
    size_t n = bw_len(&w, 10);
    memcpy(out, w.b, n);
    return n;
}

static size_t emm_record(const uint8_t *nas, size_t nas_len, uint8_t *out) {
    static const uint8_t head[4] = {0x01, 0x09, 0x05, 0x00};
    memcpy(out, head, 4);
    memcpy(out + 4, nas, nas_len);
    return 4 + nas_len;
}

static bool sec_expect(const char *what, int got, int want, const char *needle) {
    if (got != want || sec_count != want) {
        printf("  FAIL security %s: %d events (%d emitted), want %d\n", what, got,
               sec_count, want);
        return false;
    }
    if (needle != NULL && strstr(sec_lines[0], needle) == NULL) {
        printf("  FAIL security %s: '%s' not in %s\n", what, needle, sec_lines[0]);
        return false;
    }
    return true;
}

static bool check_security_events(void) {
    bool ok = true;
    uint8_t pdu[64], rec[128];
    size_t n;

    diag_native_security_t *st = diag_native_security_new();
    if (st == NULL) {
        printf("  FAIL security: allocation\n");
        return false;
    }

    ok &= diag_native_is_security_source(0xB0C0) && diag_native_is_security_source(0xB0EC) &&
          diag_native_is_security_source(0xB0ED) && !diag_native_is_security_source(0xB193);
    ok &= diag_native_security_feed(NULL, 0xB0C0, pdu, 1, "", 0, 0, sec_collect, NULL) == -1;
    ok &= sec_feed(st, 0xB193, pdu, 1) == 0;

    /* RRC SecurityModeCommand */
    n = b0c0_v20(V20_DL_DCCH, pdu, smc_pdu(pdu, 0, 2), rec, sizeof(rec));
    ok &= sec_expect("rrc eea0", sec_feed(st, 0xB0C0, rec, n), 1,
            "{\"schema\":\"cell-security/1\",\"event\":\"null_security\",\"layer\":\"rrc\","
            "\"rat\":\"LTE\",\"pci\":10,\"earfcn\":5200,\"ciphering\":\"eea0\","
            "\"integrity\":\"eia2\",\"prov\":{\"src\":\"diag\",\"origin\":\"0xB0C0\"");
    n = b0c0_v20(V20_DL_DCCH, pdu, smc_pdu(pdu, 2, 0), rec, sizeof(rec));
    ok &= sec_expect("rrc eia0", sec_feed(st, 0xB0C0, rec, n), 1,
                     "\"ciphering\":\"eea2\",\"integrity\":\"eia0\"");
    n = b0c0_v20(V20_DL_DCCH, pdu, smc_pdu(pdu, 2, 2), rec, sizeof(rec));
    ok &= sec_expect("rrc eea2/eia2", sec_feed(st, 0xB0C0, rec, n), 0, NULL);
    /* A PDU cut before the algorithms would read them as zeros: eea0/eia0 */
    smc_pdu(pdu, 2, 2);
    n = b0c0_v20(V20_DL_DCCH, pdu, 1, rec, sizeof(rec));
    ok &= sec_expect("rrc truncated smc", sec_feed(st, 0xB0C0, rec, n), 0, NULL);
    /* The same bits on another channel are not an SMC */
    n = b0c0_v20(V20_UL_CCCH + 1, pdu, smc_pdu(pdu, 0, 0), rec, sizeof(rec));
    ok &= sec_expect("smc on UL-DCCH", sec_feed(st, 0xB0C0, rec, n), 0, NULL);

    /* RRCConnectionRelease */
    n = b0c0_v20(V20_DL_DCCH, pdu, release_pdu(pdu, 1, 512, 10), rec, sizeof(rec));
    ok &= sec_expect("geran redirect", sec_feed(st, 0xB0C0, rec, n), 1,
            "\"event\":\"redirect\",\"layer\":\"rrc\",\"rat\":\"LTE\",\"pci\":10,"
            "\"earfcn\":5200,\"redirect\":\"geran\",\"release_cause\":\"other\","
            "\"redirect_arfcn\":512");
    n = b0c0_v20(V20_DL_DCCH, pdu, release_pdu(pdu, 0, 5230, 16), rec, sizeof(rec));
    ok &= sec_expect("eutra redirect", sec_feed(st, 0xB0C0, rec, n), 1,
                     "\"redirect\":\"eutra\",\"release_cause\":\"other\",\"redirect_arfcn\":5230");
    n = b0c0_v20(V20_DL_DCCH, pdu, release_pdu(pdu, -1, 0, 0), rec, sizeof(rec));
    ok &= sec_expect("plain release", sec_feed(st, 0xB0C0, rec, n), 0, NULL);

    /* SIB1 schedulingInfoList, reported once per cell */
    n = b0c0_v20(V20_BCCH_DL_SCH, pdu, sib1_pdu(pdu, 1), rec, sizeof(rec));
    ok &= sec_expect("sib1 one SI", sec_feed(st, 0xB0C0, rec, n), 1,
            "\"event\":\"incomplete_sib1\",\"layer\":\"rrc\",\"rat\":\"LTE\",\"pci\":10,"
            "\"earfcn\":5200,\"mcc\":\"001\",\"mnc\":\"01\",\"tac\":4660,"
            "\"cell_id\":11259361,\"scheduling_info_count\":1");
    ok &= sec_expect("sib1 repeat", sec_feed(st, 0xB0C0, rec, n), 0, NULL);
    n = b0c0_v20(V20_BCCH_DL_SCH, pdu, sib1_pdu(pdu, 4), rec, sizeof(rec));
    ok &= sec_expect("sib1 four SIs", sec_feed(st, 0xB0C0, rec, n), 0, NULL);

    /* Real SIB1s schedule several SI messages */
    n = unhex(kHex_b0c0_ident_eg25g_v20, rec, sizeof(rec));
    ok &= sec_expect("real sib1 v20", sec_feed(st, 0xB0C0, rec, n), 0, NULL);
    n = unhex(kHex_b0c0_ident_rm520ngl, rec, sizeof(rec));
    ok &= sec_expect("real sib1 v27", sec_feed(st, 0xB0C0, rec, n), 0, NULL);

    /* NAS: SMC, plain and inside an integrity-protected header */
    static const uint8_t nas_smc_eea0[] = {0x07, 0x5D, 0x02, 0x00, 0x02, 0xE0, 0xE0};
    n = emm_record(nas_smc_eea0, sizeof(nas_smc_eea0), rec);
    ok &= sec_expect("nas eea0", sec_feed(st, 0xB0EC, rec, n), 1,
            "\"event\":\"null_security\",\"layer\":\"nas\",\"rat\":\"LTE\",\"pci\":10,"
            "\"earfcn\":5200,\"ciphering\":\"eea0\",\"integrity\":\"eia2\"");
    static const uint8_t nas_smc_prot[] = {0x37, 0x11, 0x22, 0x33, 0x44, 0x00,
                                           0x07, 0x5D, 0x20, 0x00, 0x02, 0xE0, 0xE0};
    n = emm_record(nas_smc_prot, sizeof(nas_smc_prot), rec);
    ok &= sec_expect("nas protected eia0", sec_feed(st, 0xB0EC, rec, n), 1,
                     "\"ciphering\":\"eea2\",\"integrity\":\"eia0\"");
    static const uint8_t nas_smc_ok[] = {0x07, 0x5D, 0x22, 0x00, 0x02, 0xE0, 0xE0};
    n = emm_record(nas_smc_ok, sizeof(nas_smc_ok), rec);
    ok &= sec_expect("nas eea2", sec_feed(st, 0xB0EC, rec, n), 0, NULL);
    n = emm_record(nas_smc_eea0, 4, rec);
    ok &= sec_expect("nas short smc", sec_feed(st, 0xB0EC, rec, n), 0, NULL);
    /* An uplink SMC is not one the network sent */
    n = emm_record(nas_smc_eea0, sizeof(nas_smc_eea0), rec);
    ok &= sec_expect("nas uplink smc", sec_feed(st, 0xB0ED, rec, n), 0, NULL);

    /* Identity requests. The plain release above left the state disconnected. */
    static const uint8_t id_req_imsi[] = {0x07, 0x55, 0x01};
    static const uint8_t auth_resp[] = {0x07, 0x53, 0x08, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t attach_req[] = {0x07, 0x41, 0x71, 0x0b};
    static const uint8_t attach_rej_8[] = {0x07, 0x44, 0x08};
    static const uint8_t conn_req[] = {0x40, 0x00, 0x00, 0x00, 0x00, 0x00};
    n = emm_record(id_req_imsi, sizeof(id_req_imsi), rec);
    ok &= sec_expect("id after disconnect", sec_feed(st, 0xB0EC, rec, n), 1,
            "\"event\":\"identity_request\",\"layer\":\"nas\",\"rat\":\"LTE\",\"pci\":10,"
            "\"earfcn\":5200,\"reason\":\"no_connection_request\",\"identity_type\":\"IMSI\"");

    n = b0c0_v20(V20_UL_CCCH, conn_req, sizeof(conn_req), rec, sizeof(rec));
    ok &= sec_expect("connection request", sec_feed(st, 0xB0C0, rec, n), 0, NULL);
    n = emm_record(attach_req, sizeof(attach_req), rec);
    ok &= sec_expect("attach request", sec_feed(st, 0xB0ED, rec, n), 0, NULL);
    n = emm_record(id_req_imsi, sizeof(id_req_imsi), rec);
    ok &= sec_expect("id during attach", sec_feed(st, 0xB0EC, rec, n), 0, NULL);
    n = emm_record(auth_resp, sizeof(auth_resp), rec);
    ok &= sec_expect("auth response", sec_feed(st, 0xB0ED, rec, n), 0, NULL);
    n = emm_record(id_req_imsi, sizeof(id_req_imsi), rec);
    ok &= sec_expect("id after auth", sec_feed(st, 0xB0EC, rec, n), 1,
                     "\"reason\":\"after_auth\",\"identity_type\":\"IMSI\"");
    /* Still in the identity request: a release now is a disconnect without auth */
    n = b0c0_v20(V20_DL_DCCH, pdu, release_pdu(pdu, -1, 0, 0), rec, sizeof(rec));
    ok &= sec_expect("release after id", sec_feed(st, 0xB0C0, rec, n), 1,
                     "\"reason\":\"disconnect_without_auth\"");

    n = b0c0_v20(V20_UL_CCCH, conn_req, sizeof(conn_req), rec, sizeof(rec));
    sec_feed(st, 0xB0C0, rec, n);
    n = emm_record(id_req_imsi, sizeof(id_req_imsi), rec);
    sec_feed(st, 0xB0EC, rec, n);
    n = emm_record(attach_rej_8, sizeof(attach_rej_8), rec);
    ok &= sec_expect("attach reject #8", sec_feed(st, 0xB0EC, rec, n), 1,
                     "\"reason\":\"attach_reject_without_auth\"");

    /* Garbage never decodes to an event */
    for (size_t len = 0; len < 40; len++) {
        uint8_t junk[40];
        for (size_t i = 0; i < len; i++)
            junk[i] = (uint8_t)(i * 37 + len);
        sec_feed(st, 0xB0C0, junk, len);
        sec_feed(st, 0xB0EC, junk, len);
        sec_feed(st, 0xB0ED, junk, len);
    }

    diag_native_security_free(st);
    if (ok)
        printf("  ok security events\n");
    return ok;
}

/* A v6/v7 0xB0C0 header: pci 1, earfcn 100, the channel, the SIB bitmap and
 * the PDU length, then the PDU (17 bytes before it). */
static size_t b0c0_v6(uint8_t ver, uint8_t chan, uint32_t bitmap, const uint8_t *pdu,
                      size_t pdu_len, size_t msg_len, uint8_t *out, size_t out_sz) {
    static const uint8_t head[10] = {0x06, 0x09, 0xB1, 0x00, 0x01, 0x00, 0x64, 0x00,
                                     0x45, 0x01};
    if (17 + pdu_len > out_sz)
        return 0;
    memcpy(out, head, 10);
    out[0] = ver;
    out[10] = chan;
    for (int i = 0; i < 4; i++)
        out[11 + i] = (uint8_t)(bitmap >> (8 * i));
    out[15] = (uint8_t)(msg_len & 0xff);
    out[16] = (uint8_t)(msg_len >> 8);
    memcpy(out + 17, pdu, pdu_len);
    return 17 + pdu_len;
}

/* The same v6/v7 header 4 bytes short, as the parse lays one out without the
 * SIB bitmap: the length at 11 and the "PDU" at 13. */
static size_t b0c0_v6_short(uint8_t ver, uint8_t chan, const uint8_t *pdu, size_t pdu_len,
                            uint8_t *out, size_t out_sz) {
    uint8_t full[256];
    size_t n = b0c0_v6(ver, chan, 0, pdu, 0, 0, full, sizeof(full));
    if (n == 0 || 13 + pdu_len > out_sz)
        return 0;
    memcpy(out, full, 11);
    out[11] = (uint8_t)(pdu_len & 0xff);
    out[12] = (uint8_t)(pdu_len >> 8);
    memcpy(out + 13, pdu, pdu_len);
    return 13 + pdu_len;
}

#define V6_DL_CCCH 5
#define V6_DL_DCCH 6
#define V6_UL_DCCH 8

/* v6 and v7 always carry the SIB bitmap. The GSMTAP leg declines a record
 * the parse lays out without it (check_gsmtap_frame); the measConfig join and
 * the security events read the same misplaced PDU, so they decline it too,
 * and still take the same PDU behind a whole 17-byte header. */
static bool check_b0c0_v6_short_header(void) {
    bool ok = true;
    uint8_t pdu[128], rec[160], rc[512], mr[128];
    diag_native_obs_t got[8];
    size_t n, pl;

    for (unsigned ver = 0x06; ver <= 0x07; ver++) {
        /* A MeasurementReport with a cgi-Info neighbour at 13 */
        size_t cl = unhex(kHex_b0c0_v20_report_cgi, rec, sizeof(rec));
        pl = cl - 19;
        memcpy(pdu, rec + 19, pl);
        n = b0c0_v6(ver, V6_UL_DCCH, 0x2, pdu, pl, pl, rec, sizeof(rec));
        if (diag_native_lte_meas_neighbours(NULL, 0xB0C0, rec, n, got, 8) != 1) {
            printf("  FAIL v%u short header: whole-header report lost its CGI row\n", ver);
            ok = false;
        }
        n = b0c0_v6_short(ver, V6_UL_DCCH, pdu, pl, rec, sizeof(rec));
        int rows = diag_native_lte_meas_neighbours(NULL, 0xB0C0, rec, n, got, 8);
        if (rows != 0) {
            printf("  FAIL v%u short header: report read at 13 gave %d row(s), want 0\n",
                   ver, rows);
            ok = false;
        }

        /* A genuine DL-CCCH record whose bitmap low half equals len - 13: read
         * at 13, its "PDU" starts with the bitmap's zero high half, which is
         * DL-CCCH c1 0, a reestablishment, and would drop every measId. */
        diag_native_sib1_map_t *map = diag_native_sib1_map_new();
        if (map == NULL) {
            printf("  FAIL v%u short header: map allocation\n", ver);
            return false;
        }
        size_t rc_len = unhex(kHex_b0c0_v20_reconfig_b66_v9e0, rc, sizeof(rc));
        size_t mr_len = unhex(kHex_b0c0_v20_report_meas_id_1, mr, sizeof(mr));
        diag_native_sib1_learn(map, 0xB0C0, rc, rc_len);
        static const uint8_t setup4[4] = {0x60, 0x12, 0x34, 0x56};
        n = b0c0_v6(ver, V6_DL_CCCH, 21 - 13, setup4, 4, 4, rec, sizeof(rec));
        diag_native_sib1_learn(map, 0xB0C0, rec, n);
        rows = diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 8);
        if (rows != 1) {
            printf("  FAIL v%u short header: bitmap == len - 13 record cleared the "
                   "measConfig (%d row(s), want 1)\n", ver, rows);
            ok = false;
        }
        /* The same record with another bitmap is a whole RRCConnectionSetup,
         * which does reset the measConfig. */
        n = b0c0_v6(ver, V6_DL_CCCH, 0x2, setup4, 4, 4, rec, sizeof(rec));
        diag_native_sib1_learn(map, 0xB0C0, rec, n);
        rows = diag_native_lte_meas_neighbours(map, 0xB0C0, mr, mr_len, got, 8);
        if (rows != 0) {
            printf("  FAIL v%u short header: whole-header setup kept the measConfig "
                   "(%d row(s))\n", ver, rows);
            ok = false;
        }
        diag_native_sib1_map_free(map);

        /* An EEA0 SecurityModeCommand */
        diag_native_security_t *st = diag_native_security_new();
        if (st == NULL) {
            printf("  FAIL v%u short header: security allocation\n", ver);
            return false;
        }
        pl = smc_pdu(pdu, 0, 2);
        n = b0c0_v6(ver, V6_DL_DCCH, 0x2, pdu, pl, pl, rec, sizeof(rec));
        if (sec_feed(st, 0xB0C0, rec, n) != 1) {
            printf("  FAIL v%u short header: whole-header eea0 smc gave no event\n", ver);
            ok = false;
        }
        n = b0c0_v6_short(ver, V6_DL_DCCH, pdu, pl, rec, sizeof(rec));
        int ev = sec_feed(st, 0xB0C0, rec, n);
        if (ev != 0) {
            printf("  FAIL v%u short header: smc read at 13 gave %d event(s), want 0\n",
                   ver, ev);
            ok = false;
        }
        diag_native_security_free(st);
    }

    if (ok)
        printf("  ok   v6/v7 short header declined by the measConfig join and "
               "security events\n");
    return ok;
}

#define V6_BCCH_DL_SCH 2
#define V6_PCCH 4

/* The identity leg declines a v6/v7 record the parse lays out without its SIB
 * bitmap as the other legs do. It is neither a refusal (the census would count
 * it dropped) nor gated (a misplaced SIB1 is lost data, not a benign record),
 * so it stays an ordinary decode that emitted nothing. */
static bool check_b0c0_v6_identity_layout(void) {
    bool ok = true;
    uint8_t ident[128], pdu[128];
    size_t il = unhex(kHex_b0c0_ident_v6_synthetic, ident, sizeof(ident));
    if (il <= 17) {
        printf("  FAIL v6 identity layout: fixture\n");
        return false;
    }
    const size_t pl = il - 17;
    memcpy(pdu, ident + 17, pl);

    for (unsigned ver = 0x06; ver <= 0x07; ver++) {
        struct {
            const char *name;
            size_t len;
            int want_rows;
            bool want_gated;
        } cases[4];
        uint8_t bufs[4][160];

        cases[0].name = "whole header";
        cases[0].len = b0c0_v6(ver, V6_BCCH_DL_SCH, 0x2, pdu, pl, pl, bufs[0], sizeof(bufs[0]));
        cases[0].want_rows = 1;
        cases[0].want_gated = false;
        /* SIB1 read at 13, behind a header 4 bytes short */
        cases[1].name = "short header";
        cases[1].len = b0c0_v6_short(ver, V6_BCCH_DL_SCH, pdu, pl, bufs[1], sizeof(bufs[1]));
        cases[1].want_rows = 0;
        cases[1].want_gated = false;
        /* A whole header whose bitmap low half equals len - 13 */
        cases[2].name = "bitmap == len - 13";
        cases[2].len = b0c0_v6(ver, V6_BCCH_DL_SCH, (uint32_t) (pl + 4), pdu, pl, pl,
                               bufs[2], sizeof(bufs[2]));
        cases[2].want_rows = 0;
        cases[2].want_gated = false;
        /* The channel byte precedes the bitmap: paging stays gated */
        cases[3].name = "short header paging";
        cases[3].len = b0c0_v6_short(ver, V6_PCCH, pdu, pl, bufs[3], sizeof(bufs[3]));
        cases[3].want_rows = 0;
        cases[3].want_gated = true;

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            diag_native_obs_t got[MAX_OBS];
            bool refused = true, gated = !cases[i].want_gated;
            int n = diag_native_decode_ex(0xB0C0, bufs[i], cases[i].len, got, MAX_OBS,
                                          &refused, &gated);
            if (cases[i].len == 0 || n != cases[i].want_rows || refused ||
                    gated != cases[i].want_gated) {
                printf("  FAIL v%u identity %s: n=%d refused=%d gated=%d, want n=%d "
                       "refused=0 gated=%d\n", ver, cases[i].name, n, (int) refused,
                       (int) gated, cases[i].want_rows, (int) cases[i].want_gated);
                ok = false;
            }
        }
    }

    if (ok)
        printf("  ok   v6/v7 short header declined by the identity leg, not refused\n");
    return ok;
}

int main(void) {
    bool ok = true;

    uint16_t codes[16];
    size_t n_codes = diag_native_codes(codes, 16);
    printf("native legs: %zu (", n_codes);
    for (size_t i = 0; i < n_codes && i < 16; i++)
        printf("%s0x%04X", i ? " " : "", codes[i]);
    printf(")\n");

    ok &= check("b192_rm520ngl_sdx62", 0xB192, kHex_b192_rm520ngl_sdx62, kExp_b192_rm520ngl_sdx62,
                sizeof(kExp_b192_rm520ngl_sdx62) / sizeof(kExp_b192_rm520ngl_sdx62[0]));
    ok &= check("b192_eg25g_mdm9207", 0xB192, kHex_b192_eg25g_mdm9207, kExp_b192_eg25g_mdm9207,
                sizeof(kExp_b192_eg25g_mdm9207) / sizeof(kExp_b192_eg25g_mdm9207[0]));
    ok &= check("b192_v1_synthetic", 0xB192, kHex_b192_v1_synthetic,
                kExp_b192_v1_synthetic,
                sizeof(kExp_b192_v1_synthetic) / sizeof(kExp_b192_v1_synthetic[0]));
    ok &= check("b195_lv55_sdx55_168B", 0xB195, kHex_b195_lv55_sdx55_168B, kExp_b195_lv55_sdx55_168B,
                sizeof(kExp_b195_lv55_sdx55_168B) / sizeof(kExp_b195_lv55_sdx55_168B[0]));
    ok &= check("b195_v1_synthetic", 0xB195, kHex_b195_v1_synthetic,
                kExp_b195_v1_synthetic,
                sizeof(kExp_b195_v1_synthetic) / sizeof(kExp_b195_v1_synthetic[0]));
    ok &= check("b0c0_ident_eg25g_v20", 0xB0C0, kHex_b0c0_ident_eg25g_v20, kExp_b0c0_ident_eg25g_v20,
                sizeof(kExp_b0c0_ident_eg25g_v20) / sizeof(kExp_b0c0_ident_eg25g_v20[0]));
    ok &= check("b0c0_ident_rm520ngl", 0xB0C0, kHex_b0c0_ident_rm520ngl, kExp_b0c0_ident_rm520ngl,
                sizeof(kExp_b0c0_ident_rm520ngl) / sizeof(kExp_b0c0_ident_rm520ngl[0]));
    ok &= check("b0c0_ident_v6_synthetic", 0xB0C0, kHex_b0c0_ident_v6_synthetic,
                kExp_b0c0_ident_v6_synthetic,
                sizeof(kExp_b0c0_ident_v6_synthetic) / sizeof(kExp_b0c0_ident_v6_synthetic[0]));
    /* An NR SIB1 makes an identity row of its own, as an LTE SIB1 does: a mask
     * with no NR measurement code (a rayhunter recording, say) still yields the
     * NR cell. */
    ok &= check("b821_sib1_v12_synthetic", 0xB821, kHex_b821_sib1_v12_synthetic,
                kExp_b821_sib1_v12_synthetic,
                sizeof(kExp_b821_sib1_v12_synthetic) / sizeof(kExp_b821_sib1_v12_synthetic[0]));
    ok &= check("b821_sib1_v19_synthetic", 0xB821, kHex_b821_sib1_v19_synthetic,
                kExp_b821_sib1_v19_synthetic,
                sizeof(kExp_b821_sib1_v19_synthetic) / sizeof(kExp_b821_sib1_v19_synthetic[0]));
    {
        /* Positive control for the fixture itself: the cross-record map path,
         * which predates the identity row, takes the same record as a SIB1. */
        uint8_t rec[64];
        size_t len = unhex(kHex_b821_sib1_v12_synthetic, rec, sizeof(rec));
        diag_native_sib1_map_t *map = diag_native_sib1_map_new();
        int learned = map ? diag_native_sib1_learn(map, 0xB821, rec, len) : -2;
        if (learned != 1) {
            printf("FAIL[b821_sib1_v12_synthetic]: the map path did not learn it (%d)\n",
                   learned);
            ok = false;
        }
        diag_native_sib1_map_free(map);
    }
    ok &= check("b97f_rm500q_sdx55_v7", 0xB97F, kHex_b97f_rm500q_sdx55_v7, kExp_b97f_rm500q_sdx55_v7,
                sizeof(kExp_b97f_rm500q_sdx55_v7) / sizeof(kExp_b97f_rm500q_sdx55_v7[0]));
    ok &= check("b97f_rm520ngl_v9", 0xB97F, kHex_b97f_rm520ngl_v9, kExp_b97f_rm520ngl_v9,
                sizeof(kExp_b97f_rm520ngl_v9) / sizeof(kExp_b97f_rm520ngl_v9[0]));
    /* 0xB193 across its three structurally distinct record shapes:
     * bitpacked-with-serving-flag (v59), 12-byte-header multi-cell (v48), and
     * inline-serving-no-array (v18). One arm per shape, so a dispatch regression
     * cannot hide behind the other two. */
    ok &= check("b193_rm520ngl_sdx62_v59", 0xB193, kHex_b193_rm520ngl_sdx62_v59,
                kExp_b193_rm520ngl_sdx62_v59,
                sizeof(kExp_b193_rm520ngl_sdx62_v59) / sizeof(kExp_b193_rm520ngl_sdx62_v59[0]));
    ok &= check("b193_m2000_sdx55_v48_3cell", 0xB193, kHex_b193_m2000_sdx55_v48_3cell,
                kExp_b193_m2000_sdx55_v48_3cell,
                sizeof(kExp_b193_m2000_sdx55_v48_3cell) / sizeof(kExp_b193_m2000_sdx55_v48_3cell[0]));
    ok &= check("b193_eg25g_mdm9207_v18", 0xB193, kHex_b193_eg25g_mdm9207_v18,
                kExp_b193_eg25g_mdm9207_v18,
                sizeof(kExp_b193_eg25g_mdm9207_v18) / sizeof(kExp_b193_eg25g_mdm9207_v18[0]));
    ok &= check("b193_v3_synthetic", 0xB193, kHex_b193_v3_synthetic,
                kExp_b193_v3_synthetic,
                sizeof(kExp_b193_v3_synthetic) / sizeof(kExp_b193_v3_synthetic[0]));
    ok &= check("b193_v6_synthetic", 0xB193, kHex_b193_v6_synthetic,
                kExp_b193_v6_synthetic,
                sizeof(kExp_b193_v6_synthetic) / sizeof(kExp_b193_v6_synthetic[0]));
    ok &= check("b193_v22_synthetic", 0xB193, kHex_b193_v22_synthetic,
                kExp_b193_v22_synthetic,
                sizeof(kExp_b193_v22_synthetic) / sizeof(kExp_b193_v22_synthetic[0]));
    ok &= check("b193_v35_synthetic", 0xB193, kHex_b193_v35_synthetic,
                kExp_b193_v35_synthetic,
                sizeof(kExp_b193_v35_synthetic) / sizeof(kExp_b193_v35_synthetic[0]));
    ok &= check("b193_v36_synthetic", 0xB193, kHex_b193_v36_synthetic,
                kExp_b193_v36_synthetic,
                sizeof(kExp_b193_v36_synthetic) / sizeof(kExp_b193_v36_synthetic[0]));
    ok &= check("b193_v40_synthetic", 0xB193, kHex_b193_v40_synthetic,
                kExp_b193_v40_synthetic,
                sizeof(kExp_b193_v40_synthetic) / sizeof(kExp_b193_v40_synthetic[0]));
    ok &= check("b193_v41_synthetic", 0xB193, kHex_b193_v41_synthetic,
                kExp_b193_v41_synthetic,
                sizeof(kExp_b193_v41_synthetic) / sizeof(kExp_b193_v41_synthetic[0]));
    ok &= check("b193_v50_synthetic", 0xB193, kHex_b193_v50_synthetic,
                kExp_b193_v50_synthetic,
                sizeof(kExp_b193_v50_synthetic) / sizeof(kExp_b193_v50_synthetic[0]));
    ok &= check("b193_v56_synthetic", 0xB193, kHex_b193_v56_synthetic,
                kExp_b193_v56_synthetic,
                sizeof(kExp_b193_v56_synthetic) / sizeof(kExp_b193_v56_synthetic[0]));
    ok &= check("b193_v57_synthetic", 0xB193, kHex_b193_v57_synthetic,
                kExp_b193_v57_synthetic,
                sizeof(kExp_b193_v57_synthetic) / sizeof(kExp_b193_v57_synthetic[0]));
    ok &= check("b193_v57_2cell_synthetic", 0xB193, kHex_b193_v57_2cell_synthetic,
                kExp_b193_v57_2cell_synthetic,
                sizeof(kExp_b193_v57_2cell_synthetic) / sizeof(kExp_b193_v57_2cell_synthetic[0]));
    ok &= check("b193_v2_synthetic", 0xB193, kHex_b193_v2_synthetic,
                kExp_b193_v2_synthetic,
                sizeof(kExp_b193_v2_synthetic) / sizeof(kExp_b193_v2_synthetic[0]));
    ok &= check("b193_v66_synthetic", 0xB193, kHex_b193_v66_synthetic,
                kExp_b193_v66_synthetic,
                sizeof(kExp_b193_v66_synthetic) / sizeof(kExp_b193_v66_synthetic[0]));
    ok &= check("b193_v66_2cell_synthetic", 0xB193, kHex_b193_v66_2cell_synthetic,
                kExp_b193_v66_2cell_synthetic,
                sizeof(kExp_b193_v66_2cell_synthetic) / sizeof(kExp_b193_v66_2cell_synthetic[0]));
    ok &= check("b193_v60_synthetic", 0xB193, kHex_b193_v60_synthetic,
                kExp_b193_v60_synthetic,
                sizeof(kExp_b193_v60_synthetic) / sizeof(kExp_b193_v60_synthetic[0]));
    ok &= check("b193_v40_2cell_synthetic", 0xB193, kHex_b193_v40_2cell_synthetic,
                kExp_b193_v40_2cell_synthetic,
                sizeof(kExp_b193_v40_2cell_synthetic) / sizeof(kExp_b193_v40_2cell_synthetic[0]));
    ok &= check("b193_v60_2cell_synthetic", 0xB193, kHex_b193_v60_2cell_synthetic,
                kExp_b193_v60_2cell_synthetic,
                sizeof(kExp_b193_v60_2cell_synthetic) / sizeof(kExp_b193_v60_2cell_synthetic[0]));
    ok &= check("b193_v35_2cell_synthetic", 0xB193, kHex_b193_v35_2cell_synthetic,
                kExp_b193_v35_2cell_synthetic,
                sizeof(kExp_b193_v35_2cell_synthetic) / sizeof(kExp_b193_v35_2cell_synthetic[0]));
    ok &= check("b193_v36_2cell_synthetic", 0xB193, kHex_b193_v36_2cell_synthetic,
                kExp_b193_v36_2cell_synthetic,
                sizeof(kExp_b193_v36_2cell_synthetic) / sizeof(kExp_b193_v36_2cell_synthetic[0]));
    ok &= check("b193_v41_3cell_synthetic", 0xB193, kHex_b193_v41_3cell_synthetic,
                kExp_b193_v41_3cell_synthetic,
                sizeof(kExp_b193_v41_3cell_synthetic) / sizeof(kExp_b193_v41_3cell_synthetic[0]));
    ok &= check_routing_contract();
    ok &= check_capacity_clamp();
    for (size_t i = 0; i < sizeof(kGnssCases) / sizeof(kGnssCases[0]); i++)
        ok &= check_gnss(&kGnssCases[i]);
    ok &= check_gnss_routing_contract();
    ok &= check_gnss_decline_gated();
    ok &= check_gnss_tracker_contract();
    ok &= check_gnss_frozen_clock();
    ok &= check_gnss_tap_replay();
    ok &= check_sib1_map_contract();
    ok &= check_lte_meas_neighbours();
    ok &= check_b0c0_gated();
    ok &= check_b0c0_census();
    ok &= check_b17f_decode();
    ok &= check_b193_rssi();
    ok &= check_serialize();
    ok &= check_cell_config_and_beams();
    ok &= check_nr_cell_config();
    ok &= check_gsmtap_frame();
    ok &= check_security_events();
    ok &= check_b0c0_v6_short_header();
    ok &= check_b0c0_v6_identity_layout();

    printf("%s\n", ok ? "PASS: all diag_native_decode tests"
                      : "FAIL: diag_native_decode tests");
    return ok ? 0 : 1;
}

#endif /* CELL_SELFTEST */
