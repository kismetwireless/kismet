// Wi-Fi information elements (IE tags) kept from an access point's last
// beacon or probe response (dot11.advertisedssid.ie_tag_content, only when
// the server has dot11.keep_ietags=true): element names, the order to show
// them in, and the old UI's hex and ASCII dump.  No DOM, so it can be tested
// on its own.

const it = 'dot11.ietag';

// A fixed lookup table from [key, name] pairs
const table = (pairs) => Object.freeze(Object.fromEntries(pairs));
const lookup = (t, key) => (Object.hasOwn(t, key) ? t[key] : '');

// Element IDs (IEEE 802.11-2020 table 9-92, and later amendments)
const elementNames = table([
    [0, 'SSID'], [1, 'Supported Rates'], [2, 'FH Parameter Set'], [3, 'DS Parameter Set'],
    [4, 'CF Parameter Set'], [5, 'TIM'], [6, 'IBSS Parameter Set'], [7, 'Country'], [10, 'Request'],
    [11, 'BSS Load'], [12, 'EDCA Parameter Set'], [13, 'TSPEC'], [14, 'TCLAS'], [15, 'Schedule'],
    [16, 'Challenge Text'], [32, 'Power Constraint'], [33, 'Power Capability'], [34, 'TPC Request'],
    [35, 'TPC Report'], [36, 'Supported Channels'], [37, 'Channel Switch Announcement'],
    [38, 'Measurement Request'], [39, 'Measurement Report'], [40, 'Quiet'], [41, 'IBSS DFS'], [42, 'ERP'],
    [43, 'TS Delay'], [44, 'TCLAS Processing'], [45, 'HT Capabilities'], [46, 'QoS Capability'], [48, 'RSN'],
    [50, 'Extended Supported Rates'], [51, 'AP Channel Report'], [52, 'Neighbor Report'], [53, 'RCPI'],
    [54, 'Mobility Domain'], [55, 'Fast BSS Transition'], [56, 'Timeout Interval'], [57, 'RIC Data'],
    [58, 'DSE Registered Location'], [59, 'Supported Operating Classes'],
    [60, 'Extended Channel Switch Announcement'], [61, 'HT Operation'], [62, 'Secondary Channel Offset'],
    [63, 'BSS Average Access Delay'], [64, 'Antenna'], [65, 'RSNI'], [66, 'Measurement Pilot Transmission'],
    [67, 'BSS Available Admission Capacity'], [68, 'BSS AC Access Delay'], [69, 'Time Advertisement'],
    [70, 'RM Enabled Capabilities'], [71, 'Multiple BSSID'], [72, '20/40 BSS Coexistence'],
    [73, '20/40 BSS Intolerant Channel Report'], [74, 'Overlapping BSS Scan Parameters'],
    [75, 'RIC Descriptor'], [76, 'Management MIC'], [77, 'Association Comeback Time'], [78, 'Event Request'],
    [79, 'Event Report'], [80, 'Diagnostic Request'], [81, 'Diagnostic Report'], [82, 'Location Parameters'],
    [83, 'Nontransmitted BSSID Capability'], [84, 'SSID List'], [85, 'Multiple BSSID-Index'],
    [86, 'FMS Descriptor'], [87, 'FMS Request'], [88, 'FMS Response'], [89, 'QoS Traffic Capability'],
    [90, 'BSS Max Idle Period'], [91, 'TFS Request'], [92, 'TFS Response'], [93, 'WNM Sleep Mode'],
    [94, 'TIM Broadcast Request'], [95, 'TIM Broadcast Response'], [96, 'Collocated Interference Report'],
    [97, 'Channel Usage'], [98, 'Time Zone'], [99, 'DMS Request'], [100, 'DMS Response'],
    [101, 'Link Identifier'], [102, 'Wakeup Schedule'], [104, 'Channel Switch Timing'], [105, 'PTI Control'],
    [106, 'TPU Buffer Status'], [107, 'Interworking'], [108, 'Advertisement Protocol'],
    [109, 'Expedited Bandwidth Request'], [110, 'QoS Map'], [111, 'Roaming Consortium'],
    [112, 'Emergency Alert Identifier'], [113, 'Mesh Configuration'], [114, 'Mesh ID'],
    [115, 'Mesh Link Metric Report'], [116, 'Congestion Notification'], [117, 'Mesh Peering Management'],
    [118, 'Mesh Channel Switch Parameters'], [119, 'Mesh Awake Window'], [120, 'Beacon Timing'],
    [121, 'MCCAOP Setup Request'], [122, 'MCCAOP Setup Reply'], [123, 'MCCAOP Advertisement'],
    [124, 'MCCAOP Teardown'], [125, 'GANN'], [126, 'RANN'], [127, 'Extended Capabilities'], [130, 'PREQ'],
    [131, 'PREP'], [132, 'PERR'], [133, 'Cisco CCX'], [137, 'PXU'], [138, 'PXUC'],
    [139, 'Authenticated Mesh Peering Exchange'], [140, 'MIC'], [141, 'Destination URI'],
    [142, 'U-APSD Coexistence'], [143, 'DMG Wakeup Schedule'], [144, 'Extended Schedule'],
    [145, 'STA Availability'], [146, 'DMG TSPEC'], [147, 'Next DMG ATI'], [148, 'DMG Capabilities'],
    [150, 'Cisco Vendor Specific'], [151, 'DMG Operation'], [152, 'DMG BSS Parameter Change'],
    [153, 'DMG Beam Refinement'], [154, 'Channel Measurement Feedback'], [157, 'Awake Window'],
    [158, 'Multi-band'], [159, 'ADDBA Extension'], [160, 'Next PCP List'], [161, 'PCP Handover'],
    [162, 'DMG Link Margin'], [163, 'Switching Stream'], [164, 'Session Transition'],
    [165, 'Dynamic Tone Pairing Report'], [166, 'Cluster Report'], [167, 'Relay Capabilities'],
    [168, 'Relay Transfer Parameter Set'], [169, 'BeamLink Maintenance'], [170, 'Multiple MAC Sublayers'],
    [171, 'U-PID'], [172, 'DMG Link Adaptation Acknowledgment'], [174, 'MCCAOP Advertisement Overview'],
    [175, 'Quiet Period Request'], [177, 'Quiet Period Response'], [182, 'ECAPC Policy'],
    [183, 'Cluster Time Offset'], [184, 'Intra-Access Category Priority'], [185, 'SCS Descriptor'],
    [186, 'QLoad Report'], [187, 'HCCA TXOP Update Count'], [188, 'Higher Layer Stream ID'],
    [189, 'GCR Group Address'], [190, 'Antenna Sector ID Pattern'], [191, 'VHT Capabilities'],
    [192, 'VHT Operation'], [193, 'Extended BSS Load'], [194, 'Wide Bandwidth Channel Switch'],
    [195, 'Transmit Power Envelope'], [196, 'Channel Switch Wrapper'], [197, 'AID'], [198, 'Quiet Channel'],
    [199, 'Operating Mode Notification'], [201, 'Reduced Neighbor Report'], [210, 'AID Request'],
    [211, 'AID Response'], [213, 'S1G Beacon Compatibility'], [214, 'Short Beacon Interval'], [216, 'TWT'],
    [217, 'S1G Capabilities'], [221, 'Vendor Specific'], [222, 'QoS Parameter'], [232, 'S1G Operation'],
    [237, 'CAG Number'], [239, 'AP-CSN'], [240, 'FILS Indication'], [241, 'DILS'], [242, 'Fragment'],
    [244, 'RSN Extension'], [255, 'Element ID Extension'],
]);

// Element ID extensions, the first byte of an element 255
const extensionNames = table([
    [1, 'Association Delay Info'], [2, 'FILS Request Parameters'], [3, 'FILS Key Confirmation'],
    [4, 'FILS Session'], [5, 'FILS HLP Container'], [6, 'FILS IP Address Assignment'], [7, 'Key Delivery'],
    [8, 'FILS Wrapped Data'], [12, 'FILS Public Key'], [13, 'FILS Nonce'], [14, 'Future Channel Guidance'],
    [32, 'Diffie-Hellman Parameter'], [35, 'HE Capabilities'], [36, 'HE Operation'],
    [37, 'UORA Parameter Set'], [38, 'MU EDCA Parameter Set'], [39, 'Spatial Reuse Parameter Set'],
    [41, 'NDP Feedback Report Parameter Set'], [42, 'BSS Color Change Announcement'],
    [43, 'Quiet Time Period Setup'], [45, 'ESS Report'], [46, 'OPS'], [47, 'HE BSS Load'],
    [52, 'Max Channel Switch Time'], [55, 'Multiple BSSID Configuration'], [56, 'Non-Inheritance'],
    [57, 'Known BSSID'], [58, 'Short SSID List'], [59, 'HE 6 GHz Band Capabilities'],
    [60, 'UL MU Power Capabilities'], [106, 'EHT Operation'], [107, 'Multi-Link'], [108, 'EHT Capabilities'],
    [109, 'TID-To-Link Mapping'], [135, 'Bandwidth Indication'],
]);

// Well-known vendor elements by OUI and vendor type
const vendorNames = table([
    ['0050f2:1', 'WPA'], ['0050f2:2', 'WMM/WME'], ['0050f2:4', 'WPS'],
    ['506f9a:9', 'Wi-Fi Direct (P2P)'], ['506f9a:16', 'Hotspot 2.0'], ['506f9a:28', 'OWE Transition'],
]);

const isByte = (n) => Number.isInteger(n) && n >= 0 && n <= 255;

// An element's name ('HT Capabilities'), or '' when it isn't a known one
export function elementName(num) {
    return isByte(num) ? lookup(elementNames, num) : '';
}

// What an element's subtag is: the extension's name for element 255, the
// vendor element's for a known OUI and type in element 221, else ''
export function subtagName(num, subtag, oui) {
    if (!isByte(subtag))
        return '';
    if (num === 255)
        return lookup(extensionNames, subtag);
    if (num === 221 && Number.isInteger(oui) && oui > 0 && oui <= 0xffffff)
        return lookup(vendorNames, `${oui.toString(16).padStart(6, '0')}:${subtag}`);
    return '';
}

// An OUI as 'aa:bb:cc', or '' for none
export function ouiText(oui) {
    if (!Number.isInteger(oui) || oui <= 0 || oui > 0xffffff)
        return '';
    return oui.toString(16).padStart(6, '0').replace(/(..)(?!$)/g, '$1:');
}

const num = (v, dflt) => (Number.isInteger(v) ? v : dflt);

// The tags from an ie_tag_content map (or list), by element ID, then
// subtag and OUI; the server's map is keyed by a hash, which isn't an order
export function sortedTags(content) {
    if (!content || typeof content !== 'object')
        return [];
    return Object.values(content)
        .filter((t) => t && typeof t === 'object' && isByte(t[`${it}.number`]))
        .sort((a, b) => a[`${it}.number`] - b[`${it}.number`] ||
            num(a[`${it}.subtag`], -1) - num(b[`${it}.subtag`], -1) ||
            num(a[`${it}.oui`], 0) - num(b[`${it}.oui`], 0));
}

// An element holds at most 255 bytes
const maxBytes = 255;

// A hex string ('0A1b...') as bytes; stops at the first pair that isn't hex
export function hexBytes(hex) {
    const out = [];
    if (typeof hex !== 'string')
        return out;
    for (let i = 0; i + 1 < hex.length && out.length < maxBytes; i += 2) {
        const pair = hex.substr(i, 2);
        if (!/^[0-9a-fA-F]{2}$/.test(pair))
            break;
        out.push(parseInt(pair, 16));
    }
    return out;
}

const hexGroup = (b) => b.map((x) => x.toString(16).padStart(2, '0')).join('') + '..'.repeat(8 - b.length);
const asciiGroup = (b) => b.map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('') +
    '.'.repeat(8 - b.length);

// The old UI's dump: each line 16 bytes as two groups of 8 in hex, then the
// same as ASCII, with '..' and '.' filling a short group; 12 bytes give
//   { hex: '0001020304050607  08090a0b........', ascii: '........  ........' }
export function hexdump(bytes) {
    const lines = [];
    for (let i = 0; i < bytes.length; i += 16) {
        const a = bytes.slice(i, i + 8);
        const b = bytes.slice(i + 8, i + 16);
        lines.push({ hex: `${hexGroup(a)}  ${hexGroup(b)}`, ascii: `${asciiGroup(a)}  ${asciiGroup(b)}` });
    }
    return lines;
}
