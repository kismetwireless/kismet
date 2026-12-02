// Where a device's name came from, for names the server took from DHCP:
// kismet.device.base.name_source is 'dhcp' (the device's own DHCP request)
// or 'linked_dhcp' (the DHCP name of the Ethernet record linked to a Wi-Fi
// record), with kismet.device.base.name_time the time of that DHCP message.
// Both are only on records whose name came from DHCP.  No DOM, so it can be
// tested on its own; the device panel draws it.

const base = 'kismet.device.base';

const sources = {
    dhcp: 'Name from DHCP',
    linked_dhcp: 'Name from the linked Ethernet device\'s DHCP',
};

// The DHCP name of a device record as shown: { source, text, time }, or null
// when the shown name didn't come from DHCP.  A name you set is shown
// instead of the DHCP one, which the server keeps; so is the MAC address
// while the common name is empty (after a name you set is cleared).
export function nameSource(dev) {
    if (!dev || typeof dev !== 'object' || dev[`${base}.username`])
        return null;
    const shown = dev[`${base}.commonname`];
    if (typeof shown !== 'string' || shown === '')
        return null;
    const source = dev[`${base}.name_source`];
    if (typeof source !== 'string' || !Object.hasOwn(sources, source))
        return null;
    const t = dev[`${base}.name_time`];
    return { source, text: sources[source], time: typeof t === 'number' && Number.isFinite(t) && t > 0 ? t : null };
}
