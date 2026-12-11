// The Kismet UI API: everything a module (built-in, phy, or plugin) uses.
//
// A module is an ES module that exports a register() function:
//
//   export function register(kismet) {
//       kismet.ui.deviceColumns.add({ id: 'channel', title: 'Channel', ... });
//   }
//
// Built-in parts of the UI register themselves the same way (see js/base/).

import * as api from './core/api.js';
import * as eventbus from './core/eventbus.js';
import * as settings from './core/settings.js';
import * as theme from './core/theme.js';
import * as format from './core/format.js';
import * as rrd from './core/rrd.js';
import * as clock from './core/clock.js';
import * as dom from './core/dom.js';
import * as icons from './core/icons.js';
import * as datasources from './core/sources.js';
import * as censor from './core/censor.js';
import * as shorten from './core/shorten.js';
import * as alertSeverity from './core/severity.js';
import * as entities from './core/entities.js';
import { durationIn } from './core/filterquery.js';
import { createRegistry } from './registry/registry.js';
import { deviceColumns, deviceIcons, rowHighlights, phyColors, searchFields, filterHints, alwaysFields, fieldName } from './registry/columns.js';
import { menuItems, ribbonStats, panes, settingsPanes, colorSchemes, mapSources, mapOverlays, dashboardCards } from './registry/ui.js';
import { deviceViews, deviceDetails, deviceDetailFields, channelNames, sourceChannels, deviceHistory } from './registry/devices.js';
import { insightRelations, linkKinds, insightFindings, insightViews } from './registry/insights.js';
import { sourceSections, sourceFields, sourceTypes, channelPickers, applies as sourceApplies, driverOf } from './registry/sources.js';
import * as modules from './core/modules.js';
import * as servers from './core/servers.js';
import * as pwa from './core/pwa.js';
import { detailFields, muted } from './widgets/detailfields.js';
import { historyGraph } from './widgets/historygraph.js';
import { listTable } from './widgets/listtable.js';
import * as coverage from './widgets/coverage.js';
import * as datatable from './widgets/datatable.js';
import { addTable, tableColumns, tableHighlights } from './widgets/tables.js';
import { openDevice } from './widgets/detailpanel.js';
import { deviceLink, macLink, recordLink, macDevices, findMac } from './widgets/devicelink.js';
import * as dialog from './widgets/dialog.js';
import * as devicetable from './widgets/devicetable.js';
import * as messages from './widgets/messages.js';
import * as ribbon from './widgets/ribbon.js';
import * as settingsdialog from './widgets/settingsdialog.js';
import * as serversdialog from './widgets/serversdialog.js';
import * as apikeys from './widgets/apikeys.js';
import { sparkline } from './widgets/sparkline.js';
import * as spectrum from './widgets/spectrum.js';
import { dayClock } from './widgets/dayclock.js';
import * as cellgraphs from './widgets/cellgraphs.js';
import * as map from './widgets/map.js';
import * as charts from './widgets/charts.js';
import * as overview from './widgets/overview.js';
import * as gps from './widgets/gps.js';
import * as packetgraphs from './widgets/packetgraphs.js';
import * as memory from './widgets/memory.js';
import * as environment from './widgets/environment.js';
import * as envdata from './widgets/envdata.js';
import { aboutView } from './widgets/aboutview.js';
import { detailSections } from './widgets/detailsections.js';
import * as cpu from './widgets/cpu.js';
import * as devicerules from './widgets/devicerules.js';
import * as loading from './widgets/loading.js';
import * as panesWidget from './widgets/panes.js';
import * as datasourcesWindow from './widgets/datasources.js';
import * as alertPcap from './widgets/alertpcap.js';

export const kismet = {
    api,
    eventbus,
    settings,
    theme,
    format,
    rrd,
    clock,
    dom,
    icons,
    modules,
    datasources,
    censor,
    shorten,
    servers,
    pwa,
    // Alert severity names and colours: levels, level(n), label(n), color(n)
    alertSeverity,
    // Linked wired and Wi-Fi records, for open device panels and windows (not
    // per row in lists): linked(device), peer(device, phyname), status(),
    // refreshStatus(), supported().  See core/entities.js; replies are shared
    // and read-only.
    entities,

    // Building blocks for modules that draw their own UI
    widgets: {
        dialog,
        devicetable,
        messages,
        ribbon,
        settingsdialog,
        serversdialog,
        apikeys,
        sparkline,
        dayClock,
        cellgraphs,
        historyGraph,
        spectrum,
        listTable,
        coverage,
        datatable,
        map,
        charts,
        overview,
        gps,
        packetgraphs,
        memory,
        environment,
        envdata,
        aboutView,
        detailSections,
        cpu,
        devicerules,
        loading,
        panes: panesWidget,
        datasources: datasourcesWindow,
        // Pcap downloads of the packets around an alert: status(), refreshStatus(),
        // links(alert, { compact }), note().  See widgets/alertpcap.js.
        alertPcap,
    },

    ui: {
        deviceColumns,
        deviceIcons,
        rowHighlights,
        phyColors,
        searchFields,
        filterHints,
        deviceViews,
        deviceDetails,
        deviceDetailFields,
        channelNames,
        sourceChannels,
        deviceHistory,
        menuItems,
        ribbonStats,
        panes,
        settingsPanes,
        colorSchemes,
        mapSources,
        mapOverlays,
        dashboardCards,
        sourceSections,
        sourceFields,
        sourceTypes,
        channelPickers,
        sourceApplies,
        driverOf,
        insightRelations,
        linkKinds,
        insightFindings,
        insightViews,

        alwaysFields,
        fieldName,
        durationIn,
        createRegistry,

        addTable,
        tableColumns,
        tableHighlights,

        detailFields,
        muted,
        openDevice,
        // Links to other devices in the device panel (widgets/devicelink.js)
        deviceLink,
        macLink,
        recordLink,
        macDevices,
        findMac,
    },
};

// For scripts that aren't modules and for poking at the UI from the browser console
window.kismet2 = kismet;
