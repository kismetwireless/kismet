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

#ifndef __CONFIG_NAMES_H__
#define __CONFIG_NAMES_H__

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

// Config option names.  Every option Kismet reads has a namespaced name (kismet.server.name);
// the name it had before (server_name) keeps working.  config_file turns an old name into
// the new one when it reads a config and when an option is fetched or set, so code and
// config files may use either.  Per-source options and the sub-options inside a value are
// not config option names and never go through this table.

enum class config_name_kind : uint8_t {
    // One value; when an option is set more than once, the first in load order is used
    single,
    // A list; every value is used, in load order
    multi,
    // include, opt_include, opt_override and opt_override_dir
    directive,
};

struct config_name_alias {
    std::string_view legacy;
    std::string_view name;
    config_name_kind kind;
    // Where several old names share one name, the old name written back for it
    bool preferred = true;
};

namespace config_names_detail {
    constexpr auto single = config_name_kind::single;
    constexpr auto multi = config_name_kind::multi;
    constexpr auto directive = config_name_kind::directive;

    // Sorted by old name
    inline constexpr auto aliases = std::to_array<config_name_alias>({
        {"alert", "alerts.rate", multi},
        {"alertbacklog", "alerts.backlog", single},
        {"allowplugins", "kismet.plugins.allow", single},
        {"apspoof", "alerts.apspoof.rule", multi},
        {"btle_distance_exponent", "btle.distance_exponent", single},
        {"btle_ignore_random", "btle.random.ignore", single},
        {"btle_link_corotation", "btle.link.corotation", single},
        {"btle_link_handoff", "btle.link.handoff", single},
        {"btle_link_randomized", "btle.link.randomized", single},
        {"btle_random", "btle.random.mode", single},
        {"btle_random_expire", "btle.random.expire", single},
        {"btle_random_expire_packets", "btle.random.expire_packets", single},
        {"btle_related", "btle.related.enabled", single},
        {"btle_related_max_addresses", "btle.related.max_addresses", single},
        {"btle_related_max_groups", "btle.related.max_groups", single},
        {"btle_related_quiet", "btle.related.quiet", single},
        {"btle_related_steady", "btle.related.steady", single},
        {"btmanuf", "kismet.btmanuf.entry", multi},
        {"btmanuf_lookup", "kismet.btmanuf.lookup", single},
        {"btmanuffile", "kismet.btmanuf.file", single},
        {"btoid", "kismet.btoid.entry", multi},
        {"btoid_lookup", "kismet.btoid.lookup", single},
        {"btoidfile", "kismet.btoid.file", single},
        {"channel_hop", "kismet.channels.hop", single},
        {"channel_hop_report_ms", "kismet.channels.report_ms", single},
        {"channel_hop_speed", "kismet.channels.hop_speed", single},
        {"channel_hop_sync", "kismet.channels.sync", single},
        {"configdir", "kismet.config_dir", single},
        {"datasource_graceful_close", "kismet.sources.graceful_close", single},
        {"datasource_list_timeout", "kismet.sources.list_timeout", single},
        {"device_baseline", "device_rules.baseline.rule", multi},
        {"device_location_signal_threshold", "tracker.location.signal_threshold_dbm", single, false},
        {"device_location_signal_threshold_dbm", "tracker.location.signal_threshold_dbm", single},
        {"device_rule", "device_rules.rule", multi},
        {"device_rule_disable", "device_rules.rule_disable", multi},
        {"device_rules_alert_backlog", "device_rules.alert_backlog", single},
        {"device_rules_alert_ignore_classes", "device_rules.baseline.alert_ignore_classes", single},
        {"device_rules_api_file", "device_rules.api.file", single},
        {"device_rules_api_save", "device_rules.api.save", single},
        {"device_rules_baseline", "device_rules.baseline.enabled", single},
        {"device_rules_baseline_max_changes", "device_rules.baseline.max_changes", single},
        {"device_rules_dir", "device_rules.dir", multi},
        {"device_rules_disabled_file", "device_rules.disabled_file", single},
        {"device_rules_file", "device_rules.file", multi},
        {"device_rules_full_interval", "device_rules.full_interval", single},
        {"device_rules_interval", "device_rules.interval", single},
        {"device_rules_jit", "device_rules.jit", single},
        {"device_sort", "device_rules.sort", multi},
        {"device_sort_disable", "device_rules.sort_disable", multi},
        {"devicefound", "alerts.devicefound.macs", multi},
        {"devicefound_timeout", "alerts.devicefound.timeout", single},
        {"devicelost", "alerts.devicelost.macs", multi},
        {"devicelost_timeout", "alerts.devicelost.timeout", single},
        {"dontbeevil", "dot11.hide_data", multi, false},
        {"dot11_11d_country_full", "dot11.country_ie_full", single},
        {"dot11_ap_only_survey", "dot11.ap_only_survey", single},
        {"dot11_ap_signal_from_beacon", "dot11.ap_signal_from_beacon", single},
        {"dot11_beacon_ie_fingerprint", "dot11.fingerprint.beacon_ies", single},
        {"dot11_channel_noise", "dot11.channel_noise.enabled", single},
        {"dot11_channel_noise_clear_pct", "dot11.channel_noise.clear_pct", single},
        {"dot11_channel_noise_hold", "dot11.channel_noise.hold", single},
        {"dot11_channel_noise_min_frames", "dot11.channel_noise.min_frames", single},
        {"dot11_channel_noise_min_transmitters", "dot11.channel_noise.min_transmitters", single},
        {"dot11_channel_noise_retry_pct", "dot11.channel_noise.retry_pct", single},
        {"dot11_channel_noise_window", "dot11.channel_noise.window", single},
        {"dot11_content_filter", "dot11.content_filter.rule", multi},
        {"dot11_content_filter_default", "dot11.content_filter.default", single},
        {"dot11_datasource_opt", "dot11.sources.option", multi},
        {"dot11_dhcp_names", "dot11.dhcp_names", single},
        {"dot11_directed_beacon_ignore_bssids", "dot11.directed_beacon.ignore_bssids", multi},
        {"dot11_directed_beacon_min", "dot11.directed_beacon.min", single},
        {"dot11_fingerprint_devices", "dot11.fingerprint.enabled", single},
        {"dot11_global_device_lock", "dot11.global_device_lock", single},
        {"dot11_ids_owe_point_checks", "dot11.ids.owe_point_checks", single},
        {"dot11_ids_unprot_data", "dot11.ids.unprot_data", single},
        {"dot11_infer_clients", "dot11.infer_clients.enabled", single},
        {"dot11_infer_min_frames", "dot11.infer_clients.min_frames", single},
        {"dot11_infer_min_seconds", "dot11.infer_clients.min_seconds", single},
        {"dot11_its_alert_unsigned", "dot11.its.alert_unsigned", single},
        {"dot11_its_decode", "dot11.its.decode", single},
        {"dot11_its_hazards_max", "dot11.its.hazards_max", single},
        {"dot11_its_reported_location", "dot11.its.reported_location", single},
        {"dot11_karma_detect", "dot11.karma.detect", single},
        {"dot11_karma_ignore_bssids", "dot11.karma.ignore_bssids", multi},
        {"dot11_karma_max_ssids", "dot11.karma.max_ssids", single},
        {"dot11_karma_min_matched", "dot11.karma.min_matched", single},
        {"dot11_karma_min_pool", "dot11.karma.min_pool", single},
        {"dot11_karma_min_unbeaconed", "dot11.karma.min_unbeaconed", single},
        {"dot11_karma_probe_window", "dot11.karma.probe_window", single},
        {"dot11_karma_seq_detect", "dot11.karma.seq_detect", single},
        {"dot11_karma_seq_min_bssids", "dot11.karma.seq_min_bssids", single},
        {"dot11_karma_window", "dot11.karma.window", single},
        {"dot11_keep_eapol", "dot11.keep_eapol", single},
        {"dot11_keep_ietags", "dot11.keep_ietags", single},
        {"dot11_link_bssts", "dot11.link.bssts", single},
        {"dot11_link_randomized", "dot11.link.randomized", single},
        {"dot11_max_device_ssids", "dot11.ssids.max_per_device", single},
        {"dot11_max_signal", "dot11.max_signal", single},
        {"dot11_max_ssid_groups", "dot11.ssids.max_groups", single},
        {"dot11_probe_ie_fingerprint", "dot11.fingerprint.probe_ies", single},
        {"dot11_rate_history", "dot11.rate_history.enabled", single},
        {"dot11_rate_history_max_clients", "dot11.rate_history.max_clients", single},
        {"dot11_related_bss_window", "dot11.link.bssts_window", single},
        {"dot11_track_control", "dot11.track_control", single},
        {"dot11_view_accesspoints", "dot11.views.accesspoints", single},
        {"dot11_view_its", "dot11.views.its", single},
        {"dot11_view_karma", "dot11.views.karma", single},
        {"dot11_view_ssids", "dot11.views.ssids", single},
        {"enable_logging", "logging.enabled", single},
        {"enable_ncurses", "kismet.console.ncurses", single},
        {"entity_debug_removed_hook", "entity.debug.removed_hook", single},
        {"entity_debug_timer", "entity.debug.timer", single},
        {"entity_link_min_confidence", "entity.link.min_confidence", single},
        {"entity_link_name_min_confidence", "entity.names.min_confidence", single},
        {"entity_link_names", "entity.names.enabled", single},
        {"entity_linking", "entity.enabled", single},
        {"entity_max_component", "entity.graph.max_component", single},
        {"entity_max_edges", "entity.graph.max_edges", single},
        {"entity_max_edges_per_device", "entity.graph.max_edges_per_device", single},
        {"entity_max_evidence_per_tick", "entity.graph.evidence_per_tick", single},
        {"entity_sweep_per_tick", "entity.graph.sweep_per_tick", single},
        {"environment_history", "environment.history", single},
        {"environment_max_sensors", "environment.sensors.max", single},
        {"environment_source_max_sensors", "environment.sources.max_sensors", single},
        {"environment_source_report_sec", "environment.sources.report_sec", single},
        {"gps", "kismet.gps", multi},
        {"helper_binary_path", "kismet.helpers.path", multi},
        // Read as a list: on when any of hidedata and dontbeevil is true, as before
        {"hidedata", "dot11.hide_data", multi},
        {"httpd_allow_auth_creation", "httpd.auth.allow_creation", single},
        {"httpd_allow_auth_view", "httpd.auth.allow_view", single},
        {"httpd_allow_cors", "httpd.cors.enabled", single},
        {"httpd_allowed_origin", "httpd.cors.allowed_origin", single},
        {"httpd_auth_file", "httpd.auth.file", single},
        {"httpd_bind_address", "httpd.bind_address", single},
        {"httpd_home", "httpd.home", single},
        {"httpd_https_proxy", "httpd.https_proxy", single},
        {"httpd_jwt_issuer", "httpd.jwt.issuer", single},
        {"httpd_jwt_key", "httpd.jwt.key", single},
        {"httpd_login_failure_window", "httpd.login.failure_window", single},
        {"httpd_login_lockout", "httpd.login.lockout", single},
        {"httpd_login_max_failures", "httpd.login.max_failures", single},
        {"httpd_login_max_lockout", "httpd.login.max_lockout", single},
        {"httpd_map_tile_attribution", "httpd.map.tile_attribution", single},
        {"httpd_map_tile_url", "httpd.map.tile_url", single},
        {"httpd_map_tiles", "httpd.map.tiles", single},
        {"httpd_max_connections", "httpd.limits.connections", single},
        {"httpd_max_connections_per_ip", "httpd.limits.connections_per_ip", single},
        {"httpd_max_large_lists", "httpd.limits.large_lists", single},
        {"httpd_max_websockets", "httpd.limits.websockets", single},
        {"httpd_max_websockets_per_ip", "httpd.limits.websockets_per_ip", single},
        {"httpd_mime", "httpd.mime", multi},
        {"httpd_password", "httpd.password", single},
        {"httpd_port", "httpd.port", single},
        {"httpd_public_url", "httpd.public_url", single},
        {"httpd_redirect_unknown", "httpd.redirect_unknown", single},
        {"httpd_session_db", "httpd.auth.session_db", single},
        {"httpd_ssl", "httpd.ssl.enabled", single},
        {"httpd_ssl_cert", "httpd.ssl.cert", single},
        {"httpd_ssl_ciphers", "httpd.ssl.ciphers", single},
        {"httpd_ssl_dir", "httpd.ssl.dir", single},
        {"httpd_ssl_key", "httpd.ssl.key", single},
        {"httpd_ssl_names", "httpd.ssl.names", multi},
        {"httpd_ssl_port", "httpd.ssl.port", single},
        {"httpd_uri_prefix", "httpd.uri_prefix", single},
        {"httpd_username", "httpd.username", single},
        {"httpd_websocket_max_queue_mb", "httpd.limits.websocket_queue_mb", single},
        {"icao_lookup", "kismet.icao.lookup", single},
        {"icaofile", "kismet.icao.file", single},
        {"include", "config.include", directive},
        {"keep_location_cloud_history", "tracker.devices.location_cloud", single},
        {"keep_per_datasource_stats", "tracker.devices.per_source_stats", single},
        {"kis_log_alert_pcap_max_mb", "logging.kismetdb.alert_pcap.max_mb", single},
        {"kis_log_alert_pcap_max_packets", "logging.kismetdb.alert_pcap.max_packets", single},
        {"kis_log_alert_pcap_max_seconds", "logging.kismetdb.alert_pcap.max_seconds", single},
        {"kis_log_alert_pcap_seconds", "logging.kismetdb.alert_pcap.seconds", single},
        {"kis_log_alert_timeout", "logging.kismetdb.alert_timeout", single},
        {"kis_log_alerts", "logging.kismetdb.alerts", single},
        {"kis_log_commit_interval", "logging.kismetdb.commit_interval", single},
        {"kis_log_data_packets", "logging.kismetdb.data_packets", single},
        {"kis_log_data_time_index", "logging.kismetdb.data_time_index", single},
        {"kis_log_datasource_rate", "logging.kismetdb.datasources_rate", single, false},
        {"kis_log_datasources", "logging.kismetdb.datasources", single},
        {"kis_log_datasources_rate", "logging.kismetdb.datasources_rate", single},
        {"kis_log_device_filter", "logging.kismetdb.device_filter", multi},
        {"kis_log_device_filter_default", "logging.kismetdb.device_filter_default", single},
        {"kis_log_device_rate", "logging.kismetdb.devices_rate", single},
        {"kis_log_device_timeout", "logging.kismetdb.device_timeout", single},
        {"kis_log_devices", "logging.kismetdb.devices", single},
        {"kis_log_duplicate_packets", "logging.kismetdb.duplicate_packets", single},
        {"kis_log_ephemeral_dangerous", "logging.kismetdb.ephemeral_dangerous", single},
        {"kis_log_gps_satellites_rate", "logging.kismetdb.gps_satellites_rate", single},
        {"kis_log_gps_track", "logging.kismetdb.gps_track", single},
        {"kis_log_journal_mode", "logging.kismetdb.journal_mode", single},
        {"kis_log_max_mb", "logging.kismetdb.max_mb", single},
        {"kis_log_max_seconds", "logging.kismetdb.max_seconds", single},
        {"kis_log_message_timeout", "logging.kismetdb.message_timeout", single},
        {"kis_log_messages", "logging.kismetdb.messages", single},
        {"kis_log_packet_filter", "logging.kismetdb.packet_filter", multi},
        {"kis_log_packet_filter_default", "logging.kismetdb.packet_filter_default", single},
        {"kis_log_packet_source_index", "logging.kismetdb.packet_source_index", single},
        {"kis_log_packet_time_index", "logging.kismetdb.packet_time_index", single},
        {"kis_log_packet_timeout", "logging.kismetdb.packet_timeout", single},
        {"kis_log_packets", "logging.kismetdb.packets", single},
        {"kis_log_snapshot_timeout", "logging.kismetdb.snapshot_timeout", single},
        {"kis_log_system_status", "logging.kismetdb.system_status", single},
        {"kis_log_system_status_rate", "logging.kismetdb.system_status_rate", single},
        {"kis_log_tagged_data_max_size", "logging.kismetdb.tagged_data_max_size", single},
        {"kismet_packet_drain_ms", "kismet.packets.drain_ms", single},
        {"kismet_packet_threads", "kismet.packets.threads", single},
        {"load_alert", "alerts.startup", multi},
        {"log_config_present", "logging.config_present", single},
        {"log_disk_alert_interval", "logging.disk_alert.interval", single},
        {"log_disk_alert_min_free_mb", "logging.disk_alert.min_free_mb", single},
        {"log_disk_alert_min_free_percent", "logging.disk_alert.min_free_percent", single},
        {"log_disk_alert_rate_window", "logging.disk_alert.rate_window", single},
        {"log_disk_alert_repeat", "logging.disk_alert.repeat", single},
        {"log_prefix", "logging.prefix", single},
        {"log_template", "logging.template", single},
        {"log_title", "logging.title", single},
        {"log_types", "logging.types", multi},
        {"manuf", "kismet.oui.manuf", multi},
        {"manuf_lookup", "kismet.oui.lookup", single},
        {"mask_datasource_interface", "kismet.sources.mask_interface", multi},
        {"mask_datasource_type", "kismet.sources.mask_type", multi},
        {"meshcore_hashtag", "meshcore.hashtag", multi},
        {"meshcore_key", "meshcore.key", multi},
        {"meshcore_num_messages", "meshcore.messages.max", single},
        {"meshtastic_key", "meshtastic.key", multi},
        {"meshtastic_num_messages", "meshtastic.messages.max", single},
        {"opt_include", "config.opt_include", directive},
        {"opt_override", "config.opt_override", directive},
        {"opt_override_dir", "config.opt_override_dir", directive},
        {"ouifile", "kismet.oui.file", multi},
        {"override_remote_timestamp", "kismet.remote_capture.override_timestamp", single},
        {"packet_backlog_limit", "kismet.packets.backlog_limit", single},
        {"packet_backlog_warning", "kismet.packets.backlog_warning", single},
        {"packet_log_warning", "kismet.packets.backlog_warning", single, false},
        {"pcapng_log_blocking", "logging.pcapng.blocking", single},
        {"pcapng_log_buffer_mb", "logging.pcapng.buffer_mb", single},
        {"pcapng_log_data_packets", "logging.pcapng.data_packets", single},
        {"pcapng_log_duplicate_packets", "logging.pcapng.duplicate_packets", single},
        {"pcapng_log_max_mb", "logging.pcapng.max_mb", single},
        {"pcapng_log_max_seconds", "logging.pcapng.max_seconds", single},
        {"pcapng_ring_default_post_seconds", "logging.pcapng_ring.default_post_seconds", single},
        {"pcapng_ring_dir", "logging.pcapng_ring.dir", single},
        {"pcapng_ring_file_count", "logging.pcapng_ring.file_count", single},
        {"pcapng_ring_file_size_mb", "logging.pcapng_ring.file_size_mb", single},
        {"pcapng_ring_log_data_packets", "logging.pcapng_ring.data_packets", single},
        {"pcapng_ring_log_duplicate_packets", "logging.pcapng_ring.duplicate_packets", single},
        {"pcapng_ring_persist_dir", "logging.pcapng_ring.persist.dir", single},
        {"pcapng_ring_persist_max_age_days", "logging.pcapng_ring.persist.max_age_days", single},
        {"pcapng_ring_persist_max_total_mb", "logging.pcapng_ring.persist.max_total_mb", single},
        {"pcapng_ring_persist_min_free_mb", "logging.pcapng_ring.persist.min_free_mb", single},
        {"pcapng_ring_persist_prune_interval", "logging.pcapng_ring.persist.prune_interval", single},
        {"pcapng_ring_truncate_duplicate_packets", "logging.pcapng_ring.truncate_duplicate_packets", single},
        {"pcapng_truncate_duplicate_packets", "logging.pcapng.truncate_duplicate_packets", single},
        {"ppi_log_data_packets", "logging.ppi.data_packets", single},
        {"ppi_log_duplicate_packets", "logging.ppi.duplicate_packets", single},
        {"prelude_alerts", "alerts.prelude", single},
        {"radiation_alert_dose", "alerts.radiation.dose", single},
        {"radiation_alert_rise_sigma", "alerts.radiation.rise_sigma", single},
        {"randomized_hopping", "kismet.channels.randomized", single},
        {"range_file", "range.file", single},
        {"range_max_km", "range.max_km", multi},
        {"range_save", "range.save", single},
        {"range_tracking", "range.enabled", single},
        {"remote_capture_allow_http_auth", "kismet.remote_capture.allow_http_auth", single},
        {"remote_capture_enabled", "kismet.remote_capture.enabled", single},
        {"remote_capture_listen", "kismet.remote_capture.listen", single},
        {"remote_capture_port", "kismet.remote_capture.port", single},
        {"retry_on_source_error", "kismet.sources.retry", single},
        {"rtl433_track_last", "rtl433.track_last", single},
        {"server_description", "kismet.server.description", single},
        {"server_location", "kismet.server.location", single},
        {"server_name", "kismet.server.name", single},
        {"server_uuid", "kismet.server.uuid", single},
        {"servername", "kismet.server.name", single, false},
        {"source", "kismet.source", multi},
        {"source_launch_delay", "kismet.sources.launch_delay", single},
        {"source_launch_group", "kismet.sources.launch_group", single},
        {"source_retry_max_delay", "kismet.sources.retry_max_delay", single},
        {"source_stagger_threshold", "kismet.sources.stagger_threshold", single},
        {"split_source_hopping", "kismet.channels.split", single},
        {"ssidcanary", "alerts.ssidcanary.rule", multi},
        {"system_thermal_history", "environment.history", single, false},
        {"system_thermal_max_sensors", "environment.sensors.max", single, false},
        {"tcp_buffer_kb", "kismet.remote_capture.tcp_buffer_kb", single},
        {"track_device_phy_views", "tracker.views.phy", single},
        {"track_device_rrds", "tracker.devices.rrds", single},
        {"track_device_seenby_views", "tracker.views.seenby", single},
        {"tracker_device_packets", "tracker.devices.timeout_packets", single},
        {"tracker_device_presize", "tracker.devices.presize", single},
        {"tracker_device_timeout", "tracker.devices.timeout", single},
        {"tracker_max_devices", "tracker.devices.max", single},
        {"uav_match", "uav.match", multi},
        {"ulimit_mbytes", "kismet.ulimit_mb", single},
        {"webhook_endpoint", "webhooks.endpoint", multi},
        {"webhook_global_rate", "webhooks.global_rate", single},
        {"webhook_max_tracked", "webhooks.max_tracked", single},
        {"wepkey", "dot11.wepkey", multi},
        {"wigle_log_throttle", "logging.wiglecsv.throttle", single},
        {"wired_dhcp_names", "wired.dhcp_names", single},
        {"wired_flow_full", "wired.flows.full", single},
        {"wired_flow_history_idle", "wired.flows.history.idle", single},
        {"wired_flow_history_max", "wired.flows.history.max", single},
        {"wired_flow_history_min_packets", "wired.flows.history.min_packets", single},
        {"wired_flow_tcp_closed_timeout", "wired.flows.tcp_closed_timeout", single},
        {"wired_flow_tcp_timeout", "wired.flows.tcp_timeout", single},
        {"wired_flow_udp_timeout", "wired.flows.udp_timeout", single},
        {"wired_learn_remote_ips", "wired.learn_remote_ips", single},
        {"wired_max_devices", "wired.devices.max", single},
        {"wired_max_flows", "wired.flows.max", single},
        {"wired_new_device_rate", "wired.devices.new_rate", single},
        {"zigbee_alert_backlog", "zigbee.alert_backlog", single},
        {"zigbee_key", "zigbee.key", multi},
        {"zigbee_show_keys", "zigbee.show_keys", single},
    });

    template<size_t N>
    constexpr bool legacy_names_sorted_unique(const std::array<config_name_alias, N>& t) {
        for (size_t i = 1; i < N; i++) {
            if (!(t[i - 1].legacy < t[i].legacy))
                return false;
        }

        return true;
    }
}

inline constexpr const auto& config_name_aliases = config_names_detail::aliases;

static_assert(config_names_detail::legacy_names_sorted_unique(config_name_aliases),
        "config_name_aliases must be sorted by old name, with no old name listed twice");

// The row for an old option name, or nullopt.  Names are lowercase, so the caller lowercases
// the key first.  The views in the row point into the table, never into the argument.
[[nodiscard]] constexpr std::optional<config_name_alias> find_legacy_config_name(std::string_view key) noexcept {
    auto i = std::lower_bound(config_name_aliases.begin(), config_name_aliases.end(), key,
            [](const config_name_alias& a, std::string_view k) { return a.legacy < k; });

    if (i == config_name_aliases.end() || i->legacy != key)
        return std::nullopt;

    return *i;
}

// The preferred row for a namespaced name, or nullopt
[[nodiscard]] constexpr std::optional<config_name_alias> find_config_name(std::string_view name) noexcept {
    for (const auto& a : config_name_aliases) {
        if (a.name == name && a.preferred)
            return a;
    }

    return std::nullopt;
}

// The old name for a namespaced name, for messages and saved files; a view into the table
[[nodiscard]] constexpr std::optional<std::string_view> legacy_config_name(std::string_view name) noexcept {
    if (auto a = find_config_name(name))
        return a->legacy;

    return std::nullopt;
}

namespace config_names_detail {
    // Options an override adds its values to instead of replacing them.  dot11.hide_data is on
    // when any value is true, so a site file or --override can turn it on but never off.
    inline constexpr auto override_appends = std::to_array<std::string_view>({
        "dot11.hide_data",
    });

    template<size_t N>
    constexpr bool names_are_lists(const std::array<std::string_view, N>& t) {
        for (const auto& n : t) {
            const auto a = find_config_name(n);

            if (!a || a->kind != config_name_kind::multi)
                return false;
        }

        return true;
    }
}

static_assert(config_names_detail::names_are_lists(config_names_detail::override_appends),
        "an option overrides append to must be a list in config_name_aliases");

// True when an override adds to the namespaced option instead of replacing it
[[nodiscard]] constexpr bool config_override_appends(std::string_view name) noexcept {
    const auto& t = config_names_detail::override_appends;
    return std::find(t.begin(), t.end(), name) != t.end();
}

// Option names in a tree group: 1-64 of [a-z0-9_], starting with a letter
inline constexpr size_t max_config_group_option_len = 64;

[[nodiscard]] constexpr bool config_group_option_name_valid(std::string_view in_name) noexcept {
    if (in_name.empty() || in_name.size() > max_config_group_option_len)
        return false;

    if (in_name[0] < 'a' || in_name[0] > 'z')
        return false;

    for (const auto c : in_name) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    }

    return true;
}

inline constexpr size_t max_config_group_options = 4;

// How the tree groups under one root are read
struct config_group_root {
    std::string_view name;
    // <root>.<label>=<header> adds name=<label> when the group sets no name (sources, GPS)
    bool label_names = false;
    // <root>.<label>.<option> lines make a group alone, as if a bare root line stood at the
    // first of them; a root line is optional
    bool implicit_root = false;
    // The option names a group may set, sorted; none listed allows any valid name
    std::array<std::string_view, max_config_group_options> options{};
    // A group line that can't be read (a bad label or option, an empty value, too long) stops
    // Kismet, as a bad one-line value of the root does, instead of leaving the group out
    bool reject_fatal = false;

    [[nodiscard]] constexpr bool any_option() const noexcept {
        return options[0].empty();
    }

    [[nodiscard]] constexpr bool allows_option(std::string_view in_name) const noexcept {
        if (any_option())
            return true;

        // Empty entries are never copied; gcc 12 can't in a constant expression
        for (size_t i = 0; i < options.size(); i++) {
            if (!options[i].empty() && options[i] == in_name)
                return true;
        }

        return false;
    }
};

// Options read as definitions through config_file::fetch_opt_definitions: header:key=value,...
// lines, and alerts.rate's NAME,limit,burst (alert_config.h).  They may also be written as tree
// groups (kismet.source.<label>.<option>=...), so they are the documented exceptions to "a name
// is a leaf or a namespace": the keys under them are definition data, never option names, and no
// name in the table may sit under one.
//
// Sorted by name; columns are name, label_names, implicit_root, options, reject_fatal
inline constexpr auto config_group_roots = std::to_array<config_group_root>({
    {"alerts.apspoof.rule", false, true, {"ssid", "validmacs"}, true},  // the label is the rule name
    {"alerts.rate", false, true, {"burst", "limit"}, true},             // the label is the alert name
    {"alerts.ssidcanary.rule", false, true, {"ssid"}, true},            // the label is the rule name
    {"kismet.gps", true, false, {}},
    {"kismet.source", true, false, {}},
});

// The rules a group root had before they were per root: any option, a root line required, and
// a valued root line names the definition
inline constexpr config_group_root default_config_group_rules{"", true, false, {}};

// The row of a group root in config_group_roots, or nullopt
[[nodiscard]] constexpr std::optional<size_t> config_group_root_index(std::string_view name) noexcept {
    for (size_t i = 0; i < config_group_roots.size(); i++) {
        if (config_group_roots[i].name == name)
            return i;
    }

    return std::nullopt;
}

namespace config_names_detail {
    template<size_t N>
    constexpr bool names_are_lists(const std::array<config_group_root, N>& t) {
        for (const auto& r : t) {
            const auto a = find_config_name(r.name);

            if (!a || a->kind != config_name_kind::multi)
                return false;
        }

        return true;
    }

    template<size_t N>
    constexpr bool group_roots_sorted(const std::array<config_group_root, N>& t) {
        for (size_t i = 1; i < N; i++) {
            if (!(t[i - 1].name < t[i].name))
                return false;
        }

        return true;
    }

    // Each list is sorted valid option names, with no empty entry before a name; a root whose
    // label adds name= lists name, so the name it adds is one a group may set
    constexpr bool group_root_options_valid(const config_group_root& r) {
        if (r.label_names && !r.allows_option("name"))
            return false;

        bool ended = false;

        // By reference: gcc 12 can't copy an empty (value-initialized) entry in a constant expression
        for (size_t i = 0; i < r.options.size(); i++) {
            const auto& o = r.options[i];

            if (o.empty()) {
                ended = true;
                continue;
            }

            if (ended || !config_group_option_name_valid(o))
                return false;

            if (i > 0 && !(r.options[i - 1] < o))
                return false;
        }

        return true;
    }

    // No root is under another, or a group of one would be read as an option of the other
    template<size_t N>
    constexpr bool group_roots_disjoint(const std::array<config_group_root, N>& t) {
        for (const auto& a : t) {
            for (const auto& b : t) {
                if (a.name.size() > b.name.size() && a.name.substr(0, b.name.size()) == b.name &&
                        a.name[b.name.size()] == '.')
                    return false;
            }
        }

        return true;
    }

    template<size_t N>
    constexpr bool group_root_options_all_valid(const std::array<config_group_root, N>& t) {
        for (const auto& r : t) {
            if (!group_root_options_valid(r))
                return false;
        }

        return true;
    }
}

static_assert(config_names_detail::names_are_lists(config_group_roots),
        "a group root must be a list in config_name_aliases");
static_assert(config_names_detail::group_roots_sorted(config_group_roots),
        "config_group_roots must be sorted by name, with no name twice");
static_assert(config_names_detail::group_root_options_all_valid(config_group_roots),
        "a group root's options must be sorted valid option names, empty entries last");
static_assert(config_names_detail::group_roots_disjoint(config_group_roots),
        "a group root may not sit under another");

#endif
