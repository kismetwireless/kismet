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

#include "config.h"

#include <algorithm>

#include "datasource_catalog.h"
#include "datasource_hwid.h"
#include "fmt.h"
#include "list_sources_output.h"
#include "nlohmann/json.hpp"
#include "util.h"

namespace {
    using list_sources::display_text;
    using list_sources::helper_result;

    // Lines of a tool's stderr shown with --verbose
    constexpr size_t max_stderr_lines = 20;

    std::string join_types(const std::vector<const helper_result *>& rs) {
        std::string r;
        for (const auto *h : rs) {
            if (!r.empty())
                r += ", ";
            r += h->type;
        }
        return r;
    }

    std::string refused_line(const helper_result& r) {
        return fmt::format("{} interface(s) left out: their name, flags or capture interface isn't printable text",
                r.n_refused);
    }

    void append_stderr(std::string& out, const helper_result& r, std::string_view indent) {
        size_t lines = 0;
        std::string_view rest = r.stderr_text;

        while (!rest.empty() && lines < max_stderr_lines) {
            auto nl = rest.find('\n');
            auto line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view() : rest.substr(nl + 1);
            if (line.empty())
                continue;
            out += fmt::format("{}{}\n", indent, display_text(line));
            lines++;
        }

        if (!rest.empty() || r.n_stderr_dropped > 0)
            out += fmt::format("{}(more output not shown)\n", indent);
    }

    void append_messages(std::string& out, const helper_result& r, std::string_view indent) {
        for (const auto& m : r.messages)
            out += fmt::format("{}{}\n", indent, display_text(m));
        if (r.n_messages_dropped > 0)
            out += fmt::format("{}({} more messages not shown)\n", indent, r.n_messages_dropped);
    }
}

namespace list_sources {

std::string display_text(std::string_view in) {
    return munge_to_display(in, display_text_max);
}

void drop_excluded_interfaces(helper_result& result, const std::vector<std::string>& excluded) {
    if (excluded.empty())
        return;

    std::erase_if(result.ifaces, [&excluded](const kis_listreport_iface& i) {
        for (const auto& e : excluded) {
            if (!e.empty() && (i.iface == e || (i.capif && *i.capif == e)))
                return true;
        }
        return false;
    });
}

std::string render_json(const std::vector<helper_result>& results) {
    auto arr = nlohmann::json::array();

    for (const auto& r : results) {
        // As the server keys them; the key is this run's, so keys match only within one output
        const auto hw_group = datasource_hwid::key_group(datasource_catalog_hw_share_group(r.type), r.type);

        for (const auto& i : r.ifaces) {
            // Split as kis_datasource_interface::populate does: on commas, empty tokens dropped
            auto opts = nlohmann::json::array();
            for (const auto& o : str_tokenize(i.flags, ","))
                if (!o.empty())
                    opts.push_back(o);

            nlohmann::json driver = {
                {"kismet.datasource.driver.type", r.type},
                {"kismet.datasource.driver.description", r.description},
            };

            arr.push_back({
                {"kismet.datasource.probed.interface", i.iface},
                {"kismet.datasource.probed.capture_interface", i.capif.value_or("")},
                {"kismet.datasource.probed.options_vec", std::move(opts)},
                {"kismet.datasource.probed.in_use_uuid", std::string(unused_uuid)},
                {"kismet.datasource.probed.hardware", i.hardware.value_or("")},
                {"kismet.datasource.probed.datasource_version", r.version},
                {"kismet.datasource.probed.hw_key", i.hw_id ? datasource_hwid::hw_key(hw_group, *i.hw_id) : std::string{}},
                {"kismet.datasource.type_driver", std::move(driver)},
            });
        }
    }

    return arr.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
}

std::string render_human(const std::vector<helper_result>& results, bool verbose) {
    std::string out;
    std::vector<const helper_result *> no_devices, not_installed, excluded, problems;
    size_t n_ifaces = 0;

    for (const auto& r : results) {
        switch (r.result) {
            case outcome::not_installed:
                not_installed.push_back(&r);
                continue;
            case outcome::excluded:
                excluded.push_back(&r);
                continue;
            case outcome::ok:
                if (r.ifaces.empty())
                    no_devices.push_back(&r);
                break;
            default:
                break;
        }

        if (outcome_is_failure(r.result) || r.n_refused > 0)
            problems.push_back(&r);

        if (r.ifaces.empty())
            continue;

        n_ifaces += r.ifaces.size();

        out += fmt::format("{}  {} ({}{}{})\n", r.type, r.description, r.binary,
                r.version.empty() ? "" : " ", display_text(r.version));

        size_t width = 0;
        for (const auto& i : r.ifaces)
            width = std::max(width, display_text(i.iface).size());
        width = std::min<size_t>(width, 24);

        for (const auto& i : r.ifaces) {
            const auto name = display_text(i.iface);
            out += fmt::format("    {:<{}}", name, width);
            if (i.capif && !i.capif->empty() && *i.capif != i.iface)
                out += fmt::format("  capture: {}", display_text(*i.capif));
            if (i.hardware && !i.hardware->empty())
                out += fmt::format("  hardware: {}", display_text(*i.hardware));
            out += fmt::format("  source: {}:type={}\n", name, r.type);
        }

        if (verbose && !r.messages.empty())
            append_messages(out, r, "    | ");
    }

    if (n_ifaces == 0)
        out += "No interfaces found.\n";

    if (!no_devices.empty())
        out += fmt::format("No devices: {}\n", join_types(no_devices));

    if (!not_installed.empty()) {
        if (verbose)
            out += fmt::format("Not installed: {}\n", join_types(not_installed));
        else
            out += fmt::format("Not installed: {} type(s) (-v to show)\n", not_installed.size());
    }

    if (verbose && !excluded.empty())
        out += fmt::format("Excluded: {}\n", join_types(excluded));

    if (!problems.empty()) {
        out += "Problems:\n";
        for (const auto *r : problems) {
            if (outcome_is_failure(r->result))
                out += fmt::format("  {}: {}\n", r->type, display_text(r->reason));
            if (r->n_refused > 0)
                out += fmt::format("  {}: {}\n", r->type, refused_line(*r));
            if (verbose && outcome_is_failure(r->result)) {
                if (r->ifaces.empty())
                    append_messages(out, *r, "    | ");
                append_stderr(out, *r, "    > ");
            }
        }
    }

    return out;
}

std::string render_status(const std::vector<helper_result>& results, bool verbose) {
    std::string out;

    for (const auto& r : results) {
        const bool failed = outcome_is_failure(r.result);

        if (failed || (verbose && r.result != outcome::excluded && r.result != outcome::not_installed))
            out += fmt::format("{}: {}{}{}{}\n", r.type, outcome_name(r.result),
                    r.result == outcome::ok ? fmt::format(", {} interface(s)", r.ifaces.size()) : "",
                    r.reason.empty() ? "" : ": ", display_text(r.reason));
        else if (verbose)
            out += fmt::format("{}: {}\n", r.type, outcome_name(r.result));

        if (r.n_refused > 0)
            out += fmt::format("{}: {}\n", r.type, refused_line(r));

        if (verbose) {
            append_messages(out, r, "    | ");
            append_stderr(out, r, "    > ");
        }
    }

    return out;
}

}
