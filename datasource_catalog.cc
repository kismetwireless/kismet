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

#include "datasource_catalog.h"

namespace {
    constexpr size_t not_found = static_cast<size_t>(-1);

    std::string quoted(std::string_view s) {
        std::string r = "'";
        r.append(s);
        r += "'";
        return r;
    }

    const char *bool_text(bool b) {
        return b ? "true" : "false";
    }

    // The first registered entry of type t before position end, or not_found
    size_t find_registered(const std::vector<datasource_catalog_observed>& registered, std::string_view t,
            size_t end) {
        for (size_t i = 0; i < end && i < registered.size(); i++)
            if (registered[i].type == t)
                return i;
        return not_found;
    }

    size_t find_catalog(const datasource_catalog_entry *catalog, size_t catalog_len, std::string_view t,
            size_t end) {
        for (size_t i = 0; i < end && i < catalog_len; i++)
            if (catalog[i].type == t)
                return i;
        return not_found;
    }
}

std::vector<std::string> datasource_catalog_mismatches(const std::vector<datasource_catalog_observed>& registered,
        const datasource_catalog_entry *catalog, size_t catalog_len) {
    std::vector<std::string> r;
    bool same_set = true;

    if (catalog == nullptr)
        catalog_len = 0;

    for (size_t i = 0; i < registered.size(); i++) {
        const auto& reg = registered[i];

        if (find_registered(registered, reg.type, i) != not_found) {
            r.push_back("type " + quoted(reg.type) + " is registered more than once");
            same_set = false;
            continue;
        }

        auto ci = find_catalog(catalog, catalog_len, reg.type, catalog_len);
        if (ci == not_found) {
            r.push_back("type " + quoted(reg.type) + " is registered but not in the catalog");
            same_set = false;
            continue;
        }

        const auto& cat = catalog[ci];

        if (reg.binary != cat.binary)
            r.push_back("type " + quoted(reg.type) + ": helper " + quoted(reg.binary) +
                    " registered, catalog has " + quoted(cat.binary));

        if (reg.list_capable != cat.list_capable)
            r.push_back("type " + quoted(reg.type) + ": list_capable " + bool_text(reg.list_capable) +
                    " registered, catalog has " + bool_text(cat.list_capable));

        if (reg.description != cat.description)
            r.push_back("type " + quoted(reg.type) + ": description \"" + reg.description +
                    "\" registered, catalog has \"" + std::string(cat.description) + "\"");

        const auto group = datasource_catalog_hw_share_group(reg.type);
        if (reg.hw_share_group != group)
            r.push_back("type " + quoted(reg.type) + ": hw_share_group " + quoted(reg.hw_share_group) +
                    " registered, catalog has " + quoted(group));
    }

    for (size_t i = 0; i < catalog_len; i++) {
        if (find_catalog(catalog, catalog_len, catalog[i].type, i) != not_found) {
            r.push_back("type " + quoted(catalog[i].type) + " is in the catalog more than once");
            same_set = false;
            continue;
        }

        if (find_registered(registered, catalog[i].type, registered.size()) == not_found) {
            r.push_back("type " + quoted(catalog[i].type) + " is in the catalog but not registered");
            same_set = false;
        }
    }

    // With the same types on both sides, name the first one out of place
    if (!same_set)
        return r;

    for (size_t i = 0; i < registered.size(); i++) {
        if (registered[i].type == catalog[i].type)
            continue;

        auto ci = find_catalog(catalog, catalog_len, registered[i].type, catalog_len);
        r.push_back("type " + quoted(registered[i].type) + " is registered at position " + std::to_string(i + 1) +
                ", catalog has it at " + std::to_string(ci + 1));
        break;
    }

    return r;
}
