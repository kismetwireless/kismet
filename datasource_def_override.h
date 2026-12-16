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

#ifndef __DATASOURCE_DEF_OVERRIDE_H__
#define __DATASOURCE_DEF_OVERRIDE_H__

#include "config.h"

#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Source-definition overrides set through the update_definition route, and what a cleared one
// reverts to.  An override is written into the options, and a local source re-opens with the
// definition written back from them, so the override value is all they hold; each keeps the key's value
// from before it (its base) to put back.  No Kismet state, so the unit tests build it alone.
namespace datasource_def_override {
    using opt_map = std::map<std::string, std::string>;

    struct entry {
        std::string value;
        // The key's value before the first override; nullopt when the definition had none
        std::optional<std::string> base;
    };

    using override_map = std::map<std::string, entry>;

    struct cleared {
        std::string key;
        // What the definition holds now; nullopt when the key is gone from it
        std::optional<std::string> restored;
        // What it held before the clear
        std::optional<std::string> previous;
    };

    // Option names in a clear list; longer than any option the route takes
    inline constexpr size_t clear_key_max_len = 32;

    constexpr bool valid_clear_key(std::string_view in_key) {
        return !in_key.empty() && in_key.length() <= clear_key_max_len;
    }

    inline std::optional<std::string> lookup(const opt_map& in_opts, const std::string& in_key) {
        const auto o = in_opts.find(in_key);

        if (o == in_opts.end())
            return std::nullopt;

        return o->second;
    }

    // Overrides in_key in the options too, so the definition written from them shows it; a
    // later override of the same key keeps the first one's base
    inline void set(override_map& io_overrides, opt_map& io_opts, const std::string& in_key,
            const std::string& in_value) {
        auto [e, added] = io_overrides.try_emplace(in_key);

        if (added)
            e->second.base = lookup(io_opts, in_key);

        e->second.value = in_value;
        io_opts[in_key] = in_value;
    }

    // A clear list as applied: duplicates dropped, in order
    inline std::vector<std::string> unique_keys(std::vector<std::string> in_keys) {
        std::sort(in_keys.begin(), in_keys.end());
        in_keys.erase(std::unique(in_keys.begin(), in_keys.end()), in_keys.end());
        return in_keys;
    }

    // A remote helper sends its own definition on every connect, before the overrides are
    // folded over it: that is each overridden key's base from then on
    inline void refresh_bases(override_map& io_overrides, const opt_map& in_incoming) {
        for (auto& [k, e] : io_overrides)
            e.base = lookup(in_incoming, k);
    }

    inline void fold(opt_map& io_opts, const override_map& in_overrides) {
        for (const auto& [k, e] : in_overrides)
            io_opts[k] = e.value;
    }

    inline std::vector<std::string> keys(const override_map& in_overrides) {
        std::vector<std::string> r;
        r.reserve(in_overrides.size());

        for (const auto& [k, e] : in_overrides)
            r.push_back(k);

        return r;
    }

    // Drops the override and puts its base back into the options; nullopt when in_key isn't
    // overridden, which changes nothing
    inline std::optional<cleared> clear(override_map& io_overrides, opt_map& io_opts,
            const std::string& in_key) {
        auto e = io_overrides.find(in_key);

        if (e == io_overrides.end())
            return std::nullopt;

        cleared r{in_key, std::move(e->second.base), lookup(io_opts, in_key)};
        io_overrides.erase(e);

        if (r.restored.has_value())
            io_opts[in_key] = *r.restored;
        else
            io_opts.erase(in_key);

        return r;
    }

    inline std::vector<cleared> clear_all(override_map& io_overrides, opt_map& io_opts) {
        std::vector<cleared> r;
        r.reserve(io_overrides.size());

        while (!io_overrides.empty()) {
            const auto k = io_overrides.begin()->first;

            if (auto c = clear(io_overrides, io_opts, k); c.has_value())
                r.push_back(std::move(*c));
        }

        return r;
    }
}

#endif
