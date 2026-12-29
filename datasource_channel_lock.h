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

#ifndef __DATASOURCE_CHANNEL_LOCK_H__
#define __DATASOURCE_CHANNEL_LOCK_H__

#include "config.h"

#include <cmath>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The channel or hop pattern a source was last told and accepted, kept apart from what the
// capture tool reports so a re-open, error retry or remote reconnect can put it back.  No
// Kismet state, so the unit tests build it alone.
namespace datasource_channel_lock {
    enum class kind : uint8_t { none = 0, fixed = 1, hop = 2 };

    struct request {
        kind k = kind::none;
        std::string channel;
        double rate = 0;
        bool shuffle = false;
        unsigned int offset = 0;
        std::vector<std::string> hop_list;
    };

    // kis_external_interface::capture_channel_max_len
    inline constexpr size_t channel_max_len = 128;

    // A set_channel string that is a channel, not a key=value runtime setting (cellat strategy=,
    // celldiag and file settings, linux_bluetooth probe=); empty or over the cap is neither
    inline std::optional<request> fixed_request(std::string_view in_channel,
            size_t in_max_len = channel_max_len) {
        if (in_channel.empty() || in_channel.length() > in_max_len ||
                in_channel.find('=') != std::string_view::npos)
            return std::nullopt;

        request r;
        r.k = kind::fixed;
        r.channel = std::string(in_channel);
        return r;
    }

    inline std::optional<request> hop_request(double in_rate, const std::vector<std::string>& in_list,
            bool in_shuffle, unsigned int in_offset) {
        if (!std::isfinite(in_rate) || in_rate <= 0 || in_list.empty())
            return std::nullopt;

        request r;
        r.k = kind::hop;
        r.rate = in_rate;
        r.shuffle = in_shuffle;
        r.offset = in_offset;
        r.hop_list = in_list;
        return r;
    }

    enum class restore_action : uint8_t {
        // Let the tracker decide hopping and split the source with its peers
        decide_hopping,
        send_fixed,
        send_hop,
        // No request: send the reported hop pattern or channel again, as before requests
        resend_reported_hop,
        resend_reported_channel,
        none
    };

    // What a re-open restores.  A request comes first; a fixed one only for types that restore
    // their own fixed channel (cellat keeps its band lock itself), and neither when the capture
    // tool takes no channel changes (an old rtl433 tool): the request is kept for a later one.
    // Without one, a source whose hopping was never decided gets that decided, otherwise its
    // reported state is sent again.
    constexpr restore_action plan_restore(kind in_request, bool in_chanctl, bool in_hop_calculated,
            bool in_can_hop, bool in_restores_fixed, bool in_reported_hopping, bool in_reported_channel_set) {
        if (in_chanctl && in_request == kind::fixed && in_restores_fixed)
            return restore_action::send_fixed;

        if (in_chanctl && in_request == kind::hop)
            return restore_action::send_hop;

        if (!in_hop_calculated && in_can_hop)
            return restore_action::decide_hopping;

        if (in_reported_hopping)
            return restore_action::resend_reported_hop;

        if (in_reported_channel_set)
            return restore_action::resend_reported_channel;

        return restore_action::none;
    }

    // A known remote reconnecting: a fixed request is restored as it is; otherwise the source
    // is split with its peers again (they may have changed), using its hop request if it has one
    constexpr bool remote_reconnect_restores(kind in_request, bool in_restores_fixed) {
        return in_request == kind::fixed && in_restores_fixed;
    }

    // Definition options the tracker decides hopping and the channel split from
    inline constexpr std::string_view hop_definition_keys[] = {
        "channel_hop", "channel_hoprate", "channels", "channel", "add_channels",
        "block_channels", "split_same_sources", "its"
    };

    // in_key in lower case, as definition options are kept
    constexpr bool is_hop_definition_key(std::string_view in_key) {
        for (const auto& k : hop_definition_keys)
            if (k == in_key)
                return true;

        return false;
    }

    // Just the hop options of a parsed definition (lower-case keys)
    inline std::map<std::string, std::string> hop_options(const std::map<std::string, std::string>& in_opts) {
        std::map<std::string, std::string> ret;

        for (const auto& k : hop_definition_keys) {
            const auto i = in_opts.find(std::string(k));

            if (i != in_opts.end())
                ret.emplace(i->first, i->second);
        }

        return ret;
    }

    // A hop option differs between two parsed definitions (lower-case keys); a missing option
    // is the same as an empty one
    inline bool hop_options_changed(const std::map<std::string, std::string>& in_before,
            const std::map<std::string, std::string>& in_after) {
        const auto value = [](const std::map<std::string, std::string>& m, std::string_view k) {
            const auto i = m.find(std::string(k));
            return i == m.end() ? std::string() : i->second;
        };

        for (const auto& k : hop_definition_keys)
            if (value(in_before, k) != value(in_after, k))
                return true;

        return false;
    }

    // Whether a channel split run again for a source that was already split (the hop group
    // re-split when its capture tool never syncs) may hop it: not once it was set to a fixed
    // channel, nor when it no longer hops, or the user's lock is replaced
    constexpr bool resplit_allowed(kind in_request, bool in_hopping) {
        return in_request != kind::fixed && in_hopping;
    }

    // Restores of one request, by its generation, that didn't work.  The request is dropped on
    // the second refusal in a row, or before a fourth attempt when three in a row went unanswered
    // (the capture tool exited, errored or timed out instead of refusing): a one-off failure keeps
    // it, and a device that can't take it any more stops failing every retry.  An accepted
    // restore resets both counts.  Not thread safe: the owner serializes calls (a datasource
    // holds its ext_mutex).
    class restore_refusals {
    public:
        static constexpr unsigned int refusals_to_clear = 2;
        static constexpr unsigned int attempts_to_clear = 3;

        // A restore of this generation is about to be sent; true when it should be dropped
        // instead, as the last attempts_to_clear were never accepted
        bool attempt(uint64_t in_gen) {
            select(in_gen);

            if (attempts >= attempts_to_clear)
                return true;

            attempts++;
            return false;
        }

        // True when the request of this generation should be dropped now
        bool refused(uint64_t in_gen) {
            select(in_gen);

            if (refusals < refusals_to_clear)
                refusals++;

            return refusals >= refusals_to_clear;
        }

        void accepted(uint64_t in_gen) {
            if (in_gen == gen) {
                refusals = 0;
                attempts = 0;
            }
        }

    private:
        void select(uint64_t in_gen) {
            if (in_gen != gen) {
                gen = in_gen;
                refusals = 0;
                attempts = 0;
            }
        }

        uint64_t gen = 0;
        unsigned int refusals = 0;
        unsigned int attempts = 0;
    };
}

#endif
