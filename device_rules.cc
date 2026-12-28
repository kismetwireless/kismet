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
#include <array>
#include <chrono>
#include <deque>
#include <fstream>
#include <string_view>
#include <sstream>
#include <unordered_set>

#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alertracker.h"
#include "configfile.h"
#include "device_rules.h"
#include "devicetracker_view_search.h"
#include "devicetracker_view_workers.h"
#include "entrytracker.h"
#include "messagebus.h"
#include "packetchain.h"
#include "timetracker.h"
#include "util.h"

namespace {

constexpr size_t max_rules_text = 256 * 1024;

// Rule names are at most 64 characters; this is far more disabled rules than rules
// that load
constexpr size_t max_disabled_rules = 4096;
constexpr size_t max_rule_name = 64;

// A rule name as the parser takes one, so the names in the disabled file are plain
bool plain_rule_name(const std::string& n) {
    if (n.empty() || n.size() > max_rule_name)
        return false;
    for (auto c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return false;
    return true;
}
constexpr size_t max_views = 256;
// Parked views stay allocated, since their http routes capture them
constexpr size_t max_parked_views = 4096;
constexpr size_t max_distinct_tags = 1024;
constexpr unsigned int max_nesting = 4;
constexpr const char *api_origin = "api";

// Device list filters and sorts
constexpr size_t max_query_text = 16 * 1024;
constexpr size_t max_text_fields = 64;
constexpr size_t max_query_cache = 16;

using namespace devicerules;

tracker_element *deref_alias(tracker_element *e) {
    while (e != nullptr && e->get_type() == tracker_type::tracker_alias)
        e = static_cast<tracker_element_alias *>(e)->get().get();
    return e;
}

// For in_baseline(); set while the device rules exist
device_tracker *rules_devicetracker = nullptr;

// A config time such as 10, 30s, 5m, 2h or 1d, in seconds; a bad or out of range value
// is reported and the default used.  0 is allowed only when allow_off.
unsigned int config_seconds(const char *key, unsigned int def, unsigned int lo, unsigned int hi,
        bool allow_off) {
    auto text = Globalreg::globalreg->kismet_config->fetch_opt(key);
    if (text.empty())
        return def;

    size_t p = 0;
    uint64_t v = 0;
    while (p < text.size() && text[p] >= '0' && text[p] <= '9' && v <= hi) {
        v = v * 10 + (text[p] - '0');
        p++;
    }

    uint64_t mult = 1;
    if (p + 1 == text.size()) {
        switch (text[p]) {
            case 's': mult = 1; break;
            case 'm': mult = 60; break;
            case 'h': mult = 3600; break;
            case 'd': mult = 86400; break;
            default: mult = 0; break;
        }
        p++;
    }

    const bool ok = p > 0 && p == text.size() && mult != 0 && v <= hi && v * mult <= hi &&
        ((v == 0 && allow_off) || v * mult >= lo);

    if (!ok) {
        _MSG_ERROR("Invalid {}={}, expected a time from {}s to {}s{}; using {}s", key, text, lo, hi,
                allow_off ? " or 0" : "", def);
        return def;
    }

    return static_cast<unsigned int>(v * mult);
}

// Day presence record: the newest day with packets (days since the epoch) in the high 32
// bits, and a bit for each of the 32 days up to it in the low 32, bit 0 the newest
constexpr unsigned int presence_days = 32;
constexpr unsigned int active_window_days = 7;

uint64_t mark_day(uint64_t rec, int64_t day) {
    if (day < 0 || day > (int64_t) UINT32_MAX)
        return rec;

    const auto d = (uint64_t) day;
    if (rec == 0)
        return (d << 32) | 1;

    const uint64_t newest = rec >> 32;
    uint64_t bits = rec & 0xFFFFFFFFULL;

    if (d > newest) {
        const uint64_t shift = d - newest;
        bits = shift >= presence_days ? 0 : (bits << shift) & 0xFFFFFFFFULL;
        return (d << 32) | bits | 1;
    }

    if (newest - d < presence_days)
        bits |= 1ULL << (newest - d);

    return (newest << 32) | bits;
}

// Days of the week up to now with packets
int64_t active_days(uint64_t rec, int64_t now) {
    if (rec == 0 || now < 0)
        return 0;

    const int64_t today = now / 86400;
    const int64_t newest = (int64_t) (rec >> 32);
    int64_t n = 0;

    for (unsigned int i = 0; i < presence_days; i++) {
        if (!(rec & (1ULL << i)))
            continue;
        const int64_t d = newest - i;
        if (d <= today && d > today - (int64_t) active_window_days)
            n++;
    }

    return n;
}

// A whole number at the start of a tag's text, such as a unix time; a fraction after it
// is dropped, and anything else means it isn't a number
bool tag_number(const std::string& s, int64_t& out) {
    size_t i = 0;
    int64_t v = 0;

    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        if (i >= 18)
            return false;
        v = v * 10 + (s[i] - '0');
        i++;
    }

    if (i == 0)
        return false;

    if (i < s.size()) {
        if (s[i] != '.')
            return false;
        for (size_t j = i + 1; j < s.size(); j++)
            if (s[j] < '0' || s[j] > '9')
                return false;
    }

    out = v;
    return true;
}

// A user tag's content, or null; the device must be locked
const std::string *device_tag(kis_tracked_device_base *dev, const std::string& name) {
    auto m = dev->get_tag_map();
    auto t = m->find(name);
    if (t == m->end() || t->second == nullptr || t->second->get_type() != tracker_type::tracker_string)
        return nullptr;
    return &static_cast<tracker_element_string *>(t->second.get())->get();
}

// Device field access over the tracked element tree; the device is locked by the caller
class kismet_env : public env {
public:
    tracker_element *root = nullptr;

    virtual bool load(const field_slot& f, value& out) override {
        if (f.how != derive::none)
            return load_derived(f, out);

        auto e = walk(root, f);
        if (e == nullptr)
            return false;
        if (f.index >= 0)
            return element(e, f.index, out);
        return leaf(e, out);
    }

    virtual bool any(const field_slot& f, bool (*fn)(const value&, const void *), const void *arg) override {
        return fan(root, f, 0, fn, arg, nullptr);
    }

    virtual int64_t count(const field_slot& f) override {
        if (!f.multi) {
            auto e = walk(root, f);
            if (e == nullptr)
                return 0;
            return container_size(e);
        }

        int64_t c = 0;
        fan(root, f, 0, nullptr, nullptr, &c);
        return c;
    }

    virtual bool exists(const field_slot& f) override {
        if (f.how == derive::baseline_mac) {
            auto e = deref_alias(walk(root, f));
            if (e == nullptr || e->get_type() != tracker_type::tracker_mac_addr)
                return false;
            const auto m = static_cast<tracker_element_mac_addr *>(e)->get().longmac;
            return m != 0 && rules_devicetracker != nullptr && rules_devicetracker->mac_in_baseline(m);
        }

        if (!f.key.empty()) {
            auto e = walk(root, f);
            if (e == nullptr || e->get_type() != tracker_type::tracker_string_map)
                return false;
            auto m = static_cast<tracker_element_string_map *>(e);
            return m->find(f.key) != m->end();
        }

        return found(root, f, 0);
    }

    virtual void reset() override {
        holds.clear();
        ipv4_used = 0;
        int_used = 0;
    }

private:
    // Text of IPv4 and integer fields loaded for this device; a deque keeps the buffers
    // in place, so loaded strings stay valid until reset()
    std::deque<std::array<char, 16>> ipv4_bufs;
    size_t ipv4_used = 0;
    std::deque<int_text_buf> int_bufs;
    size_t int_used = 0;

    // Decimal text of an integer element of any width
    static std::string_view int_value_text(tracker_element *e, int_text_buf& buf) {
        switch (e->get_type()) {
            case tracker_type::tracker_int8:
                return int_text(static_cast<tracker_element_int8 *>(e)->get(), buf);
            case tracker_type::tracker_uint8:
                return uint_text(static_cast<tracker_element_uint8 *>(e)->get(), buf);
            case tracker_type::tracker_int16:
                return int_text(static_cast<tracker_element_int16 *>(e)->get(), buf);
            case tracker_type::tracker_uint16:
                return uint_text(static_cast<tracker_element_uint16 *>(e)->get(), buf);
            case tracker_type::tracker_int32:
                return int_text(static_cast<tracker_element_int32 *>(e)->get(), buf);
            case tracker_type::tracker_uint32:
                return uint_text(static_cast<tracker_element_uint32 *>(e)->get(), buf);
            case tracker_type::tracker_int64:
                return int_text(static_cast<tracker_element_int64 *>(e)->get(), buf);
            case tracker_type::tracker_uint64:
                return uint_text(static_cast<tracker_element_uint64 *>(e)->get(), buf);
            default:
                return {};
        }
    }

    // An IPv4 field's value; 0 and anything wider than 32 bits are no address
    static bool ipv4_value(tracker_element *e, uint32_t& out) {
        if (e == nullptr || e->get_type() != tracker_type::tracker_uint64)
            return false;
        const auto v = static_cast<tracker_element_uint64 *>(e)->get();
        if (v == 0 || v > UINT32_MAX)
            return false;
        out = static_cast<uint32_t>(v);
        return true;
    }

    bool load_derived(const field_slot& f, value& out) {
        out = value{};

        auto e = deref_alias(walk(root, f));
        if (e == nullptr)
            return false;

        switch (f.how) {
            case derive::tag_number: {
                if (e->get_type() != tracker_type::tracker_string_map)
                    return false;
                auto m = static_cast<tracker_element_string_map *>(e);
                auto t = m->find(f.key);
                if (t == m->end() || t->second == nullptr ||
                        t->second->get_type() != tracker_type::tracker_string)
                    return false;
                if (!tag_number(static_cast<tracker_element_string *>(t->second.get())->get(), out.i))
                    return false;
                break;
            }
            case derive::hours_active: {
                auto rrd = dynamic_cast<kis_tracked_rrd<> *>(e);
                if (rrd == nullptr)
                    return false;
                out.i = rrd->active_hours(now);
                break;
            }
            case derive::days_active:
                if (e->get_type() != tracker_type::tracker_uint64)
                    return false;
                out.i = active_days(static_cast<tracker_element_uint64 *>(e)->get(), now);
                break;
            case derive::ipv4_text: {
                uint32_t a;
                if (!ipv4_value(e, a))
                    return false;
                if (ipv4_used == ipv4_bufs.size())
                    ipv4_bufs.emplace_back();
                const auto t = ipv4_text(a, ipv4_bufs[ipv4_used++]);
                out.s = t.data();
                out.len = static_cast<uint32_t>(t.size());
                break;
            }
            case derive::int_text: {
                if (int_used == int_bufs.size())
                    int_bufs.emplace_back();
                const auto t = int_value_text(e, int_bufs[int_used]);
                if (t.empty())
                    return false;
                int_used++;
                out.s = t.data();
                out.len = static_cast<uint32_t>(t.size());
                break;
            }
            default:
                return false;
        }

        out.valid = 1;
        return true;
    }

    // Children of lazily built maps only live as long as we hold them
    std::vector<shared_tracker_element> holds;

    // Where each path element was found in its map on the last device.  Devices of a
    // phy lay their fields out alike, so the next lookup usually skips the search.
    // Only ever a guess: stale or shared between rule sets, it is checked before use.
    std::vector<uint16_t> hints;

    // Child i of a field's path
    tracker_element *child(tracker_element *e, const field_slot& f, size_t i) {
        e = deref_alias(e);
        if (e == nullptr || e->get_type() != tracker_type::tracker_map)
            return nullptr;

        const size_t h = (size_t) f.hint + i;
        if (h >= hints.size())
            hints.resize(h + 1 + f.path.size(), 0);

        shared_tracker_element hold;
        auto c = static_cast<tracker_element_map *>(e)->peek_sub(f.path[i], hold, hints[h]);
        if (hold != nullptr)
            holds.push_back(std::move(hold));
        return deref_alias(c);
    }

    // Walk a path with no containers along it
    tracker_element *walk(tracker_element *e, const field_slot& f) {
        for (size_t i = 0; i < f.path.size() && e != nullptr; i++)
            e = child(e, f, i);
        return e;
    }

    static bool leaf(tracker_element *e, value& out) {
        out = value{};

        switch (e->get_type()) {
            case tracker_type::tracker_string: {
                const auto& s = static_cast<tracker_element_string *>(e)->get();
                out.s = s.data();
                out.len = s.size();
                break;
            }
            case tracker_type::tracker_string_pointer: {
                auto s = static_cast<tracker_element_string_ptr *>(e)->get();
                if (s == nullptr)
                    return false;
                out.s = s->data();
                out.len = s->size();
                break;
            }
            case tracker_type::tracker_int8:
                out.i = static_cast<tracker_element_int8 *>(e)->get();
                break;
            case tracker_type::tracker_uint8:
                out.i = static_cast<tracker_element_uint8 *>(e)->get();
                break;
            case tracker_type::tracker_int16:
                out.i = static_cast<tracker_element_int16 *>(e)->get();
                break;
            case tracker_type::tracker_uint16:
                out.i = static_cast<tracker_element_uint16 *>(e)->get();
                break;
            case tracker_type::tracker_int32:
                out.i = static_cast<tracker_element_int32 *>(e)->get();
                break;
            case tracker_type::tracker_uint32:
                out.i = static_cast<tracker_element_uint32 *>(e)->get();
                break;
            case tracker_type::tracker_int64:
                out.i = static_cast<tracker_element_int64 *>(e)->get();
                break;
            case tracker_type::tracker_uint64: {
                auto u = static_cast<tracker_element_uint64 *>(e)->get();
                // Out of the signed range is treated as missing
                if (u > (uint64_t) INT64_MAX)
                    return false;
                out.i = (int64_t) u;
                break;
            }
            case tracker_type::tracker_float:
                out.f = static_cast<tracker_element_float *>(e)->get();
                break;
            case tracker_type::tracker_double:
                out.f = static_cast<tracker_element_double *>(e)->get();
                break;
            case tracker_type::tracker_mac_addr:
                out.m = static_cast<tracker_element_mac_addr *>(e)->get().longmac;
                break;
            default:
                return false;
        }

        out.valid = 1;
        return true;
    }

    // One element of a list of doubles, as lat() and lon() of a [lon, lat] point
    static bool element(tracker_element *e, int index, value& out) {
        out = value{};
        if (e->get_type() == tracker_type::tracker_pair_double) {
            const auto& p = static_cast<tracker_element_pair_double *>(e)->get();
            if (index == 0)
                out.f = p.first;
            else if (index == 1)
                out.f = p.second;
            else
                return false;
        } else if (e->get_type() == tracker_type::tracker_vector_double) {
            auto v = static_cast<tracker_element_vector_double *>(e);
            if (index < 0 || (size_t) index >= v->size())
                return false;
            out.f = (*v)[index];
        } else {
            return false;
        }
        out.valid = 1;
        return true;
    }

    template<typename C, typename F>
    static bool each_value(C *c, F fn) {
        for (const auto& i : *c)
            if (fn(i.second.get()))
                return true;
        return false;
    }

    // Call fn for each element of a container until it returns true
    template<typename F>
    static bool each(tracker_element *c, F fn) {
        switch (c->get_type()) {
            case tracker_type::tracker_vector:
                for (const auto& i : *static_cast<tracker_element_vector *>(c))
                    if (fn(i.get()))
                        return true;
                return false;
            case tracker_type::tracker_int_map:
                return each_value(static_cast<tracker_element_int_map *>(c), fn);
            case tracker_type::tracker_hashkey_map:
                return each_value(static_cast<tracker_element_hashkey_map *>(c), fn);
            case tracker_type::tracker_double_map:
                return each_value(static_cast<tracker_element_double_map *>(c), fn);
            case tracker_type::tracker_string_map:
                return each_value(static_cast<tracker_element_string_map *>(c), fn);
            case tracker_type::tracker_key_map:
                return each_value(static_cast<tracker_element_device_key_map *>(c), fn);
            case tracker_type::tracker_uuid_map:
                return each_value(static_cast<tracker_element_uuid_map *>(c), fn);
            case tracker_type::tracker_mac_map:
                return each_value(static_cast<tracker_element_mac_map *>(c), fn);
            case tracker_type::tracker_macfilter_map:
                return each_value(static_cast<tracker_element_macfilter_map *>(c), fn);
            default:
                return false;
        }
    }

    static bool is_container(tracker_element *c) {
        switch (c->get_type()) {
            case tracker_type::tracker_vector:
            case tracker_type::tracker_int_map:
            case tracker_type::tracker_hashkey_map:
            case tracker_type::tracker_double_map:
            case tracker_type::tracker_string_map:
            case tracker_type::tracker_key_map:
            case tracker_type::tracker_uuid_map:
            case tracker_type::tracker_mac_map:
            case tracker_type::tracker_macfilter_map:
                return true;
            default:
                return false;
        }
    }

    // each(), looking through containers held in a container, as in a map of lists
    template<typename F>
    static bool each_record(tracker_element *c, F fn, unsigned int depth = 0) {
        return each(c, [&](tracker_element *e) {
                e = deref_alias(e);
                if (e == nullptr)
                    return false;
                if (is_container(e))
                    return depth < max_nesting && each_record(e, fn, depth + 1);
                return fn(e);
            });
    }

    static int64_t container_size(tracker_element *c) {
        switch (c->get_type()) {
            case tracker_type::tracker_vector:
                return static_cast<tracker_element_vector *>(c)->size();
            case tracker_type::tracker_vector_string:
                return static_cast<tracker_element_vector_string *>(c)->size();
            case tracker_type::tracker_vector_double:
                return static_cast<tracker_element_vector_double *>(c)->size();
            case tracker_type::tracker_pair_double:
                return 2;
            default: {
                int64_t n = 0;
                each(c, [&n](tracker_element *) { n++; return false; });
                return n;
            }
        }
    }

    // Leaves of a multi path from path element i of e
    bool fan(tracker_element *e, const field_slot& f, size_t i,
            bool (*fn)(const value&, const void *), const void *arg, int64_t *cnt) {
        while (i < f.path.size()) {
            e = child(e, f, i);
            if (e == nullptr)
                return false;

            if (f.fanout[i]) {
                return each_record(e, [&](tracker_element *c) {
                        return fan(c, f, i + 1, fn, arg, cnt);
                    });
            }

            i++;
        }

        if (f.index >= 0) {
            if (cnt != nullptr) {
                (*cnt)++;
                return false;
            }
            value v;
            if (!element(e, f.index, v))
                return false;
            return fn(v, arg);
        }

        // Lists of plain values at the end of the path
        if (e->get_type() == tracker_type::tracker_vector_string) {
            for (const auto& s : *static_cast<tracker_element_vector_string *>(e)) {
                if (cnt != nullptr) {
                    (*cnt)++;
                    continue;
                }
                value v{};
                v.s = s.data();
                v.len = s.size();
                v.valid = 1;
                if (fn(v, arg))
                    return true;
            }
            return false;
        }

        if (e->get_type() == tracker_type::tracker_vector_double) {
            for (const auto& d : *static_cast<tracker_element_vector_double *>(e)) {
                if (cnt != nullptr) {
                    (*cnt)++;
                    continue;
                }
                value v{};
                v.f = d;
                v.valid = 1;
                if (fn(v, arg))
                    return true;
            }
            return false;
        }

        if (e->get_type() == tracker_type::tracker_pair_double) {
            for (int k = 0; k < 2; k++) {
                if (cnt != nullptr) {
                    (*cnt)++;
                    continue;
                }
                value v;
                if (element(e, k, v) && fn(v, arg))
                    return true;
            }
            return false;
        }

        if (cnt != nullptr) {
            (*cnt)++;
            return false;
        }

        // Used before fn returns, so a local buffer will do
        if (f.how == derive::ipv4_text) {
            uint32_t a;
            if (!ipv4_value(e, a))
                return false;
            std::array<char, 16> buf;
            const auto t = ipv4_text(a, buf);
            value v{};
            v.s = t.data();
            v.len = static_cast<uint32_t>(t.size());
            v.valid = 1;
            return fn(v, arg);
        }

        if (f.how == derive::int_text) {
            int_text_buf buf;
            const auto t = int_value_text(e, buf);
            if (t.empty())
                return false;
            value v{};
            v.s = t.data();
            v.len = static_cast<uint32_t>(t.size());
            v.valid = 1;
            return fn(v, arg);
        }

        value v;
        if (!leaf(e, v))
            return false;
        return fn(v, arg);
    }

    bool found(tracker_element *e, const field_slot& f, size_t i) {
        while (i < f.path.size()) {
            e = child(e, f, i);
            if (e == nullptr)
                return false;

            if (f.fanout[i])
                return each_record(e, [&](tracker_element *c) {
                        return found(c, f, i + 1);
                    });

            i++;
        }

        return true;
    }
};

bool is_ipv4_field(const std::string& name) {
    return std::find(std::begin(ipv4_text_fields), std::end(ipv4_text_fields), name) !=
        std::end(ipv4_text_fields);
}

class kismet_resolver : public resolver {
public:
    kismet_resolver(std::shared_ptr<entry_tracker> et) :
        entrytracker{et} { }

    virtual int resolve(const std::string& name, ftype& t) override {
        auto id = entrytracker->get_field_id(name);
        if (id == 0)
            return -1;

        auto inst = entrytracker->get_shared_instance(id);
        if (inst == nullptr)
            return -1;

        switch (inst->get_type()) {
            case tracker_type::tracker_string:
            case tracker_type::tracker_string_pointer:
                t = ftype::string;
                break;
            case tracker_type::tracker_int8:
            case tracker_type::tracker_uint8:
            case tracker_type::tracker_int16:
            case tracker_type::tracker_uint16:
            case tracker_type::tracker_int32:
            case tracker_type::tracker_uint32:
            case tracker_type::tracker_int64:
                t = ftype::integer;
                break;
            case tracker_type::tracker_uint64:
                t = is_ipv4_field(name) ? ftype::ipv4 : ftype::uinteger;
                break;
            case tracker_type::tracker_float:
            case tracker_type::tracker_double:
                t = ftype::real;
                break;
            case tracker_type::tracker_mac_addr:
                t = ftype::mac;
                break;
            case tracker_type::tracker_map:
            // Aliases point at records and are followed as the path is walked
            case tracker_type::tracker_alias:
                t = ftype::map;
                break;
            case tracker_type::tracker_vector:
            case tracker_type::tracker_int_map:
            case tracker_type::tracker_hashkey_map:
            case tracker_type::tracker_double_map:
            case tracker_type::tracker_string_map:
            case tracker_type::tracker_key_map:
            case tracker_type::tracker_uuid_map:
            case tracker_type::tracker_mac_map:
            case tracker_type::tracker_macfilter_map:
                t = ftype::container;
                break;
            case tracker_type::tracker_vector_string:
                t = ftype::string_list;
                break;
            case tracker_type::tracker_vector_double:
            // [lon, lat] points
            case tracker_type::tracker_pair_double:
                t = ftype::real_list;
                break;
            default:
                t = ftype::unsupported;
                break;
        }

        return id;
    }

private:
    std::shared_ptr<entry_tracker> entrytracker;
};

}

// Evaluation state for the timer pass
struct device_rules::pass_state {
    uint32_t gen = 0;
    devicerules::eval_ctx ctx;
    kismet_env env;
    std::vector<uint8_t> out, prev;
    // Per rule: seconds between checks of unchanged devices (0 never), when the next is
    // due, and whether it's due this pass
    std::vector<uint32_t> every;
    std::vector<time_t> next_check;
    std::vector<uint8_t> due;
    std::vector<std::shared_ptr<kis_tracked_device_base>> changed;
    std::vector<baseline_hit> bl_hits;
};

namespace {

// Reads rules from files, directories and config lines into one ruleset.  Only rules
// read from disk at startup may use 'include'; rules from the API never can.
class rules_loader {
public:
    // Rules are parsed into rs, and what was read is recorded in out
    rules_loader(devicerules::ruleset& in_rs, std::vector<device_rules::rules_chunk>& in_out) :
        rs{in_rs}, out{in_out}, total{0} { }

    // Every file read, includes too, has to resolve inside dir; for plugin rules
    void confine_to(const std::string& dir) {
        const auto rp = realpath_string(dir);
        if (!rp)
            throw devicerules::parse_error("can't resolve the directory '" + dir + "': " +
                    kis_strerror_r(errno), 0, 0);
        confine = *rp;
        if (confine.empty() || confine.back() != '/')
            confine += "/";
    }

    // A missing file is skipped when it's optional, and logged otherwise
    void load_file(const std::string& path, bool required) {
        load_path(path, required, 0, out);
    }

    void load_dir(const std::string& path) {
        DIR *dir;
        struct dirent *de;
        struct stat st;
        std::vector<std::string> names;
        constexpr std::string_view ext{".rules"};

        if ((dir = opendir(path.c_str())) == nullptr) {
            if (errno == ENOENT)
                _MSG_INFO("Optional device rules directory not present: {}", path);
            else
                _MSG_ERROR("Could not read device rules directory '{}': {}", path, kis_strerror_r(errno));
            return;
        }

        const auto prefix = (path.length() > 0 && path.back() == '/') ? path : path + "/";

        while ((de = readdir(dir)) != nullptr) {
            std::string_view name{de->d_name};

            // Skip hidden files, which also covers editor swap files
            if (name.length() <= ext.length() || name[0] == '.')
                continue;
            if (name.substr(name.length() - ext.length()) != ext)
                continue;
            if (stat((prefix + de->d_name).c_str(), &st) != 0 || !S_ISREG(st.st_mode))
                continue;

            names.emplace_back(name);
        }

        closedir(dir);

        std::sort(names.begin(), names.end(),
                [](const std::string& a, const std::string& b) {
                    return natural_compare(a, b) < 0;
                });

        if (names.size() > max_dir_files) {
            _MSG_ERROR("Device rules directory '{}' has {} files, only loading the first {}",
                    path, names.size(), max_dir_files);
            names.resize(max_dir_files);
        }

        for (const auto& n : names)
            load_path(prefix + n, true, 0, out);
    }

    // One rule or sort from a config line, without its leading keyword
    void load_line(const config_file::sourced_value& v, devicerules::parse_source::block kind) {
        charge(v.value.size());

        device_rules::rules_chunk chunk;
        chunk.text = v.value;
        chunk.origin = v.file;
        chunk.line_base = v.line > 0 ? v.line - 1 : 0;
        chunk.col_base = v.col > 0 ? v.col - 1 : 0;
        chunk.only = kind;

        devicerules::parse_source src;
        src.origin = chunk.origin;
        src.line_base = chunk.line_base;
        src.col_base = chunk.col_base;
        src.only = kind;
        rs.parse(chunk.text, src);

        out.push_back(std::move(chunk));
    }

private:
    bool inside_confine(const std::string& path) const {
        const auto rp = realpath_string(path);
        return rp && rp->starts_with(confine);
    }

    static constexpr size_t max_dir_files = 256;
    static constexpr int max_include_depth = 8;

    devicerules::ruleset& rs;
    std::vector<device_rules::rules_chunk>& out;
    size_t total;
    std::unordered_set<std::string> loaded;
    std::string confine;

    void charge(size_t n) {
        total += n;
        if (total > max_rules_text)
            throw devicerules::parse_error("rules are larger than " + std::to_string(max_rules_text) +
                    " bytes in all", 0, 0);
    }

    static bool has_glob(const std::string& p) {
        return p.find_first_of("*?[") != std::string::npos;
    }

    void load_path(const std::string& path, bool required, int depth,
            std::vector<device_rules::rules_chunk>& into) {
        std::string text;
        std::string real;

        // Checked before opening, so a confined file can't probe for files outside
        if (!confine.empty() && !inside_confine(path))
            throw devicerules::parse_error("device rules file '" + path + "' is outside " + confine, 0, 0);

        int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            if (errno == ENOENT && !required)
                return;
            if (errno == ENOENT && depth == 0) {
                _MSG_ERROR("Device rules file '{}' not found, skipping it", path);
                return;
            }
            throw devicerules::parse_error("can't open device rules file '" + path + "': " +
                    kis_strerror_r(errno), 0, 0);
        }

        try {
            // Check the file we opened, not the name, and never read devices or fifos
            struct stat st;
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
                throw devicerules::parse_error("device rules file '" + path + "' isn't a regular file", 0, 0);

            real = realpath_string(path).value_or(path);

            if (!loaded.insert(real).second) {
                _MSG_INFO("Device rules file '{}' is already loaded, skipping it", path);
                close(fd);
                return;
            }

            if ((uint64_t) st.st_size > max_rules_text)
                throw devicerules::parse_error("device rules file '" + path + "' is too large", 0, 0);

            // Read no more than the remaining budget, whatever the size claimed
            char buf[16384];
            ssize_t r;
            while ((r = read(fd, buf, sizeof(buf))) > 0) {
                charge(r);
                text.append(buf, r);
            }
            if (r < 0)
                throw devicerules::parse_error("can't read device rules file '" + path + "': " +
                        kis_strerror_r(errno), 0, 0);
        } catch (...) {
            close(fd);
            throw;
        }

        close(fd);

        device_rules::rules_chunk chunk;
        chunk.text = std::move(text);
        chunk.origin = path;
        chunk.line_base = 0;
        chunk.col_base = 0;
        chunk.only = devicerules::parse_source::block::any;

        // Every include is recorded, even one that reads nothing, so a replay lines up
        devicerules::parse_source src;
        src.origin = path;
        src.include = [this, &path, &chunk, depth](const std::string& inc, size_t line, size_t col) {
            chunk.includes.emplace_back();
            include(path, inc, depth, line, col, chunk.includes.back());
        };

        rs.parse(chunk.text, src);

        into.push_back(std::move(chunk));
    }

    void include(const std::string& from, const std::string& inc, int depth, size_t line, size_t col,
            std::vector<device_rules::rules_chunk>& into) {
        if (depth + 1 > max_include_depth)
            throw devicerules::parse_error("includes nest more than " + std::to_string(max_include_depth) +
                    " deep", line, col);

        // Confined rules include only relative paths below their own file, so a glob
        // never lists a directory outside
        if (!confine.empty() && (inc.empty() || inc[0] == '/' || inc.find('%') != std::string::npos ||
                    inc == ".." || inc.compare(0, 3, "../") == 0 ||
                    inc.find("/../") != std::string::npos ||
                    (inc.size() >= 3 && inc.compare(inc.size() - 3, 3, "/..") == 0)))
            throw devicerules::parse_error("include '" + inc + "' has to be a relative path inside " +
                    confine, line, col);

        auto target = Globalreg::globalreg->kismet_config->expand_log_path(inc);
        if (target.empty() || target[0] != '/') {
            auto slash = from.find_last_of('/');
            target = (slash == std::string::npos ? std::string{"."} : from.substr(0, slash)) + "/" + target;
        }

        if (!has_glob(target)) {
            if (access(target.c_str(), F_OK) != 0)
                throw devicerules::parse_error("can't find included file '" + target + "'", line, col);
            load_path(target, true, depth + 1, into);
            return;
        }

        glob_t g;
        memset(&g, 0, sizeof(g));
        int gr = glob(target.c_str(), GLOB_NOSORT, nullptr, &g);
        if (gr == GLOB_NOMATCH) {
            globfree(&g);
            return;
        }
        if (gr != 0) {
            globfree(&g);
            throw devicerules::parse_error("can't expand include '" + target + "'", line, col);
        }

        std::vector<std::string> names;
        for (size_t i = 0; i < g.gl_pathc; i++)
            names.emplace_back(g.gl_pathv[i]);
        globfree(&g);

        std::sort(names.begin(), names.end(),
                [](const std::string& a, const std::string& b) {
                    return natural_compare(a, b) < 0;
                });

        if (names.size() > max_dir_files)
            throw devicerules::parse_error("include '" + target + "' matches more than " +
                    std::to_string(max_dir_files) + " files", line, col);

        for (const auto& n : names) {
            struct stat st;
            if (stat(n.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            load_path(n, true, depth + 1, into);
        }
    }
};

void replay_chunks(devicerules::ruleset& rs, const std::vector<device_rules::rules_chunk>& chunks);

// Parse a recorded chunk again, feeding each include what it read the first time
void replay_chunk(devicerules::ruleset& rs, const device_rules::rules_chunk& c) {
    devicerules::parse_source src;
    src.origin = c.origin;
    src.line_base = c.line_base;
    src.col_base = c.col_base;
    src.only = c.only;

    size_t next = 0;
    if (c.only == devicerules::parse_source::block::any)
        src.include = [&rs, &c, &next](const std::string&, size_t line, size_t col) {
            if (next >= c.includes.size())
                throw devicerules::parse_error("include out of step with the rules as read", line, col);
            replay_chunks(rs, c.includes[next++]);
        };

    rs.parse(c.text, src);
}

void replay_chunks(devicerules::ruleset& rs, const std::vector<device_rules::rules_chunk>& chunks) {
    for (const auto& c : chunks)
        replay_chunk(rs, c);
}

// Read a whole regular file of at most max bytes; missing is set when it doesn't exist
bool read_small_file(const std::string& path, size_t max, std::string& out, std::string& err, bool& missing) {
    missing = false;

    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        missing = errno == ENOENT;
        err = kis_strerror_r(errno);
        return false;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        err = "not a regular file";
        return false;
    }

    char buf[16384];
    ssize_t r;
    out.clear();
    while ((r = read(fd, buf, sizeof(buf))) > 0) {
        if (out.size() + r > max) {
            close(fd);
            err = "larger than " + std::to_string(max) + " bytes";
            return false;
        }
        out.append(buf, r);
    }

    int read_errno = errno;
    close(fd);

    if (r < 0) {
        err = kis_strerror_r(read_errno);
        return false;
    }

    return true;
}

// Per-thread evaluation state for live rules
struct live_ctx {
    std::shared_ptr<device_rules::active_set> set;
    uint32_t gen = 0;
    devicerules::eval_ctx ctx;
    kismet_env env;
    std::vector<uint8_t> out, prev;
    std::vector<device_rules::pending_change> changes;
};

}

device_rules::device_rules() :
    lifetime_global(),
    deferred_startup(),
    next_gen{1},
    rule_state_id{-1},
    day_presence_id{-1},
    baseline_enabled{false},
    alert_ref{-1},
    timer_id{-1},
    pchain_id{-1},
    full_pending{true},
    stat_passes{0},
    stat_devices{0},
    stat_last_us{0},
    pass{std::make_unique<pass_state>()} {

    mutex.set_name("device_rules");
    alert_mutex.set_name("device_rules_alerts");
    view_apply_mutex.set_name("device_rules_view_apply");
    set_mutex.set_name("device_rules_set");
    query_mutex.set_name("device_rules_query");
    count_mutex.set_name("device_rules_count");
    bl_stats_mutex.set_name("device_rules_baseline_stats");
    hold_mutex.set_name("device_rules_hold");

    devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();
    entrytracker = Globalreg::fetch_mandatory_global_as<entry_tracker>();
    webhooks = Globalreg::fetch_global_as<kis_webhooks>();

    rule_state_id =
        entrytracker->register_field("kismet.device.base.rules",
                tracker_element_factory<device_rule_state>(),
                "device rule results");

    day_presence_id =
        entrytracker->register_field(devicerules::day_presence_field,
                tracker_element_factory<tracker_element_uint64>(),
                "days with packets, kept for baseline rules: the newest day (days since the epoch) "
                "in the high 32 bits, a bit per day up to it in the low 32 bits, bit 0 the newest");

    rules_devicetracker = devicetracker.get();
    devicerules::set_start_time(Globalreg::globalreg->start_time);

    // New devices haven't been checked yet and start out in it; rule passes move them
    default_view = std::make_shared<device_tracker_view>("default",
            "Devices not left out by an 'exclude' device rule",
            [id = rule_state_id](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                auto state = dev->get_sub_as<device_rule_state>(id);
                return state == nullptr || !state->get_excluded();
            }, nullptr);
    devicetracker->add_view(default_view);

    auto conf = Globalreg::globalreg->kismet_config;
    use_jit = conf->fetch_opt_bool("device_rules.jit", true);
    baseline_enabled = conf->fetch_opt_bool("device_rules.baseline.enabled", false);
    baseline_max_changes = conf->fetch_opt_uint("device_rules.baseline.max_changes", 1000);
    if (baseline_max_changes == 0 || baseline_max_changes > 100000)
        baseline_max_changes = 1000;
    pass_interval = config_seconds("device_rules.interval", 1, 1, 3600, false);
    full_interval = config_seconds("device_rules.full_interval", 10, 1,
            static_cast<unsigned int>(devicerules::recheck_max), true);
    alert_backlog_max = conf->fetch_opt_uint("device_rules.alert_backlog", 64);
    api_save = conf->fetch_opt_bool("device_rules.api.save", false);
    api_file = conf->fetch_opt_path("device_rules.api.file", "%h/.kismet/kismet_device_rules_api.txt");
    disabled_file = conf->fetch_opt_path("device_rules.disabled_file", "%h/.kismet/kismet_device_rules_disabled.txt");

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/devices/rules/rules", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return rules_endpoint();
                }));

    httpd->register_route("/devices/rules/sources", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return sources_endpoint();
                }));

    httpd->register_route("/devices/rules/check", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    check_endpoint(con);
                }));

    httpd->register_route("/devices/rules/set", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    set_endpoint(con);
                }));

    httpd->register_route("/devices/rules/enable", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    enable_endpoint(con);
                }));

    httpd->register_route("/devices/rules/test", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    test_endpoint(con);
                }));
}

device_rules::~device_rules() {
    trigger_deferred_shutdown();
    rules_devicetracker = nullptr;
}

void device_rules::trigger_deferred_startup() {
    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();
    alert_ref =
        alertracker->activate_configured_alert("DEVICERULE", "SYSTEM", kis_alert_severity::info,
                "A device matched a device rule marked 'alert'.");

    auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
    pack_comp_device = packetchain->register_packet_component("DEVICE");

    // Rules are compiled here so every phy and plugin field is registered
    {
        kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules startup");

        load_user_disabled();

        try {
            load_configured();
            build_set("");
        } catch (const devicerules::parse_error& e) {
            _MSG_ERROR("Device rules from the config not loaded: {}", describe(e));
            config_chunks.clear();
        } catch (const std::exception& e) {
            _MSG_ERROR("Device rules from the config not loaded: {}", e.what());
            config_chunks.clear();
        }

        if (api_save) {
            std::string err;
            bool missing;
            if (!read_small_file(api_file, max_rules_text, api_text, err, missing)) {
                api_text.clear();
                if (!missing)
                    _MSG_ERROR("Could not read saved device rules from {}: {}", api_file, err);
            }
        }

        std::shared_ptr<active_set> as;

        if (!api_text.empty()) {
            try {
                as = build_set(api_text);
            } catch (const devicerules::parse_error& e) {
                _MSG_ERROR("Saved device rules in {} not loaded: {}", api_file, describe(e));
                api_text.clear();
            } catch (const std::exception& e) {
                _MSG_ERROR("Saved device rules in {} not loaded: {}", api_file, e.what());
                api_text.clear();
            }
        }

        try {
            if (as == nullptr)
                as = build_set("");

            for (const auto& r : as->rs->replaced)
                _MSG_INFO("Device rules: {}", r.text);

            install_set(as);
        } catch (const std::exception& e) {
            _MSG_ERROR("Device rules not loaded: {}", e.what());
        }
    }

    // Passes read only the devices modified since the last
    devicetracker->enable_modified_queue(true);

    timer_id =
        Globalreg::fetch_mandatory_global_as<time_tracker>()->register_timer(
                SERVER_TIMESLICES_SEC * pass_interval, nullptr, 1, [this](int) -> int {
                    timer_pass();
                    return 1;
                });

    pchain_id =
        packetchain->register_handler([](void *auxdata, const std::shared_ptr<kis_packet>& in_pack) -> int {
                return static_cast<device_rules *>(auxdata)->packet_hook(in_pack);
            }, this, CHAINPOS_TRACKER, 0x7FFFFFFE);
}

void device_rules::trigger_deferred_shutdown() {
    if (timer_id >= 0) {
        auto timetracker = Globalreg::fetch_global_as<time_tracker>(time_tracker::global_name());
        if (timetracker != nullptr)
            timetracker->remove_timer(timer_id);
        timer_id = -1;

        if (devicetracker != nullptr)
            devicetracker->enable_modified_queue(false);
    }

    if (pchain_id >= 0) {
        auto packetchain = Globalreg::fetch_global_as<packet_chain>(packet_chain::global_name());
        if (packetchain != nullptr)
            packetchain->remove_handler(pchain_id, CHAINPOS_TRACKER);
        pchain_id = -1;
    }
}

std::shared_ptr<device_rules::active_set> device_rules::compile_set(const std::string& text) {
    if (text.size() > max_rules_text)
        throw devicerules::parse_error("rules are larger than " + std::to_string(max_rules_text) + " bytes", 0, 0);

    auto rs = std::make_unique<devicerules::ruleset>();
    rs->parse(text);

    return finish_set(std::move(rs), text);
}

std::shared_ptr<device_rules::active_set> device_rules::finish_set(std::unique_ptr<devicerules::ruleset> rs,
        const std::string& text) {
    auto as = std::make_shared<active_set>();
    as->rs = std::move(rs);
    as->text = text;
    as->jit = false;
    as->any_live = false;
    as->any_hooks = false;
    as->tag_count = 0;

    kismet_resolver r(entrytracker);
    as->rs->compile(r);

    if (use_jit) {
        as->jit = as->rs->jit(as->jit_error);
    } else {
        as->jit_error = "disabled by device_rules.jit";
    }

    size_t n = as->rs->size();
    as->live_want.assign(n, 0);
    as->live_held_want.assign(n, 0);
    as->now_want.assign(n, 0);
    as->rule_want.assign(n, 0);
    as->any_baseline = false;
    as->views.assign(n, nullptr);
    as->hooks.resize(n);
    as->hook_repeat.assign(n, 0);
    as->tag_ids.resize(n);

    std::map<std::string, uint32_t> tag_index;

    for (size_t i = 0; i < n; i++) {
        const auto& rd = as->rs->rule(i);
        as->by_name[rd.name] = i;

        if (rd.baseline)
            as->any_baseline = true;
        else
            as->rule_want[i] = 1;

        for (const auto& t : rd.tags) {
            auto ti = tag_index.emplace(t, static_cast<uint32_t>(tag_index.size())).first;
            as->tag_ids[i].push_back(ti->second);
        }

        if (tag_index.size() > max_distinct_tags)
            throw devicerules::parse_error("rules use more than " + std::to_string(max_distinct_tags) +
                    " different tags", 0, 0);
        as->tag_count = tag_index.size();
        if (rd.live) {
            as->live_want[i] = 1;
            as->live_held_want[i] = !as->rs->compiled[i].regex;
            as->any_live = true;
        }
        if (rd.uses_now)
            as->now_want[i] = 1;

        for (size_t h = 0; h < rd.webhooks.size(); h++) {
            if (webhooks == nullptr)
                throw devicerules::parse_error("rule '" + rd.name + "': webhooks aren't available",
                        rd.webhooks[h].line, rd.webhooks[h].col);

            try {
                as->hooks[i].push_back(webhooks->bind(rd, h));
            } catch (devicerules::parse_error& e) {
                e.origin = rd.origin;
                throw;
            }

            as->any_hooks = true;
            if (as->hooks[i].back()->repeats())
                as->hook_repeat[i] = 1;
        }
    }

    for (size_t i = 0; i < as->rs->sort_count(); i++)
        as->sorts_by_name[as->rs->sort(i).name] = i;

    return as;
}

bool device_rules::sort_devices(const std::string& sort, std::shared_ptr<tracker_element_vector>& devices,
        std::string& err, size_t first) {
    auto as = get_current();

    if (as == nullptr) {
        err = "no device rules are loaded";
        return false;
    }

    auto si = as->sorts_by_name.find(sort);
    if (si == as->sorts_by_name.end()) {
        err = "no such sort";
        return false;
    }

    kismet_env env;
    devicerules::eval_ctx ctx;
    ctx.bind(as->rs.get(), &env);

    devicerules::sort_table table(*as->rs, si->second);
    table.reserve(devices->size());

    int64_t now = Globalreg::globalreg->last_tv_sec;

    for (const auto& d : *devices) {
        auto dev = std::static_pointer_cast<kis_tracked_device_base>(d);
        kis_device_lock dlk(dev, true);
        env.root = dev.get();
        ctx.next_device(now);
        table.add(ctx);
        env.reset();
        env.root = nullptr;
    }

    note_over(ctx);

    auto order = table.order(first);

    auto sorted = std::make_shared<tracker_element_vector>();
    sorted->reserve(order.size());
    for (auto r : order)
        sorted->push_back((*devices)[r]);
    devices = sorted;

    return true;
}

std::shared_ptr<const devicerules::ruleset> device_rules::compile_query(const std::string& filter,
        const std::string& sort, const std::vector<std::string>& text_fields,
        const std::vector<std::string>& search_fields) {
    if (filter.size() > max_query_text || sort.size() > max_query_text) {
        devicerules::parse_error pe("longer than " + std::to_string(max_query_text) + " bytes", 0, 0);
        pe.origin = filter.size() > max_query_text ? "filter" : "sort";
        throw pe;
    }

    // Requested fields are trimmed on their own, so many columns can't push out the
    // search fields
    size_t ntext = std::min(text_fields.size(), max_text_fields);
    size_t nsearch = std::min(search_fields.size(), max_search_fields);

    // Each part is length prefixed, so different requests can't make the same key
    std::string key;
    auto add_key = [&key](const std::string& s) {
        key += std::to_string(s.size());
        key += ':';
        key += s;
    };

    add_key(filter);
    add_key(sort);
    if (!filter.empty()) {
        key += std::to_string(ntext);
        key += 't';
        for (size_t i = 0; i < ntext; i++)
            add_key(text_fields[i]);
        key += std::to_string(nsearch);
        key += 's';
        for (size_t i = 0; i < nsearch; i++)
            add_key(search_fields[i]);
    }

    {
        kis_lock_guard<kis_mutex> lk(query_mutex, "device_rules compile_query");
        for (auto i = query_cache.begin(); i != query_cache.end(); ++i) {
            if (i->first == key) {
                query_cache.splice(query_cache.begin(), query_cache, i);
                return query_cache.front().second;
            }
        }
    }

    auto rs = std::make_shared<devicerules::ruleset>();

    for (size_t i = 0; i < ntext; i++)
        if (!text_fields[i].empty() && text_fields[i].size() <= 1024)
            rs->text_fields.push_back(text_fields[i]);
    for (size_t i = 0; i < nsearch; i++)
        if (!search_fields[i].empty() && search_fields[i].size() <= max_search_field_len)
            rs->text_fields.push_back(search_fields[i]);

    // Errors say which text they're in, "filter" or "sort", as their origin
    std::string in = "filter";

    try {
        devicerules::parse_source src;
        src.origin = "filter";

        if (!filter.empty()) {
            src.only = devicerules::parse_source::block::filter;
            rs->parse(filter, src);
        }

        if (!sort.empty()) {
            in = "sort";
            src.only = devicerules::parse_source::block::sort_keys;
            rs->parse(sort, src);
        }

        kismet_resolver r(entrytracker);
        rs->compile(r);
    } catch (const devicerules::parse_error& e) {
        // The compiler names the rule or sort it was in; drop that
        std::string msg = e.what();
        for (const std::string p : { "rule 'filter': ", "sort 'filter': " }) {
            if (msg.compare(0, p.size(), p) == 0) {
                in = p[0] == 'r' ? "filter" : "sort";
                msg = msg.substr(p.size());
            }
        }
        devicerules::parse_error pe(msg, e.line, e.col);
        pe.origin = in;
        throw pe;
    }

    if (use_jit) {
        std::string err;
        rs->jit(err);
    }

    kis_lock_guard<kis_mutex> lk(query_mutex, "device_rules compile_query");
    query_cache.emplace_front(std::move(key), rs);
    if (query_cache.size() > max_query_cache)
        query_cache.pop_back();

    return rs;
}

void device_rules::filter_devices(const std::string& filter, const std::string& sort,
        const std::vector<std::string>& text_fields, const std::vector<std::string>& search_fields,
        std::shared_ptr<tracker_element_vector>& devices, size_t first) {
    if (!filter.empty() || !sort.empty())
        filter_devices(*compile_query(filter, sort, text_fields, search_fields), devices, first);
}

void device_rules::filter_devices(const devicerules::ruleset& rs,
        std::shared_ptr<tracker_element_vector>& devices, size_t first) {
    // eval_all writes one byte per compiled rule. Only accept a complete
    // device list query, with at most one filter and a single output byte.
    if (!rs.compiled_ok || rs.compiled.size() != rs.size() || rs.size() > 1)
        throw std::invalid_argument("expected a compiled device list query");
    const bool has_filter = rs.size() == 1;

    kismet_env env;
    devicerules::eval_ctx ctx;
    ctx.bind(&rs, &env);

    std::unique_ptr<devicerules::sort_table> table;
    if (rs.sort_count() > 0) {
        table = std::make_unique<devicerules::sort_table>(rs, 0);
        table->reserve(devices->size());
    }

    auto kept = std::make_shared<tracker_element_vector>();
    kept->reserve(devices->size());

    int64_t now = Globalreg::globalreg->last_tv_sec;
    uint8_t hit = 1;

    // Read-only logins can send any filter; bound the whole request, not just each regex
    const auto deadline = std::chrono::steady_clock::now() + max_query_time;
    size_t n = 0;

    for (const auto& d : *devices) {
        if ((++n & 63) == 0 && std::chrono::steady_clock::now() > deadline) {
            note_over(ctx);
            devicerules::parse_error pe("the filter took longer than " +
                    std::to_string(max_query_time.count()) + " seconds", 0, 0);
            pe.origin = "filter";
            throw pe;
        }

        auto dev = std::static_pointer_cast<kis_tracked_device_base>(d);
        kis_device_lock dlk(dev, true);
        env.root = dev.get();
        ctx.next_device(now);

        if (has_filter)
            rs.eval_all(ctx, nullptr, &hit);

        if (hit) {
            kept->push_back(d);
            if (table != nullptr)
                table->add(ctx);
        }

        env.reset();
        env.root = nullptr;
    }

    note_over(ctx);

    if (table != nullptr) {
        auto order = table->order(first);
        auto sorted = std::make_shared<tracker_element_vector>();
        sorted->reserve(order.size());
        for (auto r : order)
            sorted->push_back((*kept)[r]);
        kept = sorted;
    }

    devices = kept;
}

void device_rules::load_configured() {
    auto conf = Globalreg::globalreg->kismet_config;

    // Parsed here for the errors, with their files and lines; built later by build_set
    devicerules::ruleset rs;
    std::vector<rules_chunk> chunks;
    rules_loader loader(rs, chunks);

    // Files in config order, then directories, then rules written on config lines
    auto files = conf->fetch_opt_vec_sourced("device_rules.file");
    if (files.empty()) {
        loader.load_file(conf->expand_log_path("%E/kismet_device_rules_highlights.txt"), false);
        loader.load_file(conf->expand_log_path("%E/kismet_device_rules.txt"), false);
        loader.load_file(conf->expand_log_path("%E/kismet_baseline_rules.txt"), false);
    }
    for (const auto& f : files)
        loader.load_file(conf->expand_log_path(f.value), true);

    for (const auto& d : conf->fetch_opt_vec_sourced("device_rules.dir"))
        loader.load_dir(conf->expand_log_path(d.value));

    for (const auto& v : conf->fetch_opt_vec_sourced("device_rules.rule"))
        loader.load_line(v, devicerules::parse_source::block::rule);
    for (const auto& v : conf->fetch_opt_vec_sourced("device_rules.baseline.rule"))
        loader.load_line(v, devicerules::parse_source::block::baseline);
    for (const auto& v : conf->fetch_opt_vec_sourced("device_rules.sort"))
        loader.load_line(v, devicerules::parse_source::block::sort);

    // Disables that match nothing are reported by plugins_loaded, as they may name a
    // plugin's rule
    rule_disables = conf->fetch_opt_vec("device_rules.rule_disable");
    sort_disables = conf->fetch_opt_vec("device_rules.sort_disable");

    sources.clear();
    for (const auto& c : chunks)
        note_sources({c}, rule_source{c.only == devicerules::parse_source::block::any ? "file" : "config", c.origin});

    config_chunks = std::move(chunks);
}

void device_rules::note_sources(const std::vector<rules_chunk>& chunks, const rule_source& src) {
    for (const auto& c : chunks) {
        sources.emplace(c.origin, src);
        for (const auto& inc : c.includes)
            note_sources(inc, src);
    }
}

device_rules::rule_source device_rules::source_of(const std::map<std::string, rule_source>& srcs,
        const std::string& origin) {
    if (origin == api_origin)
        return rule_source{"api", "API"};
    auto s = srcs.find(origin);
    if (s == srcs.end())
        return rule_source{"file", origin};
    return s->second;
}

void device_rules::replay_configured(devicerules::ruleset& rs) const {
    // Config lines go last so they can still replace a plugin's rule
    for (const auto& c : config_chunks)
        if (c.only == devicerules::parse_source::block::any)
            replay_chunk(rs, c);
    for (const auto& p : plugin_chunks)
        replay_chunks(rs, p.second);
    for (const auto& c : config_chunks)
        if (c.only != devicerules::parse_source::block::any)
            replay_chunk(rs, c);
}

void device_rules::add_plugin_rules(const std::string& plugin, const std::string& plugin_dir,
        const std::string& path) {
    kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules add_plugin_rules");

    // Parsed here for the errors; built once every plugin is loaded
    devicerules::ruleset rs;
    std::vector<rules_chunk> chunks;
    rules_loader loader(rs, chunks);

    try {
        loader.confine_to(plugin_dir);
        loader.load_file(path, true);
    } catch (const devicerules::parse_error& e) {
        _MSG_ERROR("Device rules from plugin '{}' not loaded: {}", plugin, describe(e));
        return;
    }

    if (chunks.empty())
        return;

    note_sources(chunks, rule_source{"plugin", plugin});
    plugin_pending.emplace_back(plugin, std::move(chunks));
}

void device_rules::plugins_loaded() {
    kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules plugins_loaded");

    kismet_resolver r(entrytracker);

    // Each plugin's rules have to build with the configured ones and the plugins before it
    auto pending = std::move(plugin_pending);
    plugin_pending.clear();
    bool added = false;

    for (auto& p : pending) {
        plugin_chunks.push_back(std::move(p));
        try {
            devicerules::ruleset rs;
            replay_configured(rs);
            rs.compile(r);
            added = true;
        } catch (const devicerules::parse_error& e) {
            _MSG_ERROR("Device rules from plugin '{}' not loaded: {}", plugin_chunks.back().first, describe(e));
            plugin_chunks.pop_back();
        } catch (const std::exception& e) {
            _MSG_ERROR("Device rules from plugin '{}' not loaded: {}", plugin_chunks.back().first, e.what());
            plugin_chunks.pop_back();
        }
    }

    try {
        devicerules::ruleset rs;
        replay_configured(rs);
        for (const auto& n : rule_disables)
            if (!rs.remove_rule(n))
                _MSG_ERROR("device_rules.rule_disable={} doesn't match any device rule", n);
        for (const auto& n : sort_disables)
            if (!rs.remove_sort(n))
                _MSG_ERROR("device_rules.sort_disable={} doesn't match any device sort", n);
    } catch (const std::exception&) {
        // The configured rules didn't parse at startup either, and that was logged
    }

    if (!added)
        return;

    std::shared_ptr<active_set> as;
    try {
        as = build_set(api_text);
    } catch (const std::exception& e) {
        _MSG_ERROR("Device rules from plugins not loaded, the rules set over the API don't build "
                "with them: {}", e.what());
        plugin_chunks.clear();
        return;
    }

    try {
        install_set(as);
    } catch (const std::exception& e) {
        _MSG_ERROR("Device rules from plugins not loaded: {}", e.what());
        plugin_chunks.clear();
        return;
    }

    for (const auto& p : plugin_chunks)
        _MSG_INFO("Device rules: loaded the rules from plugin '{}'", p.first);
}

std::shared_ptr<device_rules::active_set> device_rules::build_set(const std::string& api) {
    if (api.size() > max_rules_text)
        throw devicerules::parse_error("rules are larger than " + std::to_string(max_rules_text) + " bytes", 0, 0);

    auto rs = std::make_unique<devicerules::ruleset>();

    replay_configured(*rs);

    for (const auto& n : rule_disables)
        rs->remove_rule(n);
    for (const auto& n : sort_disables)
        rs->remove_sort(n);

    // Rules from the API never get to include files
    if (!api.empty()) {
        devicerules::parse_source src;
        src.origin = api_origin;
        rs->parse(api, src);
    }

    // Taken out last, so a name is switched off whichever source defines it.  Each
    // rule taken moves the ones after it up, so add back the ones taken ahead of it.
    std::vector<std::pair<size_t, std::unique_ptr<devicerules::rule_def>>> off;
    for (const auto& n : user_disabled) {
        size_t pos;
        auto rd = rs->take_rule(n, pos);
        if (rd == nullptr)
            continue;
        auto at = off.begin();
        for (; at != off.end() && at->first <= pos; ++at)
            pos++;
        off.emplace(at, pos, std::move(rd));
    }

    auto as = finish_set(std::move(rs), api);
    as->disabled = std::move(off);
    return as;
}

void device_rules::load_user_disabled() {
    user_disabled.clear();

    std::string text, err;
    bool missing;
    if (!read_small_file(disabled_file, max_disabled_rules * (max_rule_name + 1), text, err, missing)) {
        if (!missing)
            _MSG_ERROR("Could not read the disabled device rules from {}: {}", disabled_file, err);
        return;
    }

    size_t skipped = 0;
    for (const auto& line : str_tokenize(text, "\n")) {
        auto n = str_strip(line);
        if (n.empty())
            continue;
        if (!plain_rule_name(n) || user_disabled.size() >= max_disabled_rules ||
                std::find(user_disabled.begin(), user_disabled.end(), n) != user_disabled.end()) {
            skipped++;
            continue;
        }
        user_disabled.push_back(n);
    }

    if (skipped != 0)
        _MSG_ERROR("Skipped {} lines of {} that aren't device rule names", skipped, disabled_file);
}

bool device_rules::save_user_disabled(std::string& err) {
    std::string text;
    for (const auto& n : user_disabled) {
        text += n;
        text += "\n";
    }
    return write_private_file(disabled_file, text, err);
}

bool device_rules::set_rule_enabled(const std::string& name, bool enabled, std::string& save_err) {
    kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules set_rule_enabled");

    auto pos = std::find(user_disabled.begin(), user_disabled.end(), name);
    const bool is_off = pos != user_disabled.end();

    if (enabled == !is_off) {
        // Nothing to change, as long as it names a rule
        auto as = get_current();
        if (enabled && (as == nullptr || as->by_name.find(name) == as->by_name.end()))
            throw std::runtime_error("no such device rule");
        return true;
    }

    const auto prev = user_disabled;

    if (enabled) {
        user_disabled.erase(pos);
    } else {
        // Only rules that are loaded can be switched off, so the list holds real names
        auto as = get_current();
        if (as == nullptr || as->by_name.find(name) == as->by_name.end())
            throw std::runtime_error("no such device rule");
        if (user_disabled.size() >= max_disabled_rules)
            throw std::runtime_error("too many disabled device rules");
        user_disabled.push_back(name);
    }

    try {
        install_set(build_set(api_text));
    } catch (...) {
        user_disabled = prev;
        throw;
    }

    if (!save_user_disabled(save_err)) {
        _MSG_ERROR("Could not save the disabled device rules to {}: {}", disabled_file, save_err);
        return false;
    }

    return true;
}

std::shared_ptr<device_rules::active_set> device_rules::set_api_rules(const std::string& text,
        bool& saved, std::string& save_err) {
    kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules set_api_rules");

    auto as = build_set(text);
    install_set(as);
    api_text = text;

    saved = false;
    if (api_save) {
        saved = save_api(text, save_err);
        if (!saved)
            _MSG_ERROR("Could not save device rules to {}: {}", api_file, save_err);
    }

    return as;
}

bool device_rules::save_api(const std::string& text, std::string& err) {
    return write_private_file(api_file, text, err);
}

std::string device_rules::describe(const devicerules::parse_error& e) {
    if (e.line == 0)
        return e.what();
    if (e.origin.empty())
        return fmt::format("line {} column {}: {}", e.line, e.col, e.what());
    return fmt::format("{} line {} column {}: {}", e.origin, e.line, e.col, e.what());
}

void device_rules::install_set(std::shared_ptr<active_set> as) {
    kis_lock_guard<kis_mutex> lk(mutex, "device_rules install_set");

    size_t new_views = 0;
    for (size_t i = 0; i < as->rs->size(); i++)
        if (as->rs->rule(i).view && views.find(as->rs->rule(i).name) == views.end())
            new_views++;

    // At the cap, park the views no rule in the new set uses once they have emptied, so
    // names used once don't hold a slot until restart.  Parked views leave the tracker
    // but are never freed: their http routes still point at them.
    if (views.size() + new_views > max_views) {
        for (auto vi = views.begin(); vi != views.end() && parked_views.size() < max_parked_views; ) {
            auto ri = as->by_name.find(vi->first);
            bool used = ri != as->by_name.end() && as->rs->rule(ri->second).view;
            if (!used && vi->second->get_list_sz() == 0) {
                devicetracker->remove_view(vi->second->get_view_id());
                parked_views.emplace(vi->first, vi->second);
                vi = views.erase(vi);
            } else {
                ++vi;
            }
        }
    }

    if (views.size() + new_views > max_views)
        throw devicerules::parse_error("rules would make more than " + std::to_string(max_views) +
                " views (views of removed rules count until their devices are gone)", 0, 0);

    for (size_t i = 0; i < as->rs->size(); i++) {
        const auto& rd = as->rs->rule(i);
        if (!rd.view)
            continue;

        auto vi = views.find(rd.name);
        if (vi == views.end()) {
            auto pi = parked_views.find(rd.name);
            if (pi != parked_views.end()) {
                devicetracker->add_view(pi->second);
                vi = views.emplace(rd.name, pi->second).first;
                parked_views.erase(pi);
            }
        }
        if (vi == views.end()) {
            auto desc = !rd.view_desc.empty() ? rd.view_desc :
                !rd.description.empty() ? rd.description : fmt::format("Devices matching rule {}", rd.name);
            auto v = std::make_shared<device_tracker_view>(fmt::format("rule-{}", rd.name), desc,
                    nullptr, nullptr);
            devicetracker->add_view(v);
            vi = views.emplace(rd.name, v).first;
        }

        as->views[i] = vi->second;
    }

    for (const auto& v : views) {
        auto ri = as->by_name.find(v.first);
        if (ri == as->by_name.end() || as->views[ri->second] == nullptr)
            as->retired[v.first] = v.second;
    }

    as->gen = next_gen++;

    if (webhooks != nullptr) {
        std::vector<std::shared_ptr<webhook_binding>> bindings;
        for (const auto& h : as->hooks)
            bindings.insert(bindings.end(), h.begin(), h.end());
        webhooks->install(bindings, as->gen);
    }

    std::atomic_store(&current, as);
    full_pending = true;

    _MSG_INFO("Loaded {} device rule(s), evaluated by {}{}", as->rs->size(),
            as->jit ? "the JIT" : "the VM",
            as->jit ? "" : fmt::format(" ({})", as->jit_error));
}

void device_rules::eval_device(active_set& as, devicerules::eval_ctx& ctx,
        const std::shared_ptr<kis_tracked_device_base>& dev, const uint8_t *want,
        std::vector<uint8_t>& out, std::vector<uint8_t>& prev, std::vector<pending_change>& changes,
        std::vector<baseline_hit> *bl_hits, eval_pass kind) {

    if (dev->get_removed())
        return;

    using hold_clock = devicerules::regex_hold::clock;
    const bool live = kind == eval_pass::live;

    const size_t n = as.rs->size();
    out.resize(n);
    prev.assign(n, 0);

    // The days a device was heard, for days_active, kept only for baseline rules
    if (baseline_enabled && dev->get_last_time() > 0) {
        auto days = dev->get_sub_as<tracker_element_uint64>(day_presence_id);
        if (days == nullptr) {
            days = entrytracker->get_shared_instance_as<tracker_element_uint64>(day_presence_id);
            dev->insert(days);
        }
        days->set(mark_day(days->get(), dev->get_last_time() / 86400));
    }

    auto state = dev->get_sub_as<device_rule_state>(rule_state_id);

    const bool held = live && state != nullptr && state->regex_hold.started() &&
        state->regex_hold.held(hold_clock::now());

    // Held, the regex rules keep their last result; only timer passes change them
    if (held)
        want = as.live_held_want.data();

    auto env = static_cast<kismet_env *>(ctx.e);
    env->root = dev.get();
    ctx.next_device(Globalreg::globalreg->last_tv_sec, held);
    as.rs->eval_all(ctx, want, out.data());
    env->reset();
    env->root = nullptr;

    if (live && !held && ctx.over) {
        if (state == nullptr) {
            state = entrytracker->get_shared_instance_as<device_rule_state>(rule_state_id);
            dev->insert(state);
        }
        const auto now = hold_clock::now();
        state->regex_hold.start(now);

        kis_lock_guard<kis_mutex> lk(hold_mutex, "device_rules eval_device");
        held_devices.push_back(held_device{dev, now + devicerules::regex_hold::hold_time});
    }

    note_over(ctx);

    // Baseline filters act on the baseline tag, never on the device's rule state
    if (as.any_baseline) {
        for (size_t r = 0; r < n; r++) {
            if (as.rule_want[r])
                continue;

            if (bl_hits != nullptr && want != nullptr && want[r]) {
                const auto& rd = as.rs->rule(r);
                bool expired = false;

                const auto since = device_tag(dev.get(), device_tracker::baseline_tag);

                if (rd.expire != 0) {
                    auto by = device_tag(dev.get(), device_tracker::baseline_by_tag);
                    int64_t t;
                    expired = by != nullptr && *by == rd.name && since != nullptr &&
                        tag_number(*since, t) && t + (int64_t) rd.expire <= ctx.now;
                }

                // Only matches the filter would act on: a remove of a device in the baseline
                // or not yet held, an add of one not in it, not held, and not expired by it
                bool act = out[r];
                if (act && rd.remove) {
                    act = since != nullptr ||
                        device_tag(dev.get(), device_tracker::baseline_hold_tag) == nullptr;
                } else if (act) {
                    auto ex = device_tag(dev.get(), device_tracker::baseline_expired_tag);
                    act = since == nullptr &&
                        device_tag(dev.get(), device_tracker::baseline_hold_tag) == nullptr &&
                        (ex == nullptr || *ex != rd.name);
                }

                if (expired || act)
                    bl_hits->push_back({r, expired, dev});
            }

            out[r] = 0;
        }
    }

    if (state != nullptr) {
        if (state->gen == as.gen && state->hits.size() == n) {
            prev = state->hits;
        } else {
            // Rules carry over a reload by name
            for (const auto& m : *state->get_matched()) {
                auto ri = as.by_name.find(m);
                if (ri != as.by_name.end())
                    prev[ri->second] = 1;
            }
        }
    }

    if (want != nullptr)
        for (size_t r = 0; r < n; r++)
            if (!want[r])
                out[r] = prev[r];

    // Webhooks decide with the device still locked, so its changes reach them in order
    if (as.any_hooks) {
        for (size_t r = 0; r < n; r++) {
            if (as.hooks[r].empty() || (want != nullptr && !want[r]))
                continue;

            kis_webhooks::dev_event ev;
            if (out[r] && !prev[r])
                ev = kis_webhooks::dev_event::start;
            else if (!out[r] && prev[r])
                ev = kis_webhooks::dev_event::stop;
            else if (out[r] && as.hook_repeat[r])
                ev = kis_webhooks::dev_event::cont;
            else
                continue;

            for (const auto& b : as.hooks[r])
                if (ev != kis_webhooks::dev_event::cont || b->repeats())
                    webhooks->device_event(b, ev, dev);
        }
    }

    bool any = false;
    for (size_t r = 0; r < n; r++)
        any |= out[r] != 0;

    if (state == nullptr && !any)
        return;

    // A state that matches nothing stays only while it holds off the device's regex tests
    const bool hold_only = !any && state->regex_hold.started() && state->regex_hold.held(hold_clock::now());

    if (state != nullptr && state->gen == as.gen && out == prev && (any || hold_only))
        return;

    // After a reload a matching device joins its rule's view even when the rule
    // matched before, since the rule may only now have a view
    const bool reloaded = state == nullptr || state->gen != as.gen;

    bool excluded = false;
    for (size_t r = 0; r < n && !excluded; r++)
        excluded = out[r] && as.rs->rule(r).exclude;

    if (excluded != (state != nullptr && state->get_excluded()))
        changes.push_back(pending_change{dev, default_view, "", "", mac_addr{}});

    for (size_t r = 0; r < n; r++) {
        const auto& rd = as.rs->rule(r);

        if (out[r] == prev[r]) {
            if (reloaded && out[r] && as.views[r] != nullptr)
                changes.push_back(pending_change{dev, as.views[r], rd.name, "", mac_addr{}});
            continue;
        }

        if (as.views[r] != nullptr)
            changes.push_back(pending_change{dev, as.views[r], rd.name, "", mac_addr{}});

        if (out[r] && rd.alert)
            changes.push_back(pending_change{dev, nullptr, "",
                    censor::format("Device {} ({}) matched device rule '{}'", dev->get_macaddr(),
                            censor::name(dev->get_commonname()), rd.name),
                    dev->get_macaddr()});
    }

    // Leave the views of rules that went away
    if (state != nullptr && state->gen != as.gen) {
        for (const auto& m : *state->get_matched()) {
            auto vi = as.retired.find(m);
            if (vi != as.retired.end())
                changes.push_back(pending_change{dev, vi->second, m, "", mac_addr{}});
        }
    }

    if (!any && !hold_only) {
        dev->erase(state);
        return;
    }

    if (state == nullptr) {
        state = entrytracker->get_shared_instance_as<device_rule_state>(rule_state_id);
        dev->insert(state);
    }

    state->gen = as.gen;
    state->hits = out;
    state->set_excluded(excluded);

    auto matched = state->get_matched();
    auto tags = state->get_tags();
    matched->clear();
    tags->clear();
    state->set_color("");

    bool have_color = false;
    std::vector<uint8_t> tag_seen(as.tag_count, 0);

    for (size_t r = 0; r < n; r++) {
        if (!out[r])
            continue;

        const auto& rd = as.rs->rule(r);
        matched->push_back(rd.name);

        for (size_t t = 0; t < rd.tags.size(); t++) {
            auto id = as.tag_ids[r][t];
            if (!tag_seen[id]) {
                tag_seen[id] = 1;
                tags->push_back(rd.tags[t]);
            }
        }

        if (!have_color && !rd.color.empty()) {
            state->set_color(rd.color);
            have_color = true;
        }
    }
}

void device_rules::apply_changes(std::vector<pending_change>& changes) {
    if (changes.empty())
        return;

    for (auto& c : changes) {
        if (c.view != nullptr) {
            // The latest change for a device reads the newest state, whatever order
            // the threads queued them in
            kis_lock_guard<kis_mutex> lk(view_apply_mutex, "device_rules apply_changes");

            if (wants_view(c.device, c.view, c.rule))
                c.view->add_device_direct(c.device);
            else
                c.view->remove_device_direct(c.device);
        }

        if (!c.alert.plain().empty() && alert_ref >= 0)
            raise_or_hold(c.mac, c.alert);
    }

    changes.clear();
}

bool device_rules::wants_view(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<device_tracker_view>& view, const std::string& rule) {
    if (view == default_view) {
        kis_device_lock dlk(dev, true);
        auto state = dev->get_sub_as<device_rule_state>(rule_state_id);
        return !dev->get_removed() && (state == nullptr || !state->get_excluded());
    }

    auto as = get_current();
    if (as == nullptr)
        return false;

    auto ri = as->by_name.find(rule);
    if (ri == as->by_name.end() || as->views[ri->second] != view)
        return false;

    kis_device_lock dlk(dev, true);

    auto state = dev->get_sub_as<device_rule_state>(rule_state_id);
    if (state == nullptr)
        return false;

    const auto matched = state->get_matched();
    return std::find(matched->begin(), matched->end(), rule) != matched->end();
}

void device_rules::raise_or_hold(const mac_addr& mac, const censor::marked_string& text) {
    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();

    kis_lock_guard<kis_mutex> lk(alert_mutex, "device_rules raise_or_hold");

    // Keep order behind anything already held back
    if (alert_backlog.empty()) {
        auto r = alertracker->raise_alert(alert_ref, nullptr, mac_addr{}, mac, mac_addr{}, mac_addr{}, "", text);
        if (r != 0)
            return;
    }

    if (alert_backlog_max == 0)
        return;

    if (alert_backlog.size() >= alert_backlog_max)
        alert_backlog.pop_front();
    alert_backlog.emplace_back(mac, text);
}

void device_rules::drain_alerts() {
    if (alert_ref < 0)
        return;

    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();

    kis_lock_guard<kis_mutex> lk(alert_mutex, "device_rules drain_alerts");

    while (!alert_backlog.empty()) {
        const auto& a = alert_backlog.front();
        auto r = alertracker->raise_alert(alert_ref, nullptr, mac_addr{}, a.first, mac_addr{}, mac_addr{}, "", a.second);
        if (r == 0)
            break;
        alert_backlog.pop_front();
    }
}

void device_rules::apply_baseline(active_set& as, std::vector<baseline_hit>& hits) {
    // Removes go first, so a device a remove filter holds out isn't added by an add
    // filter in the same pass; otherwise filters run in file order
    std::stable_sort(hits.begin(), hits.end(), [&as](const baseline_hit& a, const baseline_hit& b) {
            const bool ra = as.rs->rule(a.rule).remove, rb = as.rs->rule(b.rule).remove;
            if (ra != rb)
                return ra;
            return a.rule < b.rule;
        });

    const time_t now = Globalreg::globalreg->last_tv_sec;
    const auto now_s = std::to_string(now);

    using dt = device_tracker;
    std::vector<dt::tag_op> ops;

    size_t g = 0;
    while (g < hits.size()) {
        const size_t r = hits[g].rule;
        const auto& rd = as.rs->rule(r);

        size_t end = g;
        while (end < hits.size() && hits[end].rule == r)
            end++;

        ops.clear();
        uint64_t added = 0, removed = 0, expired = 0, held = 0, skipped = 0;
        size_t changed = 0;
        std::vector<std::pair<mac_addr, std::string>> by_hand;

        for (size_t i = g; i < end; i++) {
            const auto& dev = hits[i].device;

            if (changed >= baseline_max_changes) {
                skipped++;
                continue;
            }

            bool in_baseline, has_hold, expired_here;
            std::string by;
            bool has_by;
            mac_addr mac;
            std::string name;

            {
                kis_device_lock dlk(dev, true);
                if (dev->get_removed())
                    continue;
                in_baseline = device_tag(dev.get(), dt::baseline_tag) != nullptr;
                has_hold = device_tag(dev.get(), dt::baseline_hold_tag) != nullptr;
                auto e = device_tag(dev.get(), dt::baseline_expired_tag);
                expired_here = e != nullptr && *e == rd.name;
                auto b = device_tag(dev.get(), dt::baseline_by_tag);
                has_by = b != nullptr;
                if (has_by)
                    by = *b;
                mac = dev->get_macaddr();
                name = dev->get_commonname();
            }

            if (rd.remove) {
                bool acted = false;

                if (in_baseline) {
                    ops.push_back({dev, dt::baseline_tag, "", true, false});
                    if (has_by)
                        ops.push_back({dev, dt::baseline_by_tag, "", true, false});
                    if (!has_by || by == dt::baseline_user)
                        by_hand.emplace_back(mac, name);
                    removed++;
                    acted = true;
                }

                // Held out, so add filters leave it be until the user adds it back
                if (!has_hold) {
                    ops.push_back({dev, dt::baseline_hold_tag, rd.name, false, rd.ephemeral});
                    if (!in_baseline)
                        held++;
                    acted = true;
                }

                if (acted)
                    changed++;
                continue;
            }

            if (hits[i].expire) {
                if (!in_baseline || by != rd.name)
                    continue;
                ops.push_back({dev, dt::baseline_tag, "", true, false});
                ops.push_back({dev, dt::baseline_by_tag, "", true, false});
                ops.push_back({dev, dt::baseline_expired_tag, rd.name, false, true});
                expired++;
                changed++;
                continue;
            }

            if (in_baseline || has_hold || expired_here)
                continue;

            // A leftover saved baseline-by would refuse an ephemeral one
            if (has_by)
                ops.push_back({dev, dt::baseline_by_tag, "", true, false});
            ops.push_back({dev, dt::baseline_tag, now_s, false, rd.ephemeral});
            ops.push_back({dev, dt::baseline_by_tag, rd.name, false, rd.ephemeral});
            added++;
            changed++;
        }

        devicetracker->apply_tag_ops(ops);

        {
            kis_lock_guard<kis_mutex> lk(bl_stats_mutex, "device_rules apply_baseline");
            auto& st = bl_stats[rd.name];
            st.added += added;
            st.removed += removed;
            st.expired += expired;
            st.held += held;
            st.skipped += skipped;
        }

        if (added != 0)
            _MSG_INFO("Baseline filter '{}' added {} device{} to the baseline", rd.name, added,
                    added == 1 ? "" : "s");
        if (removed != 0)
            _MSG_INFO("Baseline filter '{}' removed {} device{} from the baseline", rd.name, removed,
                    removed == 1 ? "" : "s");
        if (expired != 0)
            _MSG_INFO("Baseline filter '{}' expired {} device{} from the baseline", rd.name, expired,
                    expired == 1 ? "" : "s");
        if (skipped != 0)
            _MSG_INFO("Baseline filter '{}' matched {} more device{} than its limit of {} per run "
                    "(device_rules.baseline.max_changes); the rest wait for its next run", rd.name,
                    skipped, skipped == 1 ? "" : "s", baseline_max_changes);

        constexpr size_t max_hand_msgs = 10;
        for (size_t i = 0; i < by_hand.size() && i < max_hand_msgs; i++)
            _MSG(censor::format("Baseline filter '{}' removed device {} ({}), which was added to the "
                        "baseline by hand", rd.name, by_hand[i].first, censor::name(by_hand[i].second)),
                    MSGFLAG_INFO);
        if (by_hand.size() > max_hand_msgs)
            _MSG_INFO("Baseline filter '{}' removed {} more devices added to the baseline by hand",
                    rd.name, by_hand.size() - max_hand_msgs);

        g = end;
    }
}

void device_rules::timer_pass() {
    drain_alerts();

    if (const auto n = rule_skips.take(); n != 0)
        _MSG_ERROR("device rules: {} device evaluations took over {} ms in regex tests; their rules with "
                "a regex test were treated as not matching", n, kis_regex::max_device_match_time.count());

    // Timers don't overlap, so the pass state is only used here.  The queue is drained even
    // without rules so it can't hold devices that are gone.
    auto& changed = pass->changed;
    changed.clear();
    devicetracker->take_modified(changed);

    // Devices whose regex hold has ended are checked as changed ones, which drops a rule state
    // that only held them
    {
        const auto hold_now = devicerules::regex_hold::clock::now();
        kis_lock_guard<kis_mutex> lk(hold_mutex, "device_rules timer_pass");
        while (!held_devices.empty() && held_devices.front().until <= hold_now) {
            if (auto d = held_devices.front().dev.lock())
                changed.push_back(std::move(d));
            held_devices.pop_front();
        }
    }

    auto as = get_current();
    if (as == nullptr || as->rs->size() == 0) {
        changed.clear();
        return;
    }

    bool reload;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "device_rules timer_pass");
        reload = full_pending;
        full_pending = false;
    }

    const time_t now = Globalreg::globalreg->last_tv_sec;
    const size_t n = as->rs->size();

    if (pass->gen != as->gen) {
        pass->ctx.bind(as->rs.get(), &pass->env);
        pass->gen = as->gen;

        pass->every.assign(n, 0);
        pass->next_check.assign(n, 0);
        pass->due.assign(n, 0);

        for (size_t r = 0; r < n; r++) {
            const auto& rd = as->rs->rule(r);
            if (rd.baseline)
                pass->every[r] = baseline_enabled ? rd.every : 0;
            else if (rd.uses_now)
                pass->every[r] = rd.recheck != 0 ? rd.recheck : full_interval;
            if (pass->every[r] != 0)
                pass->next_check[r] = now + pass->every[r];
        }
    }

    // Rules using 'now', and baseline filters, whose time has come check every device,
    // changed or not
    bool any_due = false;
    for (size_t r = 0; r < n; r++) {
        pass->due[r] = pass->every[r] != 0 && now >= pass->next_check[r];
        if (pass->due[r]) {
            pass->next_check[r] = now + pass->every[r];
            any_due = true;
        }
    }

    const bool full = reload || any_due;

    if (any_due && as->any_baseline) {
        kis_lock_guard<kis_mutex> lk(bl_stats_mutex, "device_rules timer_pass");
        for (size_t r = 0; r < n; r++)
            if (pass->due[r] && !as->rule_want[r]) {
                auto& st = bl_stats[as->rs->rule(r).name];
                st.last_run = now;
                st.runs++;
            }
    }

    auto start = std::chrono::steady_clock::now();
    uint64_t evaluated = 0;
    std::vector<pending_change> changes;

    // A reload evaluates every device once with every rule, so the changed ones need
    // nothing more
    if (!reload) {
        for (const auto& dev : changed) {
            kis_device_lock dlk(dev, false);
            eval_device(*as, pass->ctx, dev, as->rule_want.data(), pass->out, pass->prev, changes);
            evaluated++;
        }
    }

    changed.clear();

    auto& bl_hits = pass->bl_hits;
    bl_hits.clear();

    if (full) {
        const uint8_t *want = reload ? as->rule_want.data() : pass->due.data();
        device_tracker_view_function_worker worker(
                [&](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                    eval_device(*as, pass->ctx, dev, want, pass->out, pass->prev, changes,
                            reload ? nullptr : &bl_hits);
                    evaluated++;
                    return false;
                });

        devicetracker->do_device_work(worker);
    }

    apply_changes(changes);

    if (!bl_hits.empty())
        apply_baseline(*as, bl_hits);
    bl_hits.clear();

    // Every device has been seen once, so the matches webhooks record from here are new
    if (full && webhooks != nullptr)
        webhooks->primed(as->gen);

    stat_passes++;
    stat_devices += evaluated;
    stat_last_us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start).count();
}

int device_rules::packet_hook(const std::shared_ptr<kis_packet>& in_pack) {
    auto as = get_current();
    if (as == nullptr || !as->any_live)
        return 1;

    auto devinfo = in_pack->fetch<kis_tracked_device_info>(pack_comp_device);
    if (devinfo == nullptr)
        return 1;

    thread_local live_ctx lc;

    if (lc.gen != as->gen) {
        lc.set = as;
        lc.ctx.bind(as->rs.get(), &lc.env);
        lc.gen = as->gen;
    }

    for (const auto& d : devinfo->devrefs) {
        if (d.second == nullptr)
            continue;
        kis_device_lock dlk(d.second, false);
        eval_device(*as, lc.ctx, d.second, as->live_want.data(), lc.out, lc.prev, lc.changes,
                nullptr, eval_pass::live);
    }

    apply_changes(lc.changes);

    return 1;
}

void device_rules::check_device(const std::shared_ptr<kis_tracked_device_base>& dev) {
    auto as = get_current();
    if (dev == nullptr || as == nullptr || as->rs->size() == 0)
        return;

    thread_local live_ctx lc;

    if (lc.gen != as->gen) {
        lc.set = as;
        lc.ctx.bind(as->rs.get(), &lc.env);
        lc.gen = as->gen;
    }

    {
        kis_device_lock dlk(dev, false);
        eval_device(*as, lc.ctx, dev, as->rule_want.data(), lc.out, lc.prev, lc.changes);
    }

    apply_changes(lc.changes);
}

std::shared_ptr<tracker_element> device_rules::rules_endpoint() {
    auto ret = std::make_shared<tracker_element_map>();

    auto f_backend = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.backend",
            tracker_element_factory<tracker_element_string>(), "how device rules are evaluated (jit or vm)");
    auto f_jiterr = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.jit_error",
            tracker_element_factory<tracker_element_string>(), "why device rules aren't using the jit");
    auto f_passes = entrytracker->register_and_get_field_as<tracker_element_uint64>("kismet.devicerules.passes",
            tracker_element_factory<tracker_element_uint64>(), "device rule passes run");
    auto f_devices = entrytracker->register_and_get_field_as<tracker_element_uint64>("kismet.devicerules.evaluated",
            tracker_element_factory<tracker_element_uint64>(), "devices evaluated by device rule passes");
    auto f_last = entrytracker->register_and_get_field_as<tracker_element_uint64>("kismet.devicerules.last_pass_us",
            tracker_element_factory<tracker_element_uint64>(), "duration of the last device rule pass, in microseconds");
    auto f_rules = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.rules",
            tracker_element_factory<tracker_element_vector>(), "device rules");
    auto f_sorts = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.sorts",
            tracker_element_factory<tracker_element_vector>(), "device sorts, for the rule_sort option of device views");
    auto f_api = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.api_rules",
            tracker_element_factory<tracker_element_string>(), "rules set with set.cmd, applied after the configured rules");
    auto f_api_save = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.api_save",
            tracker_element_factory<tracker_element_uint8>(), "rules set with set.cmd are saved and loaded at startup");

    ret->insert(f_backend);
    ret->insert(f_jiterr);
    ret->insert(f_passes);
    ret->insert(f_devices);
    ret->insert(f_last);
    ret->insert(f_rules);
    ret->insert(f_sorts);
    ret->insert(f_api);
    ret->insert(f_api_save);

    {
        kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules rules_endpoint");
        f_api->set(api_text);
    }
    f_api_save->set(api_save);

    f_passes->set(stat_passes.load());
    f_devices->set(stat_devices.load());
    f_last->set(stat_last_us.load());

    auto as = get_current();
    if (as == nullptr) {
        f_backend->set("none");
        return ret;
    }

    f_backend->set(as->jit ? "jit" : "vm");
    f_jiterr->set(as->jit_error);

    std::map<std::string, rule_source> srcs;
    {
        kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules rules_endpoint sources");
        srcs = sources;
    }
    auto from = [&srcs](const std::string& origin) { return source_of(srcs, origin); };
    const auto counts = count_matches();
    auto matching = [&counts](const std::string& name) -> uint64_t {
        auto ci = counts.find(name);
        return ci == counts.end() ? 0 : ci->second;
    };

    // Rules that are switched off are listed where they'd be in the set
    auto off = as->disabled.begin();
    for (size_t i = 0, n = 0; i < as->rs->size() || off != as->disabled.end(); n++) {
        if (off != as->disabled.end() && (off->first <= n || i >= as->rs->size())) {
            f_rules->push_back(rule_record(*off->second, from(off->second->origin), false, 0));
            ++off;
            continue;
        }
        const auto& rd = as->rs->rule(i);
        f_rules->push_back(rule_record(rd, from(rd.origin), true, matching(rd.name)));
        i++;
    }

    for (size_t i = 0; i < as->rs->sort_count(); i++)
        f_sorts->push_back(sort_record(as->rs->sort(i), from(as->rs->sort(i).origin)));

    return ret;
}

std::map<std::string, uint64_t> device_rules::count_matches() {
    kis_lock_guard<kis_mutex> lk(count_mutex, "device_rules count_matches");

    const auto now = std::chrono::steady_clock::now();
    if (now - counts_at < count_max_age)
        return match_counts;

    std::map<std::string, uint64_t> counts;
    device_tracker_view_function_worker worker(
            [&](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                auto state = dev->get_sub_as<device_rule_state>(rule_state_id);
                if (state != nullptr)
                    for (const auto& m : *state->get_matched())
                        counts[m]++;
                return false;
            });
    devicetracker->do_readonly_device_work(worker);

    match_counts = std::move(counts);
    counts_at = now;
    return match_counts;
}

std::shared_ptr<tracker_element_map> device_rules::rule_record(const devicerules::rule_def& rd,
        const rule_source& src, bool enabled, uint64_t matching) {
    auto r = std::make_shared<tracker_element_map>();

    auto name = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.name",
            tracker_element_factory<tracker_element_string>(), "rule name");
    auto source = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.source",
            tracker_element_factory<tracker_element_string>(), "rule text");
    auto description = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.description",
            tracker_element_factory<tracker_element_string>(), "what the rule finds");
    auto tags = entrytracker->register_and_get_field_as<tracker_element_vector_string>("kismet.devicerules.rule.tags",
            tracker_element_factory<tracker_element_vector_string>(), "tags set by the rule");
    auto color = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.color",
            tracker_element_factory<tracker_element_string>(), "highlight color set by the rule");
    auto view = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.view",
            tracker_element_factory<tracker_element_string>(), "view of devices matching the rule");
    auto alert = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.alert",
            tracker_element_factory<tracker_element_uint8>(), "rule raises an alert");
    auto live = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.live",
            tracker_element_factory<tracker_element_uint8>(), "rule is checked on every packet");
    auto exclude = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.exclude",
            tracker_element_factory<tracker_element_uint8>(), "rule leaves matching devices out of the default view");
    auto origin = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.origin",
            tracker_element_factory<tracker_element_string>(), "file and line the rule came from");

    name->set(rd.name);
    source->set(rd.source);
    description->set(rd.description);
    for (const auto& t : rd.tags)
        tags->push_back(t);
    color->set(rd.color);
    if (rd.view)
        view->set(fmt::format("rule-{}", rd.name));
    alert->set(rd.alert);
    live->set(rd.live);
    exclude->set(rd.exclude);
    if (!rd.origin.empty())
        origin->set(fmt::format("{}:{}", rd.origin, rd.line));

    r->insert(name);
    r->insert(source);
    r->insert(description);
    r->insert(tags);
    r->insert(color);
    r->insert(view);
    r->insert(alert);
    r->insert(live);
    r->insert(exclude);
    r->insert(origin);
    auto from_type = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.from_type",
            tracker_element_factory<tracker_element_string>(), "what defined the rule: file, config, plugin or api");
    auto from_name = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.from_name",
            tracker_element_factory<tracker_element_string>(), "the file, config file or plugin that defined the rule");
    from_type->set(src.type);
    from_name->set(src.name);
    r->insert(from_type);
    r->insert(from_name);

    auto f_recheck = entrytracker->register_and_get_field_as<tracker_element_uint32>("kismet.devicerules.rule.recheck",
            tracker_element_factory<tracker_element_uint32>(),
            "seconds between checks of devices that haven't changed, for rules that change over time; 0 never");
    f_recheck->set(rd.uses_now && !rd.baseline ? (rd.recheck != 0 ? rd.recheck : full_interval) : 0);
    r->insert(f_recheck);

    if (rd.baseline) {
        auto f_bl = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.rule.baseline",
                tracker_element_factory<tracker_element_string>(),
                "for a baseline filter, what it does: add or remove");
        auto f_every = entrytracker->register_and_get_field_as<tracker_element_uint32>("kismet.devicerules.rule.every",
                tracker_element_factory<tracker_element_uint32>(), "seconds between runs of a baseline filter");
        auto f_eph = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.ephemeral",
                tracker_element_factory<tracker_element_uint8>(), "baseline filter tags are for this run only");
        auto f_exp = entrytracker->register_and_get_field_as<tracker_element_uint32>("kismet.devicerules.rule.expire",
                tracker_element_factory<tracker_element_uint32>(),
                "seconds until a baseline filter's tag comes off again; 0 never");
        auto f_active = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.baseline_active",
                tracker_element_factory<tracker_element_uint8>(),
                "baseline filters run: device_rules.baseline.enabled is on");

        f_bl->set(rd.remove ? "remove" : "add");
        f_every->set(rd.every);
        f_eph->set(rd.ephemeral);
        f_exp->set(rd.expire);
        f_active->set(baseline_enabled);
        r->insert(f_bl);
        r->insert(f_every);
        r->insert(f_eph);
        r->insert(f_exp);
        r->insert(f_active);

        baseline_stats st;
        {
            kis_lock_guard<kis_mutex> lk(bl_stats_mutex, "device_rules rule_record");
            auto si = bl_stats.find(rd.name);
            if (si != bl_stats.end())
                st = si->second;
        }

        const std::pair<const char *, uint64_t> counts[] = {
            {"kismet.devicerules.rule.last_run", (uint64_t) st.last_run},
            {"kismet.devicerules.rule.runs", st.runs},
            {"kismet.devicerules.rule.added", st.added},
            {"kismet.devicerules.rule.removed", st.removed},
            {"kismet.devicerules.rule.expired", st.expired},
            {"kismet.devicerules.rule.held", st.held},
            {"kismet.devicerules.rule.over_limit", st.skipped},
        };
        constexpr const char *count_desc[] = {
            "when a baseline filter last ran",
            "times a baseline filter has run",
            "devices a baseline filter added to the baseline",
            "devices a baseline filter removed from the baseline",
            "devices a baseline filter's tag expired from",
            "devices outside the baseline a remove filter held out",
            "matches a baseline filter left for a later run, over device_rules.baseline.max_changes",
        };
        for (size_t i = 0; i < std::size(counts); i++) {
            auto f = entrytracker->register_and_get_field_as<tracker_element_uint64>(counts[i].first,
                    tracker_element_factory<tracker_element_uint64>(), count_desc[i]);
            f->set(counts[i].second);
            r->insert(f);
        }
    }

    auto f_enabled = entrytracker->register_and_get_field_as<tracker_element_uint8>("kismet.devicerules.rule.enabled",
            tracker_element_factory<tracker_element_uint8>(), "rule is in use; 0 when it's switched off with enable.cmd");
    f_enabled->set(enabled);
    r->insert(f_enabled);

    auto f_matching = entrytracker->register_and_get_field_as<tracker_element_uint64>("kismet.devicerules.rule.matching",
            tracker_element_factory<tracker_element_uint64>(), "devices matching the rule as of their last check");
    f_matching->set(matching);
    r->insert(f_matching);

    return r;
}

std::shared_ptr<tracker_element_map> device_rules::sort_record(const devicerules::sort_def& sd,
        const rule_source& src) {
    auto r = std::make_shared<tracker_element_map>();

    auto name = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.sort.name",
            tracker_element_factory<tracker_element_string>(), "sort name");
    auto source = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.sort.source",
            tracker_element_factory<tracker_element_string>(), "sort text");
    auto origin = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.sort.origin",
            tracker_element_factory<tracker_element_string>(), "file and line the sort came from");

    name->set(sd.name);
    source->set(sd.source);
    if (!sd.origin.empty())
        origin->set(fmt::format("{}:{}", sd.origin, sd.line));

    r->insert(name);
    r->insert(source);
    r->insert(origin);
    auto from_type = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.sort.from_type",
            tracker_element_factory<tracker_element_string>(), "what defined the sort: file, config, plugin or api");
    auto from_name = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.sort.from_name",
            tracker_element_factory<tracker_element_string>(), "the file, config file or plugin that defined the sort");
    from_type->set(src.type);
    from_name->set(src.name);
    r->insert(from_type);
    r->insert(from_name);

    return r;
}

std::shared_ptr<tracker_element> device_rules::sources_endpoint() {
    auto ret = std::make_shared<tracker_element_map>();

    auto f_sources = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.sources",
            tracker_element_factory<tracker_element_vector>(), "device rules and sorts by what defined them");
    ret->insert(f_sources);

    auto as = get_current();
    if (as == nullptr)
        return ret;

    std::map<std::string, rule_source> srcs;
    {
        kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules sources_endpoint");
        srcs = sources;
    }
    auto from = [&srcs](const std::string& origin) { return source_of(srcs, origin); };

    struct group {
        std::shared_ptr<tracker_element_vector> rules, sorts, files, replaced;
    };
    // Groups in the order their first rule or sort comes in
    std::map<std::pair<std::string, std::string>, group> groups;

    auto group_of = [&](const std::string& origin) -> group& {
        auto src = from(origin);
        auto key = std::make_pair(src.type, src.name);
        auto g = groups.find(key);
        if (g != groups.end())
            return g->second;

        auto m = std::make_shared<tracker_element_map>();
        auto type = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.source.type",
                tracker_element_factory<tracker_element_string>(), "what defined these: file, config, plugin or api");
        auto name = entrytracker->register_and_get_field_as<tracker_element_string>("kismet.devicerules.source.name",
                tracker_element_factory<tracker_element_string>(), "the file, config file or plugin");
        group ng;
        ng.files = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.source.files",
                tracker_element_factory<tracker_element_vector>(), "files the rules and sorts came from");
        ng.rules = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.source.rules",
                tracker_element_factory<tracker_element_vector>(), "rules, in rule order");
        ng.sorts = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.source.sorts",
                tracker_element_factory<tracker_element_vector>(), "sorts");
        ng.replaced = entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.devicerules.source.replaced",
                tracker_element_factory<tracker_element_vector>(), "rules and sorts these replaced");
        type->set(src.type);
        name->set(src.name);
        m->insert(type);
        m->insert(name);
        m->insert(ng.files);
        m->insert(ng.rules);
        m->insert(ng.sorts);
        m->insert(ng.replaced);
        f_sources->push_back(m);
        return groups.emplace(key, ng).first->second;
    };

    std::map<std::pair<std::string, std::string>, std::unordered_set<std::string>> seen_files;
    auto add_file = [&](group& g, const std::string& origin) {
        auto src = from(origin);
        if (origin.empty() || origin == api_origin ||
                !seen_files[std::make_pair(src.type, src.name)].insert(origin).second)
            return;
        auto f = std::make_shared<tracker_element_string>();
        f->set(origin);
        g.files->push_back(f);
    };

    const auto counts = count_matches();

    auto off = as->disabled.begin();
    for (size_t i = 0, n = 0; i < as->rs->size() || off != as->disabled.end(); n++) {
        const bool is_off = off != as->disabled.end() && (off->first <= n || i >= as->rs->size());
        const auto& rd = is_off ? *off->second : as->rs->rule(i);
        auto& g = group_of(rd.origin);
        add_file(g, rd.origin);
        auto ci = counts.find(rd.name);
        g.rules->push_back(rule_record(rd, from(rd.origin), !is_off,
                    is_off || ci == counts.end() ? 0 : ci->second));
        if (is_off)
            ++off;
        else
            i++;
    }

    for (size_t i = 0; i < as->rs->sort_count(); i++) {
        const auto& sd = as->rs->sort(i);
        auto& g = group_of(sd.origin);
        add_file(g, sd.origin);
        g.sorts->push_back(sort_record(sd, from(sd.origin)));
    }

    for (const auto& x : as->rs->replaced) {
        auto& g = group_of(x.by);
        auto s = std::make_shared<tracker_element_string>();
        s->set(x.text);
        g.replaced->push_back(s);
    }

    return ret;
}

namespace {
    // Only what the API text replaced; the configured rules' own replacements are logged at startup
    std::vector<std::string> api_replaced(const devicerules::ruleset& rs) {
        std::vector<std::string> r;
        for (const auto& x : rs.replaced)
            if (x.by == api_origin)
                r.push_back(x.text);
        return r;
    }

    void json_error(std::ostream& stream, const devicerules::parse_error& e) {
        nlohmann::json j;
        j["ok"] = false;
        j["error"] = e.what();
        j["line"] = e.line;
        j["col"] = e.col;
        stream << j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }

    std::string rules_param(std::shared_ptr<kis_net_beast_httpd_connection> con) {
        auto& j = con->json();
        if (!j.contains("rules") || !j["rules"].is_string())
            throw std::runtime_error("expected 'rules'");
        auto s = j["rules"].get<std::string>();
        if (s.size() > max_rules_text)
            throw std::runtime_error("rules are too large");
        return s;
    }
}

void device_rules::check_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());
    con->set_mime_type("application/json");

    try {
        auto text = rules_param(con);

        // Checked as the API rules, after the configured rules, as set.cmd would load them
        std::shared_ptr<active_set> as;
        {
            kis_lock_guard<kis_mutex> lk(set_mutex, "device_rules check");
            as = build_set(text);
        }

        nlohmann::json j;
        j["ok"] = true;
        j["backend"] = as->jit ? "jit" : "vm";
        j["replaced"] = api_replaced(*as->rs);
        auto names = nlohmann::json::array();
        for (size_t i = 0; i < as->rs->size(); i++)
            names.push_back(as->rs->rule(i).name);
        j["rules"] = names;
        auto snames = nlohmann::json::array();
        for (size_t i = 0; i < as->rs->sort_count(); i++)
            snames.push_back(as->rs->sort(i).name);
        j["sorts"] = snames;
        stream << j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    } catch (const devicerules::parse_error& e) {
        json_error(stream, e);
    } catch (const std::exception& e) {
        con->set_status(400);
        stream << nlohmann::json{{"ok", false}, {"error", e.what()}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }
}

void device_rules::set_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());
    con->set_mime_type("application/json");

    try {
        bool saved;
        std::string save_err;
        auto as = set_api_rules(rules_param(con), saved, save_err);

        nlohmann::json j{{"ok", true}, {"rules", as->rs->size()}, {"sorts", as->rs->sort_count()},
            {"backend", as->jit ? "jit" : "vm"}, {"replaced", api_replaced(*as->rs)}, {"saved", saved}};
        if (!save_err.empty())
            j["save_error"] = save_err;
        stream << j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    } catch (const devicerules::parse_error& e) {
        json_error(stream, e);
    } catch (const std::exception& e) {
        con->set_status(400);
        stream << nlohmann::json{{"ok", false}, {"error", e.what()}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }
}

void device_rules::enable_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());
    con->set_mime_type("application/json");

    try {
        auto& j = con->json();
        if (!j.contains("rule") || !j["rule"].is_string())
            throw std::runtime_error("expected 'rule', a rule name");
        if (!j.contains("enabled") || !j["enabled"].is_boolean())
            throw std::runtime_error("expected 'enabled', true or false");

        const auto name = j["rule"].get<std::string>();
        const bool enabled = j["enabled"].get<bool>();

        if (!plain_rule_name(name))
            throw std::runtime_error("no such device rule");

        std::string save_err;
        const bool saved = set_rule_enabled(name, enabled, save_err);

        nlohmann::json r{{"ok", true}, {"rule", name}, {"enabled", enabled}, {"saved", saved}};
        if (!save_err.empty())
            r["save_error"] = save_err;
        stream << r.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    } catch (const devicerules::parse_error& e) {
        json_error(stream, e);
    } catch (const std::exception& e) {
        con->set_status(400);
        stream << nlohmann::json{{"ok", false}, {"error", e.what()}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }
}

void device_rules::test_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());
    con->set_mime_type("application/json");

    try {
        auto text = rules_param(con);
        auto& j = con->json();

        if (!j.contains("device") || !j["device"].is_string())
            throw std::runtime_error("expected 'device', a device key");

        auto key = device_key(j["device"].get<std::string>());
        if (key.get_error())
            throw std::runtime_error("invalid device key");

        auto dev = devicetracker->fetch_device(key);
        if (dev == nullptr) {
            con->set_status(404);
            stream << nlohmann::json{{"ok", false}, {"error", "no such device"}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
            return;
        }

        auto as = compile_set(text);

        kismet_env env;
        devicerules::eval_ctx ctx;
        ctx.bind(as->rs.get(), &env);
        std::vector<uint8_t> out(as->rs->size());

        {
            kis_device_lock dlk(dev, true);
            env.root = dev.get();
            ctx.next_device(Globalreg::globalreg->last_tv_sec);
            as->rs->eval_all(ctx, nullptr, out.data());
            env.reset();
        }

        note_over(ctx);

        nlohmann::json res;
        res["ok"] = true;
        auto m = nlohmann::json::object();
        for (size_t i = 0; i < as->rs->size(); i++)
            m[as->rs->rule(i).name] = out[i] != 0;
        res["matches"] = m;
        stream << res.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    } catch (const devicerules::parse_error& e) {
        json_error(stream, e);
    } catch (const std::exception& e) {
        con->set_status(400);
        stream << nlohmann::json{{"ok", false}, {"error", e.what()}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    }
}
