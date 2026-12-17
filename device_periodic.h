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

#ifndef KIS_DEVICE_PERIODIC_H
#define KIS_DEVICE_PERIODIC_H

#include <cstddef>
#include <ctime>
#include <map>
#include <unordered_map>
#include <vector>

namespace device_periodic {

// A stalled reader retains only keys, never device references. Its first
// pass, or a burst larger than the queue, uses the complete view.
template<typename Key, size_t Limit = 65536>
class pending {
public:
    void invalidate() {
        keys.clear();
        full = true;
    }

    void push(const Key& key) {
        if (full)
            return;
        if (keys.size() == Limit)
            invalidate();
        else
            keys.push_back(key);
    }

    bool take(std::vector<Key>& out) {
        out.clear();
        keys.swap(out);
        bool was_full = full;
        full = false;
        return was_full;
    }

private:
    bool full = true;
    std::vector<Key> keys;
};

// Keep an owner count even for frequencies with no recent devices. The
// channel RRD needs a zero sample there, but no sample after the last owner
// leaves. Devices last seen together on a frequency expire as a group.
template<typename Key>
class channel_counts {
public:
    bool needs_rebuild(time_t until) const {
        return !ready || until < cutoff;
    }

    void begin(time_t until, bool full) {
        ready = false;
        cutoff = until;
        if (full) {
            devices.clear();
            frequencies.clear();
            expiry.clear();
            return;
        }

        while (!expiry.empty() && expiry.begin()->first <= cutoff) {
            for (const auto& [freq, count] : expiry.begin()->second)
                frequencies.at(freq).active -= count;
            expiry.erase(expiry.begin());
        }
    }

    void remove(const Key& key) {
        auto it = devices.find(key);
        if (it == devices.end())
            return;

        auto [freq, last] = it->second;
        auto& counts = frequencies.at(freq);
        if (last > cutoff) {
            --counts.active;
            auto& bin = expiry.at(last);
            if (--bin.at(freq) == 0)
                bin.erase(freq);
            if (bin.empty())
                expiry.erase(last);
        }
        if (--counts.owners == 0)
            frequencies.erase(freq);
        devices.erase(it);
    }

    void update(const Key& key, double freq, time_t last) {
        auto it = devices.find(key);
        if (it != devices.end()) {
            if (it->second.freq == freq && it->second.last == last)
                return;
            remove(key);
        }
        devices.emplace(key, observation{freq, last});
        auto& counts = frequencies[freq];
        ++counts.owners;
        if (last > cutoff) {
            ++counts.active;
            ++expiry[last][freq];
        }
    }

    std::unordered_map<double, unsigned int> finish() {
        std::unordered_map<double, unsigned int> samples;
        samples.reserve(frequencies.size());
        for (const auto& [freq, counts] : frequencies)
            samples.emplace(freq, counts.active);
        ready = true;
        return samples;
    }

private:
    struct observation {
        double freq;
        time_t last;
    };
    struct totals {
        unsigned int owners = 0;
        unsigned int active = 0;
    };
    bool ready = false;
    time_t cutoff = 0;
    std::unordered_map<Key, observation> devices;
    std::unordered_map<double, totals> frequencies;
    std::map<time_t, std::unordered_map<double, unsigned int>> expiry;
};

}

#endif
