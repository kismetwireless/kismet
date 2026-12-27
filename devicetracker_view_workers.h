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

#ifndef __DEVICE_VIEW_WORKERS_H__
#define __DEVICE_VIEW_WORKERS_H__

#include "config.h"

#include <array>
#include <chrono>
#include <functional>

#include "kis_mutex.h"
#include "uuid.h"
#include "trackedelement.h"
#include "trackedcomponent.h"
#include "devicetracker_component.h"
#include "devicetracker_view_search.h"
#include "regex_filter.h"

class device_tracker_view_worker {
public:
    device_tracker_view_worker() {
        mutex.set_name("device_tracker_view_worker");
    }
    virtual ~device_tracker_view_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) = 0;
    virtual std::shared_ptr<tracker_element_vector> getMatchedDevices() {
        return matched;
    }

    virtual void finalize() { }

protected:
    friend class device_tracker_view;

    virtual void set_matched_devices(std::shared_ptr<tracker_element_vector> devices);

    kis_mutex mutex;
    std::shared_ptr<tracker_element_vector> matched;
};

class device_tracker_view_function_worker : public device_tracker_view_worker {
public:
    using filter_cb = std::function<bool (std::shared_ptr<kis_tracked_device_base>)>;

    device_tracker_view_function_worker(filter_cb cb);
    device_tracker_view_function_worker(const device_tracker_view_function_worker& w) {
        filter = w.filter;
        matched = w.matched;
    }

    virtual ~device_tracker_view_function_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) override;

protected:
    filter_cb filter;
};

// Field:Regex matcher
class device_tracker_view_regex_worker : public device_tracker_view_worker {
public:
    struct pcre_filter {
        pcre_filter(const std::string& target, const std::string& in_regex);

        std::string target;
        std::vector<int> target_path;
        kis_regex::bounded_regex re;
    };

    using deadline_t = std::chrono::steady_clock::time_point;

    // Filters and errors use the limits in regex_limits.h; every error is a
    // kis_regex::regex_error with fixed text.  A device whose matching hits a limit or the
    // per-device ceiling doesn't match and is counted; matching throws only once the
    // deadline passes, which ends the device walk.

    // Filter based on a prepared vector
    device_tracker_view_regex_worker(const std::vector<std::shared_ptr<device_tracker_view_regex_worker::pcre_filter>>& filter_vec,
            deadline_t deadline = deadline_t::max());

    // Build the filters from a request's "regex" value, a list of [field, regex] pairs
    device_tracker_view_regex_worker(const nlohmann::json& json_pcre_vec, deadline_t deadline = deadline_t::max());

    // Build the filters from a vector of field:pcre pairs
    device_tracker_view_regex_worker(const std::vector<std::pair<std::string, std::string>>& str_pcre_vec,
            deadline_t deadline = deadline_t::max());

    // A copy gets its own match scratch
    device_tracker_view_regex_worker(const device_tracker_view_regex_worker& w) :
        device_tracker_view_worker{},
        filter_vec{w.filter_vec},
        ticker{w.ticker} {
        matched = w.matched;
    }

    virtual ~device_tracker_view_regex_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) override;

    // Devices skipped on a limit hit, and the rate-limited log line for them; call after the
    // walk with no locks held
    size_t get_skipped() const { return skipped; }
    void report_skipped() const;

protected:
    std::vector<std::shared_ptr<device_tracker_view_regex_worker::pcre_filter>> filter_vec;
    kis_regex::match_scratch scratch;
    kis_regex::deadline_ticker ticker;
    size_t skipped = 0;
};

// Generic string search for any string-like value (and a few more complex values, like MAC addresses).
// Searches multiple fields for a given string
class device_tracker_view_stringmatch_worker : public device_tracker_view_worker {
public:
    // Match a given string against a list of resolved field paths
    device_tracker_view_stringmatch_worker(const std::string& in_query,
            const std::vector<std::vector<int>>& in_paths);
    device_tracker_view_stringmatch_worker(const device_tracker_view_stringmatch_worker& w) {
        query = w.query;
        fieldpaths = w.fieldpaths;
        mac_query_term = w.mac_query_term;
        mac_query_term_len = w.mac_query_term_len;
        matched = w.matched;
    }

    virtual ~device_tracker_view_stringmatch_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) override;

protected:
    std::string query;
    std::vector<std::vector<int>> fieldpaths;

    uint64_t mac_query_term;
    unsigned int mac_query_term_len;
};

// Generic string search for any string-like value (and a few more complex values, like MAC addresses).
// Searches multiple fields for a given string
class device_tracker_view_icasestringmatch_worker : public device_tracker_view_worker {
public:
    // Match a given string against a list of resolved field paths, and against paths that
    // may cross containers (list_paths).  Devices checked after the deadline don't match,
    // and timed_out() says so.
    device_tracker_view_icasestringmatch_worker(const std::string& in_query,
            const std::vector<std::vector<int>>& in_paths,
            const std::vector<std::vector<int>>& in_list_paths = {},
            std::chrono::steady_clock::time_point in_deadline = std::chrono::steady_clock::time_point::max());
    device_tracker_view_icasestringmatch_worker(const device_tracker_view_icasestringmatch_worker& w) {
        query = w.query;
        fieldpaths = w.fieldpaths;
        list_paths = w.list_paths;
        mac_query_term = w.mac_query_term;
        mac_query_term_len = w.mac_query_term_len;
        ipv4_ids = w.ipv4_ids;
        deadline = w.deadline;
        checked = w.checked;
        expired = w.expired;
        matched = w.matched;
    }

    virtual ~device_tracker_view_icasestringmatch_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) override;

    bool timed_out() const {
        return expired;
    }

protected:
    std::string query;
    std::vector<std::vector<int>> fieldpaths;
    std::vector<std::vector<int>> list_paths;

    uint64_t mac_query_term;
    unsigned int mac_query_term_len;

    // Field ids of the IPv4 fields searched as text; 0 when not registered
    std::array<uint16_t, std::size(ipv4_text_fields)> ipv4_ids{};

    std::chrono::steady_clock::time_point deadline;
    size_t checked = 0;
    bool expired = false;

    bool match_leaf(const shared_tracker_element& field) const;
};

#endif
