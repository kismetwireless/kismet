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

#ifndef __TRACKEDELEMENT_WORKERS__
#define __TRACKEDELEMENT_WORKERS__ 

#include "config.h"

#include <functional>

#include "kis_mutex.h"
#include "trackedelement.h"
#include "trackedcomponent.h"
#include "nlohmann/json.hpp"
#include "regex_filter.h"

class tracker_element_worker {
public:
    tracker_element_worker() {
        mutex.set_name("tracker_element_worker");
        matched = std::make_shared<tracker_element_vector>();
    }
    virtual ~tracker_element_worker() { }

    // Match against a vector of elements; caller is responsible for ensuring this vector is protected
    // and stable.
    virtual std::shared_ptr<tracker_element_vector> do_work(std::shared_ptr<tracker_element_vector> v);

    virtual std::shared_ptr<tracker_element_vector> get_matched_elements() {
        return matched;
    }

protected:
    virtual bool match_element(std::shared_ptr<tracker_element> element) = 0;
    virtual void set_matched_elements(std::shared_ptr<tracker_element_vector> elements);

    kis_mutex mutex;
    std::shared_ptr<tracker_element_vector> matched;
};

class tracker_element_function_worker : public tracker_element_worker {
public:
    using filter_cb = std::function<bool (std::shared_ptr<tracker_element>)>;

    tracker_element_function_worker(filter_cb cb) :
        filter{cb} { }

    tracker_element_function_worker(const tracker_element_function_worker& w) {
        filter = w.filter;
        matched = w.matched;
    }

    virtual ~tracker_element_function_worker() { }

    virtual bool match_element(std::shared_ptr<tracker_element> element) override;

protected:
    filter_cb filter;
};

class tracker_element_regex_worker : public tracker_element_worker {
public:
    struct pcre_filter {
        pcre_filter(const std::string& target, const std::string& in_regex);

        std::string target;
        std::vector<int> target_path;
        kis_regex::bounded_regex re;
    };

    using deadline_t = std::chrono::steady_clock::time_point;

    // Limits and errors as device_tracker_view_regex_worker: a kis_regex::regex_error with
    // fixed text; an entry whose matching hits a limit doesn't match and is counted, and
    // matching throws only once the deadline passes
    tracker_element_regex_worker(const std::vector<std::shared_ptr<tracker_element_regex_worker::pcre_filter>>& filter_vec,
            deadline_t deadline = deadline_t::max());
    tracker_element_regex_worker(const nlohmann::json& json_pcre_vec, deadline_t deadline = deadline_t::max());
    tracker_element_regex_worker(const std::vector<std::pair<std::string, std::string>>& str_pcre_vec,
            deadline_t deadline = deadline_t::max());

    // A copy gets its own match scratch
    tracker_element_regex_worker(const tracker_element_regex_worker& w) :
        tracker_element_worker{},
        filter_vec{w.filter_vec},
        ticker{w.ticker} {
        matched = w.matched;
    }

    virtual ~tracker_element_regex_worker() { }

    virtual bool match_element(std::shared_ptr<tracker_element> element) override;

    // Entries skipped on a limit hit, and the rate-limited log line for them (which names
    // SSID groups, this worker's only user); call after the walk with no locks held
    size_t get_skipped() const { return skipped; }
    void report_skipped() const;

    // Every filter's resolved field path
    std::vector<std::vector<int>> target_paths() const {
        auto r = std::vector<std::vector<int>>{};
        for (const auto& f : filter_vec)
            r.push_back(f->target_path);
        return r;
    }

protected:
    std::vector<std::shared_ptr<tracker_element_regex_worker::pcre_filter>> filter_vec;
    kis_regex::match_scratch scratch;
    kis_regex::deadline_ticker ticker;
    size_t skipped = 0;
};

class tracker_element_stringmatch_worker : public tracker_element_worker {
public:
    tracker_element_stringmatch_worker(const std::string& in_query,
            const std::vector<std::vector<int>>& in_paths);
    tracker_element_stringmatch_worker(const tracker_element_stringmatch_worker& w) {
        query = w.query;
        fieldpaths = w.fieldpaths;
        mac_query_term = w.mac_query_term;
        mac_query_term_len = w.mac_query_term_len;
        matched = w.matched;
    }

    virtual ~tracker_element_stringmatch_worker() { }

    virtual bool match_element(std::shared_ptr<tracker_element> element) override;

protected:
    std::string query;
    std::vector<std::vector<int>> fieldpaths;
    uint64_t mac_query_term;
    unsigned int mac_query_term_len;

};

class tracker_element_icasestringmatch_worker : public tracker_element_worker {
public:
    tracker_element_icasestringmatch_worker(const std::string& in_query,
            const std::vector<std::vector<int>>& in_paths);
    tracker_element_icasestringmatch_worker(const tracker_element_icasestringmatch_worker& w) {
        query = w.query;
        fieldpaths = w.fieldpaths;
        mac_query_term = w.mac_query_term;
        mac_query_term_len = w.mac_query_term_len;
        matched = w.matched;
    }

    virtual ~tracker_element_icasestringmatch_worker() { }

    virtual bool match_element(std::shared_ptr<tracker_element> element) override;

protected:
    std::string query;
    std::vector<std::vector<int>> fieldpaths;
    uint64_t mac_query_term;
    unsigned int mac_query_term_len;

};

#endif /* ifndef TRACKEDELEMENT_WORKERS */
