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

#include "trackedelement_workers.h"
#include "messagebus.h"

std::shared_ptr<tracker_element_vector> tracker_element_worker::do_work(std::shared_ptr<tracker_element_vector> v) {
    auto matched_work = std::make_shared<tracker_element_vector>(v->get_id());

    for (auto i : *v) {
        if (match_element(i))
            matched_work->push_back(i);
    }

    set_matched_elements(matched_work);

    return matched;
}

void tracker_element_worker::set_matched_elements(std::shared_ptr<tracker_element_vector> elements) {
    kis_lock_guard<kis_mutex> lk(mutex);
    matched->clear();
    matched->set(elements->begin(), elements->end());
}

bool tracker_element_function_worker::match_element(std::shared_ptr<tracker_element> element) {
    return filter(element);
}

tracker_element_regex_worker::pcre_filter::pcre_filter(const std::string& in_target, const std::string& in_regex) :
    target{kis_regex::checked_field(in_target)},
    target_path{resolve_tracker_element_path(target)},
    re{in_regex} { }

tracker_element_regex_worker::tracker_element_regex_worker(const std::vector<std::shared_ptr<tracker_element_regex_worker::pcre_filter>>& in_filter_vec,
        deadline_t deadline) :
    ticker{deadline} {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    if (in_filter_vec.size() > kis_regex::max_filter_pairs)
        throw kis_regex::regex_error(kis_regex::error_text::too_many_pairs);
    filter_vec = in_filter_vec;
#else
    throw kis_regex::regex_error(kis_regex::error_text::no_pcre);
#endif
}

tracker_element_regex_worker::tracker_element_regex_worker(const nlohmann::json& json, deadline_t deadline) :
    tracker_element_regex_worker(kis_regex::filter_pairs(json), deadline) { }

tracker_element_regex_worker::tracker_element_regex_worker(const std::vector<std::pair<std::string, std::string>>& str_pcre_vec,
        deadline_t deadline) :
    ticker{deadline} {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    kis_regex::check_filter_pairs(str_pcre_vec);

    for (const auto& [field, regex] : str_pcre_vec)
        filter_vec.push_back(std::make_shared<tracker_element_regex_worker::pcre_filter>(field, regex));
#else
    throw kis_regex::regex_error(kis_regex::error_text::no_pcre);
#endif
}

bool tracker_element_regex_worker::match_element(std::shared_ptr<tracker_element> element) {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    ticker.tick();

    for (const auto& i : filter_vec) {
        auto fields = get_tracker_element_multi_path(i->target_path, element);

        for (auto fi : fields) {
            std::string val;

            if (fi->get_type() == tracker_type::tracker_string ||
                    fi->get_type() == tracker_type::tracker_string_pointer)
                val = get_tracker_value<std::string>(fi);
            else if (fi->get_type() == tracker_type::tracker_mac_addr)
                val = get_tracker_value<mac_addr>(fi).mac_to_string();
            else if (fi->get_type() == tracker_type::tracker_uuid)
                val = get_tracker_value<uuid>(fi).uuid_to_string();
            else if (fi->get_type() == tracker_type::tracker_byte_array) 
                val = static_cast<tracker_element_byte_array *>(fi.get())->get();
            else if (!Globalreg::globalreg->entrytracker->search_xform(fi, val))
                continue;

            // Stop matching as soon as we find a hit; an entry too expensive to match doesn't
            switch (i->re.match(val, scratch)) {
                case kis_regex::match_result::match:
                    return true;
                case kis_regex::match_result::limit:
                    skipped++;
                    return false;
                case kis_regex::match_result::no_match:
                    break;
            }

            if (!ticker.end_match()) {
                skipped++;
                return false;
            }
        }
    }
#endif

    return false;
}

void tracker_element_regex_worker::report_skipped() const {
    const auto n = kis_regex::ssid_skip_log().add(skipped);
    if (n > 0)
        _MSG_ERROR("regex filter: {} SSID groups skipped, too expensive to match", n);
}

tracker_element_stringmatch_worker::tracker_element_stringmatch_worker(const std::string& in_query,
        const std::vector<std::vector<int>>& in_paths) :
    query{in_query},
    fieldpaths{in_paths} { 

    mac_addr::prepare_search_term(query, mac_query_term, mac_query_term_len);
}

bool tracker_element_stringmatch_worker::match_element(std::shared_ptr<tracker_element> element) {
    bool matched = false;

    for (auto i : fieldpaths) {
        auto field = get_tracker_element_path(i, element);

        if (field == nullptr)
            continue;

        if (field->get_type() == tracker_type::tracker_string ||
                field->get_type() == tracker_type::tracker_string_pointer) {
            // We can only do a straight string match against string fields
            matched = get_tracker_value<std::string>(field).find(query) != std::string::npos;
        } else if (field->get_type() == tracker_type::tracker_byte_array) {
            // Try a raw string match against a binary field
            matched = static_cast<tracker_element_byte_array *>(field.get())->get().find(query) != std::string::npos;
        } else if (field->get_type() == tracker_type::tracker_mac_addr && mac_query_term_len != 0) {
            // If we were able to interpret the query term as a partial
            // mac address, do a mac compare
            matched = 
                static_cast<tracker_element_mac_addr *>(field.get())->get().partial_search(mac_query_term, mac_query_term_len);
        } else {
            std::string val;

            if (Globalreg::globalreg->entrytracker->search_xform(field, val)) {
                matched = val.find(query) != std::string::npos;
            }
        }

        if (matched)
            return true;
    }

    return false;
}


tracker_element_icasestringmatch_worker::tracker_element_icasestringmatch_worker(const std::string& in_query,
        const std::vector<std::vector<int>>& in_paths) :
    query{in_query},
    fieldpaths{in_paths} { 

    mac_addr::prepare_search_term(query, mac_query_term, mac_query_term_len);
}

bool tracker_element_icasestringmatch_worker::match_element(std::shared_ptr<tracker_element> element) {
    bool matched = false;

    auto icasesearch = [](const std::string& haystack, const std::string& needle) -> bool {
        auto pos = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                [](unsigned char ch1, unsigned char ch2) -> bool {
                    return std::toupper(ch1) == std::toupper(ch2);
                });
        return (pos != haystack.end());
    };

    for (auto i : fieldpaths) {
        auto field = get_tracker_element_path(i, element);

        if (field == nullptr)
            continue;

        if (field->get_type() == tracker_type::tracker_string ||
                field->get_type() == tracker_type::tracker_string_pointer) {
            // We can only do a straight string match against string fields
            matched = icasesearch(get_tracker_value<std::string>(field), query);
        } else if (field->get_type() == tracker_type::tracker_byte_array) {
            // Try a raw string match against a binary field
            matched = icasesearch(static_cast<tracker_element_byte_array *>(field.get())->get(), query);
        } else if (field->get_type() == tracker_type::tracker_mac_addr && mac_query_term_len != 0) {
            // If we were able to interpret the query term as a partial
            // mac address, do a mac compare
            matched = static_cast<tracker_element_mac_addr *>(field.get())->get().partial_search(mac_query_term, mac_query_term_len);
        } else {
            std::string val;

            if (Globalreg::globalreg->entrytracker->search_xform(field, val)) {
                matched = icasesearch(val, query);
            }
        }

        if (matched)
            return true;
    }

    return false;
}
