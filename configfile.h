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

#ifndef __CONFIGFILE_H__
#define __CONFIGFILE_H__

#include "config.h"

#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <pwd.h>

#include <array>
#include <string>
#include <map>
#include <vector>

#include "config_definition.h"
#include "config_names.h"
#include "globalregistry.h"
#include "macaddr.h"
#include "kis_mutex.h"

class header_value_config;

// Warn at startup about old option names in the config
inline constexpr bool report_legacy_config_names = true;

// Write the old option names into saved files (the web login, the server uuid), so an older
// Kismet still reads them after a downgrade
inline constexpr bool save_legacy_config_names = true;

class config_file {
public:
	config_file();
    ~config_file();

    int parse_config(const char *in_fname);
    int parse_config(const std::string& in_fname) {
        return parse_config(in_fname.c_str());
    }

    int parse_config_silent(const char *in_fname) {
        silent = true;
        return parse_config(in_fname);
    }

    int parse_config_silent(const std::string& in_fname) {
        return parse_config_silent(in_fname.c_str());
    }

	int save_config(const char *in_fname);
    int save_config(const std::string& in_fname) {
        return save_config(in_fname.c_str());
    }

    // Longest line the parser reads, newline included
    static constexpr size_t max_line_len = 8192;

    // Whether key=value can be saved as one line that reads back as the same key and value
    static bool line_safe(const std::string& key, const std::string& value);

    // Files Kismet writes back (such as the web login) hold only key=value lines; read one
    // as plain to ignore include and override lines in it
    void set_plain(bool in_plain) { plain = in_plain; }

    // Files that aren't Kismet configs (plugin manifests) keep their keys as written, without
    // the option name table; set before parsing
    void set_config_names(bool in_names) { use_names = in_names; }

    // Set a final override file that takes place after all other loading
    void set_final_override(const std::string& in_fname) {
        final_override = in_fname;
    }

    // Report the old option names the config used, and options set under two names with
    // different values; sent once, and only after the message clients exist
    void report_legacy_names();

    // The messages report_legacy_names sends, built from the final config; no values are
    // ever included, since options can hold passwords and keys.  Empty after the first call.
    std::vector<std::string> legacy_name_reports(bool in_legacy_names);

    // Each old option name the config used, as "old -> new (file:line)" at its first use
    std::vector<std::string> legacy_name_uses();

    // Config files listed in the warning before the rest are counted
    static constexpr size_t max_reported_legacy_files = 5;

    std::string fetch_opt(std::string in_key);
    std::string fetch_opt_dfl(std::string in_key, std::string in_dfl);
    std::vector<std::string> fetch_opt_vec(std::string in_key);

    // A value with the file and line it came from, and the option name as it was written
    struct sourced_value {
        std::string value;
        std::string file;
        int line;
        int col;
        std::string key;
    };

    std::vector<sourced_value> fetch_opt_vec_sourced(const std::string& in_key);

    // Every definition of a header:key=value,... option (kismet.source, kismet.gps) in load
    // order: its one-line values, whose line() is the value fetch_opt_vec returns, and for a
    // group root its tree groups (config_definition.h).  Problems are sent as errors, naming
    // files and lines but never values.
    std::vector<config_definition> fetch_opt_definitions(const std::string& in_key);

    // The same, returning the problems instead of sending them
    std::vector<config_definition> fetch_opt_definitions(const std::string& in_key,
            std::vector<std::string>& out_errors);

	// Fetch a true/false t/f value with a default (ie value returned if not
	// equal to true, or missing.)
	int fetch_opt_bool(std::string in_key, int dvalue);

    // True when any value of the option is true, for a switch several old names share where
    // any one of them turned it on
    bool fetch_opt_bool_any(const std::string& in_key);

    // Fetch an opt as a simple path
    std::string fetch_opt_path(const std::string& in_key, const std::string& in_dfl);

    // Fetch an option as a pre-parsed multivalue group
    header_value_config fetch_opt_complex(const std::string& in_key);

    // Older API
    int fetch_opt_int(const std::string& in_key, int dvalue);
    unsigned int fetch_opt_uint(const std::string& in_key, unsigned int dvalue);
    unsigned long int fetch_opt_ulong(const std::string& in_key, unsigned long dvalue);

    // New C++ api; fetch an opt as a type parsed by string_to_n.  If the key is not found,
    // or its value is not entirely a valid T, the default value is used; an invalid value
    // is reported, like a bad boolean, instead of stopping the server.
    template<typename T>
    T fetch_opt_as(const std::string& in_key, const T& dvalue) {
        config_entity ent{"", ""};

        {
            const auto key = option_name(in_key);

            kis_lock_guard<kis_mutex> lk(config_locker);

            auto ki = config_map.find(key);

            if (ki == config_map.end() || ki->second.empty())
                return dvalue;

            ent = ki->second[0];
        }

        if constexpr (std::is_same_v<T, std::string>) {
            return ent.value;
        } else {
            try {
                return string_to_n<T>(ent.value);
            } catch (const std::runtime_error&) {
                report_invalid_number(in_key, ent, fmt::format("{}", dvalue));
                return dvalue;
            }
        }
    }

	int fetch_opt_dirty(const std::string& in_key);
	void set_opt_dirty(const std::string& in_key, int in_dirty);

    // Set a value, converting the arbitrary input into a string
    template<typename T>
    void set_opt(const std::string& in_key, const T in_value, int in_dirty) {
        const auto key = option_name(in_key);
        kis_lock_guard<kis_mutex> lg(config_locker);
        std::vector<config_entity> v;
        config_entity e(fmt::format("{}", in_value), "::dynamic::");
        e.seq = next_seq++;
        v.push_back(e);
        config_map[key] = v;
        set_opt_dirty(in_key, in_dirty);
    }

	void set_opt(const std::string& in_key, const std::string& in_val, int in_dirty);
	void set_opt_vec(const std::string& in_key, const std::vector<std::string>& in_val, int in_dirty);

    // Expand complete log templates for logfile filenames
    std::string expand_log_path(const std::string& path, const std::string& logname, 
            const std::string& type, int start, int overwrite = 0);

    // Expand placeholders but not full log type/number/etc, for included config references, etc
    std::string expand_log_path(const std::string& path) {
        return expand_log_path(path, "", "", 0, 1);
    }

	// Fetches the load-time checksum of the config values.
	uint32_t fetch_file_checksum();

protected:
    bool silent;

    class config_entity {
    public:
        config_entity(std::string v, std::string sf) {
            value = v;
            sourcefile = sf;
            append = false;
        }

        config_entity(std::string v, std::string sf, bool ap, int ln = 0, int cl = 0,
                std::string kw = "") {
            value = v;
            sourcefile = sf;
            append = ap;
            line = ln;
            col = cl;
            key_as_written = kw;
        }

        std::string value;
        std::string sourcefile;
        bool append;
        int line = 0;
        int col = 0;
        // The option name as the config file spelled it, for messages
        std::string key_as_written;
        // Load order across every config file, overrides and values set at run time
        uint64_t seq = 0;
        // A tree group's root line with no value (kismet.source.wlan0); the value is the label
        // as written
        bool bare = false;
        // A tree group line too long to read; no value, it only keeps the group from opening
        bool overlong = false;
    };

    // Lines that look like part of a tree group but can't be one, reported when the group
    // root is fetched; locations only, since the text may be anything
    enum class stray_group_line : uint8_t { bare_option, old_root };
    static constexpr size_t stray_group_line_kinds = 2;

    struct stray_group_lines {
        // The first max_reported_config_locations
        std::vector<config_location> where;
        size_t count = 0;
    };

    // An old option name seen while parsing, with where it was first seen; the names are views
    // into the option name table
    struct legacy_name_use {
        std::string_view legacy;
        std::string_view name;
        std::string file;
        int line;
    };

    enum class config_directive : uint8_t { none, include, opt_include, opt_override, opt_override_dir };

    // The lowercased key, turned into its namespaced name when it's an old one
    std::string option_name(const std::string& in_key) const;

    // Which directive a key is, matched as written (Include= is an ordinary key)
    config_directive directive_of(const std::string& in_key) const;

    // Remember an old option name the first time a config uses it; called while parsing,
    // with config_locker held
    void note_legacy_name(const config_name_alias& in_alias, const char *in_fname, int in_line);

    // A line with no '=': stored when it's a tree group's root line (<group root>.<label>),
    // noted when it's a stray group line, otherwise ignored as before; config_locker held
    void store_bare_line(const std::string& in_line, const char *in_fname, int in_lineno,
            std::map<std::string, std::vector<config_entity> > &target_map,
            std::map<std::string, int> &target_map_dirty);

    // A line too long to read whose key is under a group root: stored as an overlong marker so
    // the group is rejected instead of opening without it; config_locker held
    void store_overlong_group_line(const char *in_start, const char *in_fname, int in_lineno,
            std::map<std::string, std::vector<config_entity> > &target_map,
            std::map<std::string, int> &target_map_dirty);

    // A group line with no usable value (too long, or empty): stored with an empty value, so the
    // group it belongs to is rejected instead of opening without it; nothing for other keys.
    // config_locker held.
    void store_group_marker(const std::string& in_written, bool in_append, bool in_overlong,
            const char *in_fname, int in_lineno,
            std::map<std::string, std::vector<config_entity> > &target_map,
            std::map<std::string, int> &target_map_dirty);

    // Note a key under an old group root name (source.wlan0.name); config_locker held
    void note_old_root_line(const std::string& in_key, const char *in_fname, int in_lineno);

    void note_stray_group_line(size_t in_root, stray_group_line in_kind, const char *in_fname,
            int in_lineno);

    // Remove the earlier groups an override file replaces (group_override_drops), before its
    // keys are merged; config_locker held
    void drop_overridden_groups(const std::map<std::string, std::vector<config_entity> >& in_override);

	void calculate_file_checksum();

    void report_invalid_number(const std::string& in_key, const config_entity& ent,
            const std::string& dvalue);

    // Optional included file, don't error if it's not found
    int parse_opt_include(const std::string path,
            std::map<std::string, std::vector<config_entity> > &target_map,
            std::map<std::string, int> &target_map_dirty);

    // Option included override file, don't error if it's not found; parsed
    // at the END of the file parse cycle, for each.  Paths from an override
    // directory are exact and must not be globbed.
    int parse_opt_override(const std::string path, bool glob_path = true);

    // Queue every *.conf file in a directory as an override, in natural order
    void queue_override_dir(const std::string& path);

    static constexpr size_t max_override_dir_files = 256;

    int parse_config(const char *in_fname, 
            std::map<std::string, std::vector<config_entity> > &target_map,
            std::map<std::string, int> &target_map_dirty);

    std::string process_log_template(const std::string& path, const std::string& logname,
            const std::string& type, unsigned int iteration);

    std::string filename;

    std::map<std::string, std::vector<config_entity> > config_map;
    std::map<std::string, int> config_map_dirty;
    uint32_t checksum;
    std::string ckstring;

    struct override_entry {
        std::string path;
        bool glob_path;
    };

    // List of config files which are *overriding*
    std::vector<override_entry> config_override_file_list;

    std::string final_override;

    bool plain = false;

    bool use_names = true;

    // At most one entry per row of the option name table
    std::vector<legacy_name_use> legacy_names;
    bool legacy_reported = false;

    // Next config_entity::seq
    uint64_t next_seq = 1;

    // By group root (config_group_roots) and kind
    std::array<std::array<stray_group_lines, stray_group_line_kinds>, config_group_roots.size()> stray_lines;

    kis_mutex config_locker;
};

// Representation of 'complex' kismet config file values of the type:
// confvalue=header:key1=value1,key2=value2,key3=value3
//
// Values may also be quoted:
// confvalue=header:key1="value1,1a,1b",key2=value2,...
class header_value_config {
public:
    header_value_config(const header_value_config& hc) {
        header = hc.header;
        content_map = std::map<std::string, std::string> {hc.content_map};
    }

    header_value_config(const std::string& in_confline);
    header_value_config();

    void parse_line(const std::string& in_confline);

    std::string get_header();
    void set_header(const std::string& in_str);

    std::string get_raw() {
        return raw;
    };

    // Does a key exist?
    bool has_key(const std::string& in_key);

    // Get a value by key, value MUST exist or std::runtime_exception is thrown
    std::string get_value(const std::string& in_key);

    // Get a value by key, if value is not present, return default value
    std::string get_value(const std::string& in_key, const std::string& in_default);

    // Get a value by key, coercing string content to another type; will throw 
    // std::runtime_error if the content cannot be coerced.  
    // If the key is not present, return the default value
    template<typename T>
    T get_value_as(const std::string& in_key, const T& dvalue) {
        kis_lock_guard<kis_mutex> lk(mutex);

        auto ki = content_map.find(str_lower(in_key));

        if (ki == content_map.end())
            return dvalue;

        std::stringstream ss(ki->second);
        T conv_value;
        ss >> conv_value;

        if (ss.fail())
            throw std::runtime_error(fmt::format("could not coerce content of key {}", in_key));

        return conv_value;
    }

    // Set a value, converting the arbitrary input into a string
    template<typename T>
    void set_value(const std::string& in_key, T in_value) {
        kis_lock_guard<kis_mutex> lk(mutex);
        content_map[in_key] = fmt::format("{}", in_value);
    }

    // Erase a key; will not throw exception if key does not exist
    void erase_key(const std::string& in_key);

    // Encode to string.  All values will be quoted for safety.
    std::string to_string();
    friend std::ostream& operator<<(std::ostream& os, const header_value_config& c);
    friend std::istream& operator>>(std::istream& is, header_value_config& c);

protected:
    kis_mutex mutex;

    std::string header;
    std::string raw;
    std::map<std::string, std::string> content_map;

};

std::ostream& operator<<(std::ostream& os, const header_value_config& h);
std::istream& operator>>(std::istream& is, header_value_config& h);

#endif

