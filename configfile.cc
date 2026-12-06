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
#include <functional>
#include <string>
#include <unordered_set>
#include <ctype.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <pthread.h>
#include <stdexcept>
#include <glob.h>
#include <dirent.h>
#include <sys/stat.h>

#include "util.h"

#include "configfile.h"
#include "messagebus.h"

#ifndef GLOB_TILDE_CHECK
#define GLOB_TILDE_CHECK GLOB_TILDE
#endif

// uclibc is missing GLOB_TILDE entirely so just disable it
#ifndef GLOB_TILDE
#define GLOB_TILDE 0
#endif

config_file::config_file() {
    config_locker.set_name("configfile_locker");
    checksum = 0;
    silent = false;
}

config_file::~config_file() {
}

int config_file::parse_config(const char *in_fname) {
    int r;

    r = parse_config(in_fname, config_map, config_map_dirty);

    if (r < 0)
        return r;

    // Override files may queue more overrides, so iterate by index as the list
    // can grow; skip files already loaded to break include loops
    std::unordered_set<std::string> loaded_overrides;

    for (size_t i = 0; i < config_override_file_list.size(); i++) {
        const auto f = config_override_file_list[i];

        if (!loaded_overrides.insert(f.path).second) {
            _MSG_INFO("Skipping config override file '{}', already loaded", f.path);
            continue;
        }

        r = parse_opt_override(f.path, f.glob_path);

        if (r < 0)
            break;
    }

    config_override_file_list.clear();

    if (final_override.length() > 0)
        parse_opt_override(final_override);

    return r;
}

int config_file::parse_config(const char *in_fname,
        std::map<std::string, std::vector<config_entity> > &target_map,
        std::map<std::string, int> &target_map_dirty) {
    kis_lock_guard<kis_mutex> lk(config_locker, "configfile parse_config");

    FILE *configf;
    char confline[max_line_len];

    std::stringstream sstream;

    if ((configf = fopen(in_fname, "r")) == NULL) {

        if (!silent) {
            _MSG_ERROR("Error reading config file '{}': {}", in_fname, 
                    kis_strerror_r(errno));
        }

        return -1;
    }

    filename = in_fname;

    int lineno = 0;
    while (!feof(configf)) {
        if (fgets(confline, sizeof(confline), configf) == NULL || feof(configf))
            break;

        lineno++;

        // Drop the rest of an overlong line rather than reading it as more lines
        size_t cl = strlen(confline);
        if (cl > 0 && confline[cl - 1] != '\n' && !feof(configf)) {
            int ch;
            while ((ch = fgetc(configf)) != EOF && ch != '\n')
                ;
            _MSG_ERROR("Config file '{}' line {} is longer than {} characters; ignoring it",
                    in_fname, lineno, sizeof(confline) - 2);
            store_overlong_group_line(confline, in_fname, lineno, target_map, target_map_dirty);
            continue;
        }

        // It's easier to parse this using C++ functions
        std::string parsestr = str_strip(confline);
        std::string directive, value;
        bool append = false;

        if (parsestr.length() == 0)
            continue;
        if (parsestr[0] == '#')
            continue;

        unsigned int eq;
        int value_col = 0;

        if ((eq = parsestr.find("=")) > parsestr.length() || eq == 0) {
            // A line with no value is ignored, unless it's a tree group's root line
            if (eq != 0)
                store_bare_line(parsestr, in_fname, lineno, target_map, target_map_dirty);
        } else {
            if (parsestr[eq - 1] == '+') {
                append = true;
                directive = str_strip(parsestr.substr(0, eq - 1));
                value = str_strip(parsestr.substr(eq + 1, parsestr.length()));
            } else {
                directive = str_strip(parsestr.substr(0, eq));
                value = str_strip(parsestr.substr(eq+1, parsestr.length()));
            }

            // Column of the value in the line, for errors that point inside it
            size_t vpos = strspn(confline, " \t") + eq + 1;
            if (vpos < cl)
                vpos += strspn(confline + vpos, " \t");
            value_col = (int) vpos + 1;

            if (value == "") {
                sstream << "Illegal config option in '" << in_fname << "' line " <<
                    lineno << ": " << parsestr;
                _MSG(sstream.str(), MSGFLAG_ERROR);
                sstream.str("");
                store_group_marker(directive, append, false, in_fname, lineno, target_map, target_map_dirty);
                continue;
            }

            const auto kind = directive_of(directive);

            if (kind != config_directive::none) {
                if (const auto a = find_legacy_config_name(directive))
                    note_legacy_name(*a, in_fname, lineno);
            }

            if (plain && kind != config_directive::none) {
                _MSG_ERROR("Config file '{}' line {}: ignoring '{}', which isn't allowed in this file",
                        in_fname, lineno, directive);
            } else if (kind == config_directive::include) {
                value = expand_log_path(value, "", "", 0, 1);

                sstream << "Including sub-config file: " << value;
                _MSG(sstream.str(), MSGFLAG_INFO);
                sstream.str("");

                if (parse_config(value.c_str(), target_map, target_map_dirty) < 0) {
                    fclose(configf);
                    return -1;
                }
            } else if (kind == config_directive::opt_include) {
                if (parse_opt_include(expand_log_path(value, "", "", 0, 1), target_map, 
                            target_map_dirty) < 0) {
                    fclose(configf);
                    return -1;
                }
            } else if (kind == config_directive::opt_override) {
                // Store the override for parsing at the end
                config_override_file_list.push_back({expand_log_path(value, "", "", 0, 1), true});
            } else if (kind == config_directive::opt_override_dir) {
                queue_override_dir(expand_log_path(value, "", "", 0, 1));
            } else {
                // Values are stored under the namespaced name, whichever name the line used
                const auto a = use_names ? find_legacy_config_name(str_lower(directive)) : std::nullopt;

                if (a && a->kind != config_name_kind::directive)
                    note_legacy_name(*a, in_fname, lineno);

                const auto key = a ? std::string{a->name} : str_lower(directive);

                if (!a)
                    note_old_root_line(key, in_fname, lineno);

                config_entity e(value, in_fname, append, lineno, value_col, directive);
                e.seq = next_seq++;
                target_map[key].push_back(e);
                target_map_dirty[key] = 1;
            }
        }
    }

    fclose(configf);

    return 1;
}

std::string config_file::option_name(const std::string& in_key) const {
    auto key = str_lower(in_key);

    if (use_names) {
        if (const auto a = find_legacy_config_name(key))
            return std::string{a->name};
    }

    return key;
}

config_file::config_directive config_file::directive_of(const std::string& in_key) const {
    struct directive_name {
        std::string_view legacy;
        std::string_view name;
        config_directive directive;
    };

    static constexpr std::array<directive_name, 4> directives{{
        {"include", "config.include", config_directive::include},
        {"opt_include", "config.opt_include", config_directive::opt_include},
        {"opt_override", "config.opt_override", config_directive::opt_override},
        {"opt_override_dir", "config.opt_override_dir", config_directive::opt_override_dir},
    }};

    // Matched as written, without lowercasing; in a Kismet config an old name is renamed
    // first, so both names act alike
    std::string_view key = in_key;

    if (use_names) {
        if (const auto a = find_legacy_config_name(key))
            key = a->name;
    }

    for (const auto& d : directives) {
        if (key == (use_names ? d.name : d.legacy))
            return d.directive;
    }

    return config_directive::none;
}

void config_file::note_legacy_name(const config_name_alias& in_alias, const char *in_fname,
        int in_line) {
    // Saved files (plain, or read silently) are written by Kismet itself, not the user
    if (!use_names || plain || silent)
        return;

    for (const auto& u : legacy_names) {
        if (u.legacy == in_alias.legacy)
            return;
    }

    legacy_names.push_back({in_alias.legacy, in_alias.name, in_fname, in_line});
}

namespace {
    // in_key is in_root.<something>
    bool key_under(std::string_view in_key, std::string_view in_root) {
        return in_key.size() > in_root.size() && in_key.compare(0, in_root.size(), in_root) == 0 &&
            in_key[in_root.size()] == '.';
    }
}

void config_file::store_bare_line(const std::string& in_line, const char *in_fname, int in_lineno,
        std::map<std::string, std::vector<config_entity> > &target_map,
        std::map<std::string, int> &target_map_dirty) {
    // Saved files and plugin manifests have no tree groups
    if (!use_names || plain)
        return;

    const auto key = str_lower(in_line);

    for (size_t i = 0; i < config_group_roots.size(); i++) {
        const auto root = config_group_roots[i];

        if (!key_under(key, root))
            continue;

        // Only <root>.<label> is a root line; an option needs a value.  The label is checked
        // when the definitions are fetched.
        if (key.size() == root.size() + 1 || key.find('.', root.size() + 1) != std::string::npos) {
            note_stray_group_line(i, stray_group_line::bare_option, in_fname, in_lineno);
            return;
        }

        config_entity e(in_line.substr(root.size() + 1), in_fname, false, in_lineno, 0, in_line);
        e.bare = true;
        e.seq = next_seq++;
        target_map[key].push_back(e);
        target_map_dirty[key] = 1;
        return;
    }

    note_old_root_line(key, in_fname, in_lineno);
}

void config_file::store_overlong_group_line(const char *in_start, const char *in_fname, int in_lineno,
        std::map<std::string, std::vector<config_entity> > &target_map,
        std::map<std::string, int> &target_map_dirty) {
    if (!use_names || plain)
        return;

    // The key is in the part that was read; the value is lost
    const std::string start{in_start};
    const auto eq = start.find('=');

    if (eq == std::string::npos || eq == 0)
        return;

    auto written = str_strip(start.substr(0, eq));
    const bool append = !written.empty() && written.back() == '+';

    if (append)
        written = str_strip(written.substr(0, written.size() - 1));

    store_group_marker(written, append, true, in_fname, in_lineno, target_map, target_map_dirty);
}

void config_file::store_group_marker(const std::string& in_written, bool in_append, bool in_overlong,
        const char *in_fname, int in_lineno,
        std::map<std::string, std::vector<config_entity> > &target_map,
        std::map<std::string, int> &target_map_dirty) {
    if (!use_names || plain)
        return;

    const auto key = str_lower(in_written);

    if (std::none_of(config_group_roots.begin(), config_group_roots.end(),
                [&key](std::string_view r) { return key_under(key, r); }))
        return;

    // Kept as a marker with no value, so the group it belongs to isn't opened without it
    config_entity e("", in_fname, in_append, in_lineno, 0, in_written);
    e.overlong = in_overlong;
    e.seq = next_seq++;
    target_map[key].push_back(e);
    target_map_dirty[key] = 1;
}

void config_file::note_old_root_line(const std::string& in_key, const char *in_fname, int in_lineno) {
    if (!use_names || plain)
        return;

    for (size_t i = 0; i < config_group_roots.size(); i++) {
        const auto legacy = legacy_config_name(config_group_roots[i]);

        if (legacy && key_under(in_key, *legacy)) {
            note_stray_group_line(i, stray_group_line::old_root, in_fname, in_lineno);
            return;
        }
    }
}

void config_file::note_stray_group_line(size_t in_root, stray_group_line in_kind, const char *in_fname,
        int in_lineno) {
    auto& s = stray_lines[in_root][static_cast<size_t>(in_kind)];

    if (s.where.size() < max_reported_config_locations)
        s.where.push_back({in_fname, in_lineno});

    s.count++;
}

void config_file::drop_overridden_groups(const std::map<std::string, std::vector<config_entity> >& in_override) {
    for (const auto r : config_group_roots) {
        const std::string root{r};
        const std::string first = root + ".";
        const std::string last = root + "/";

        std::vector<config_override_key> over;

        if (auto oi = in_override.find(root); oi != in_override.end()) {
            const bool appendonly = std::all_of(oi->second.begin(), oi->second.end(),
                    [](const config_entity& e) { return e.append; });
            over.push_back({root, !(appendonly || config_override_appends(root))});
        }

        // '.' sorts just before '/', so this range is every key under root.
        for (auto oi = in_override.lower_bound(first); oi != in_override.end() && oi->first < last; ++oi)
            over.push_back({oi->first, true});

        if (over.empty())
            continue;

        std::vector<std::string> base;

        for (auto bi = config_map.lower_bound(first); bi != config_map.end() && bi->first < last; ++bi)
            base.push_back(bi->first);

        for (const auto& k : group_override_drops(root, over, base))
            config_map.erase(k);
    }
}

std::vector<std::string> config_file::legacy_name_reports(bool in_legacy_names) {
    struct spelling {
        std::string key;
        std::string file;
        int line;
    };

    struct conflict {
        std::string name;
        spelling first;
        spelling other;
    };

    std::vector<legacy_name_use> uses;
    std::vector<conflict> conflicts;

    {
        kis_lock_guard<kis_mutex> lk(config_locker, "config_file legacy_name_reports");

        if (legacy_reported)
            return {};

        legacy_reported = true;

        if (in_legacy_names)
            uses = legacy_names;

        // A single-value option set under two names with different values uses the first in
        // load order; checked on the final config, so an override that replaced both is fine
        for (const auto& [key, entries] : config_map) {
            const auto row = use_names ? find_config_name(key) : std::nullopt;

            if (!row || row->kind != config_name_kind::single || entries.size() < 2)
                continue;

            const auto& first = entries[0];
            const auto first_key = str_lower(first.key_as_written);

            for (size_t i = 1; i < entries.size(); i++) {
                const auto& e = entries[i];

                if (e.value != first.value && str_lower(e.key_as_written) != first_key) {
                    conflicts.push_back({key, {first.key_as_written, first.sourcefile, first.line},
                            {e.key_as_written, e.sourcefile, e.line}});
                    break;
                }
            }
        }
    }

    // Names, files and lines only; values can be passwords and keys
    std::vector<std::string> ret;

    if (!uses.empty()) {
        // Just the files, in the order they were read; the docs list the new names
        std::vector<std::string> files;

        for (const auto& u : uses) {
            if (std::find(files.begin(), files.end(), u.file) == files.end())
                files.push_back(u.file);
        }

        std::string list;

        for (size_t i = 0; i < files.size() && i < max_reported_legacy_files; i++)
            list += fmt::format("{}{}", i == 0 ? "" : ", ", files[i]);

        if (files.size() > max_reported_legacy_files)
            list += fmt::format(", and {} more", files.size() - max_reported_legacy_files);

        ret.push_back(fmt::format("Old config option names are used in {}.  They still work; see "
                    "https://www.kismetwireless.net/docs/readme/configuring/config_names/ for the "
                    "new names.", list));
    }

    for (const auto& c : conflicts) {
        ret.push_back(fmt::format("Config option {} is set more than once with different values "
                    "(as {} at {}:{} and as {} at {}:{}); using the first.", c.name,
                    c.first.key, c.first.file, c.first.line, c.other.key, c.other.file, c.other.line));
    }

    return ret;
}

std::vector<std::string> config_file::legacy_name_uses() {
    std::vector<legacy_name_use> uses;

    {
        kis_lock_guard<kis_mutex> lk(config_locker, "config_file legacy_name_uses");
        uses = legacy_names;
    }

    std::vector<std::string> ret;

    for (const auto& u : uses)
        ret.push_back(fmt::format("{} -> {} ({}:{})", u.legacy, u.name, u.file, u.line));

    return ret;
}

void config_file::report_legacy_names() {
    for (const auto& m : legacy_name_reports(report_legacy_config_names))
        _MSG_ERROR("{}", m);
}

int config_file::parse_opt_include(const std::string path,
        std::map<std::string, std::vector<config_entity> > &target_map,
        std::map<std::string, int> &target_map_dirty) {
    glob_t globbed;
    size_t i;
    struct stat st;

    std::stringstream sstream;

    memset(&globbed, 0, sizeof(globbed));

    if (glob(path.c_str(), GLOB_TILDE_CHECK, NULL, &globbed) == 0) {
        for(i=0; i<globbed.gl_pathc; i++) {
            if (stat(globbed.gl_pathv[i], &st) != 0) {
                continue;
            }

            if (!S_ISREG(st.st_mode)) {
                continue;
            }

            sstream << "Loading optional sub-config file: " << globbed.gl_pathv[i];
            _MSG(sstream.str(), MSGFLAG_INFO);
            sstream.str("");

            if (parse_config(globbed.gl_pathv[i], target_map, target_map_dirty) < 0) {
                sstream << "Parsing failed for optional sub-config file: " << 
                    globbed.gl_pathv[i];
                _MSG(sstream.str(), MSGFLAG_ERROR);
                sstream.str("");
                globfree(&globbed);
                return -1;
            }
        }
    } else {
        sstream << "Optional sub-config file not present: " << path;
        _MSG(sstream.str(), MSGFLAG_INFO);
        sstream.str("");
        globfree(&globbed);
        return 0;
    }

    globfree(&globbed);

    return 1;
}

void config_file::queue_override_dir(const std::string& path) {
    DIR *dir;
    struct dirent *de;
    struct stat st;
    std::vector<std::string> names;
    constexpr std::string_view conf_ext{".conf"};

    if ((dir = opendir(path.c_str())) == nullptr) {
        if (errno == ENOENT)
            _MSG_INFO("Optional config override directory not present: {}", path);
        else
            _MSG_ERROR("Could not read config override directory '{}': {}", path,
                    kis_strerror_r(errno));
        return;
    }

    const auto prefix = (path.length() > 0 && path.back() == '/') ? path : path + "/";

    while ((de = readdir(dir)) != nullptr) {
        std::string_view name{de->d_name};

        // Skip hidden files, which also covers editor swap files
        if (name.length() <= conf_ext.length() || name[0] == '.')
            continue;

        if (name.substr(name.length() - conf_ext.length()) != conf_ext)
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

    if (names.size() > max_override_dir_files) {
        _MSG_ERROR("Config override directory '{}' has {} files, only loading the first {}",
                path, names.size(), max_override_dir_files);
        names.resize(max_override_dir_files);
    }

    _MSG_INFO("Found {} config override file(s) in '{}'", names.size(), path);

    for (const auto& n : names)
        config_override_file_list.push_back({prefix + n, false});
}

int config_file::parse_opt_override(const std::string path, bool glob_path) {
    std::map<std::string, std::vector<config_entity> > override_config_map;
    std::map<std::string, int> override_config_map_dirty;
    int r;

    _MSG("Loading config override file '" + path + "'", MSGFLAG_INFO);

    // Parse into our submaps
    if (glob_path)
        r = parse_opt_include(path, override_config_map, override_config_map_dirty);
    else
        r = parse_config(path.c_str(), override_config_map, override_config_map_dirty);

    // If we hit a legit error or a missing file, bail
    if (r <= 0)
        return r;

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file parse_opt_override");

    // A tree group is one unit: an override replaces it, or every group, before the per-key merge
    if (use_names)
        drop_overridden_groups(override_config_map);

    // Clobber or append existing values
    for (auto v : override_config_map) {
        bool appendonly = true;

        for (const auto& uv : v.second) {
            if (!uv.append)
                appendonly = false;
        }

        // If we only use append +=, concat to an existing value, otherwise
        // override per usual since we have a '=' and a '+='; a few options always append
        if (appendonly || (use_names && config_override_appends(v.first))) {
            for (const auto& uv : v.second) {
                config_map[v.first].push_back(uv);
            }
        } else {
            config_map[v.first] = v.second;
        }
    }

    for (auto d : override_config_map_dirty)
        config_map_dirty[d.first] = d.second;

    return 1;
}


bool config_file::line_safe(const std::string& key, const std::string& value) {
    constexpr auto line_break = [](char c) { return c == '\n' || c == '\r' || c == '\0'; };
    constexpr auto edge_space = [](char c) { return c == ' ' || c == '\t'; };

    if (key.empty() || value.empty())
        return false;

    // The parser splits on the first '=', so one in the key would move the split; a '#' starts
    // a comment line, and a trailing '+' makes the line an append
    if (key.find('=') != std::string::npos || key[0] == '#' || key.back() == '+')
        return false;

    for (const auto& s : {std::cref(key), std::cref(value)}) {
        const std::string& v = s.get();

        // A line break would end the line early and start another one
        if (std::any_of(v.begin(), v.end(), line_break))
            return false;

        // The parser strips spaces and tabs at either end
        if (edge_space(v.front()) || edge_space(v.back()))
            return false;
    }

    // Overlong lines are dropped when read; key, '=', value and the newline must fit, with
    // fgets keeping a byte for its terminator
    return key.length() + value.length() + 2 < max_line_len;
}

int config_file::save_config(const char *in_fname) {
    kis_lock_guard<kis_mutex> lk(config_locker, "config_file save_config");

    std::string text;
    for (auto x = config_map.begin(); x != config_map.end(); ++x) {
        auto key = x->first;

        if (save_legacy_config_names && use_names) {
            if (const auto legacy = legacy_config_name(key))
                key = std::string{*legacy};
        }

        for (unsigned int y = 0; y < x->second.size(); y++) {
            const auto& value = x->second[y].value;

            // A group line kept only to reject its group would be lost, and the group open
            // without it, so it isn't saved at all
            if (x->second[y].overlong || (value.empty() &&
                        std::any_of(config_group_roots.begin(), config_group_roots.end(),
                            [&key](std::string_view r) { return key_under(key, r); }))) {
                _MSG_ERROR("Could not write config file {} - a config group line can't be saved "
                        "in a config file", in_fname);
                return -1;
            }

            // An empty value reads back as no value at all, so it isn't written
            if (value.empty())
                continue;

            // A bare group root line is written bare, with its label as written, so it reads back
            // as the same group; written as key=label it would gain name=label
            if (x->second[y].bare) {
                const auto label_at = key.size() - std::min(key.size(), value.size());
                const auto bare = key.substr(0, label_at) + value;

                if (str_lower(bare) != key || !line_safe(bare, "-")) {
                    // The line may be anything typed, so it isn't logged
                    _MSG_ERROR("Could not write config file {} - a group root line can't be saved "
                            "in a config file", in_fname);
                    return -1;
                }

                text += bare + "\n";
                continue;
            }

            // Never write a line that would read back as something else; the value
            // may be a password, so it isn't logged
            if (!line_safe(key, value)) {
                _MSG_ERROR("Could not write config file {} - the value of '{}' can't be saved "
                        "in a config file", in_fname, key);
                return -1;
            }

            text += fmt::format("{}={}\n", key, value);
        }
    }

    // Saved configs can hold the web login, so only the user may read them
    std::string err;
    if (!write_private_file(in_fname, text, err)) {
        _MSG_ERROR("Could not write config file {} - {}", in_fname, err);
        return -1;
    }

    return 1;
}

std::string config_file::fetch_opt(std::string in_key) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_opt");

    auto cmitr = config_map.find(key);
    // No such key
    if (cmitr == config_map.end())
        return "";

    // Get a single key if we can
    if (cmitr->second.size() == 0)
        return "";

    std::string val = cmitr->second[0].value;

    return val;
}

std::string config_file::fetch_opt_dfl(std::string in_key, std::string in_dfl) {
    std::string r = fetch_opt(in_key);

    if (r.length() == 0)
        return in_dfl;

    return r;
}

std::vector<std::string> config_file::fetch_opt_vec(std::string in_key) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_opt_vec");

    // Empty vec to return
    std::vector<std::string> eretvec;

    auto cmitr = config_map.find(key);
    // No such key
    if (cmitr == config_map.end())
        return eretvec;

    for (unsigned int i = 0; i < cmitr->second.size(); i++) {
        eretvec.push_back(cmitr->second[i].value);
    }

    return eretvec;
}

std::vector<config_file::sourced_value> config_file::fetch_opt_vec_sourced(const std::string& in_key) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_opt_vec_sourced");

    std::vector<sourced_value> ret;

    auto cmitr = config_map.find(key);
    if (cmitr == config_map.end())
        return ret;

    for (const auto& e : cmitr->second)
        ret.push_back({e.value, e.sourcefile, e.line, e.col, e.key_as_written});

    return ret;
}

std::vector<config_definition> config_file::fetch_opt_definitions(const std::string& in_key) {
    std::vector<std::string> errors;

    auto ret = fetch_opt_definitions(in_key, errors);

    for (const auto& e : errors)
        _MSG_ERROR("{}", e);

    return ret;
}

std::vector<config_definition> config_file::fetch_opt_definitions(const std::string& in_key,
        std::vector<std::string>& out_errors) {
    const auto key = option_name(in_key);

    const auto ri = std::find(config_group_roots.begin(), config_group_roots.end(), key);
    const bool group_root = use_names && ri != config_group_roots.end();

    std::vector<config_definition_entry> entries;
    std::array<stray_group_lines, stray_group_line_kinds> strays;

    {
        kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_opt_definitions");

        const auto add = [&entries](const std::string& k, const std::vector<config_entity>& ents) {
            for (const auto& e : ents)
                entries.push_back({k, e.key_as_written, e.value, e.bare, e.overlong, {e.sourcefile, e.line}, e.seq});
        };

        if (auto cmitr = config_map.find(key); cmitr != config_map.end())
            add(key, cmitr->second);

        if (group_root) {
            // '.' sorts just before '/', so this range is every key under the root
            const auto last = key + "/";

            for (auto i = config_map.lower_bound(key + "."); i != config_map.end() && i->first < last; ++i)
                add(i->first, i->second);

            strays = stray_lines[static_cast<size_t>(ri - config_group_roots.begin())];
        }
    }

    // Assembled and reported outside the lock
    out_errors.clear();

    const auto& bare = strays[static_cast<size_t>(stray_group_line::bare_option)];

    if (bare.count > 0) {
        out_errors.push_back(fmt::format("Ignoring config lines under {}. with no value; a group's options "
                    "are written {}.<label>.<option>=<value> ({})", key, key,
                    config_locations_text(bare.where, bare.count)));
    }

    const auto& old = strays[static_cast<size_t>(stray_group_line::old_root)];

    if (old.count > 0) {
        out_errors.push_back(fmt::format("Ignoring config lines under {}.; groups are only read under {}. ({})",
                    legacy_config_name(key).value_or(""), key, config_locations_text(old.where, old.count)));
    }

    auto set = assemble_config_definitions(key, std::move(entries), max_line_len);

    out_errors.insert(out_errors.end(), set.errors.begin(), set.errors.end());

    return std::move(set.definitions);
}

int config_file::fetch_opt_bool(std::string in_key, int dvalue) {
    // Don't lock, we're locked in fetchopt
    // local_locker lock(&config_locker);

    std::string v = str_lower(fetch_opt(in_key));
    int r;

    r = string_to_bool(v);

    if (r == -1)
        return dvalue;

    return r;
}

bool config_file::fetch_opt_bool_any(const std::string& in_key) {
    const auto values = fetch_opt_vec(in_key);

    return std::any_of(values.begin(), values.end(),
            [](const std::string& v) { return string_to_bool(str_lower(v)) == 1; });
}

header_value_config config_file::fetch_opt_complex(const std::string& in_key) {
    return header_value_config(fetch_opt(in_key));
}

std::string config_file::fetch_opt_path(const std::string& in_key, const std::string& in_dfl) {
    auto p = fetch_opt_dfl(in_key, in_dfl);
    return expand_log_path(p, "", "", 0, 1);
}

void config_file::report_invalid_number(const std::string& in_key, const config_entity& ent,
        const std::string& dvalue) {
    _MSG_ERROR("Config option {}={} ({}:{}) is not a valid number; using the default, {}",
            ent.key_as_written.empty() ? in_key : ent.key_as_written, ent.value, ent.sourcefile,
            ent.line, dvalue);
}

int config_file::fetch_opt_int(const std::string& in_key, int dvalue) {
    return fetch_opt_as<int>(in_key, dvalue);
}

unsigned int config_file::fetch_opt_uint(const std::string& in_key, unsigned int dvalue) {
    return fetch_opt_as<unsigned int>(in_key, dvalue);
}

unsigned long config_file::fetch_opt_ulong(const std::string& in_key, unsigned long dvalue) {
    return fetch_opt_as<unsigned long>(in_key, dvalue);
}

int config_file::fetch_opt_dirty(const std::string& in_key) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_opt_dirty");
    auto di = config_map_dirty.find(key);
    if (di == config_map_dirty.end())
        return 0;

    return di->second;
}

void config_file::set_opt_dirty(const std::string& in_key, int in_dirty) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file set_opt_dirty");
    config_map_dirty[key] = in_dirty;
}

void config_file::set_opt(const std::string& in_key, const std::string& in_val, int in_dirty) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file set_opt");

    std::vector<config_entity> v;
    config_entity e(in_val, "::dynamic::");
    e.seq = next_seq++;
    v.push_back(e);
    config_map[key] = v;
    set_opt_dirty(in_key, in_dirty);
}

void config_file::set_opt_vec(const std::string& in_key, const std::vector<std::string>& in_val, 
        int in_dirty) {
    const auto key = option_name(in_key);

    kis_lock_guard<kis_mutex> lk(config_locker, "config_file set_opt_vec");

    std::vector<config_entity> cev;
    for (unsigned int x = 0; x < in_val.size(); x++) {
        config_entity ce(in_val[x], "::dynamic::");
        ce.seq = next_seq++;
        cev.push_back(ce);
    }

    config_map[key] = cev;
    set_opt_dirty(in_key, in_dirty);
}


std::string config_file::process_log_template(const std::string& path, const std::string& logname,
        const std::string& type, unsigned int iteration) {

    std::string logtemplate;

    logtemplate = path;

    for (size_t nl = logtemplate.find("%"); nl < logtemplate.length(); nl = logtemplate.find("%", nl)) {
        char op = logtemplate[nl+1];
        logtemplate.erase(nl, 2);

        // Resume after what gets inserted, so a title or path holding a % (such as %n)
        // isn't expanded again, or forever
        const auto before = logtemplate.length();

        if (op == 'n')
            logtemplate.insert(nl, logname);
        else if (op == 'd') {
            time_t tnow;
            struct tm now;

            tnow = Globalreg::globalreg->start_time;
            gmtime_r(&tnow, &now);

            char datestr[24];
            strftime(datestr, 24, "%b-%d-%Y", &now);

            logtemplate.insert(nl, datestr);
        }
        else if (op == 'D') {
            time_t tnow;
            struct tm now;

            tnow = Globalreg::globalreg->start_time;
            gmtime_r(&tnow, &now);

            char datestr[24];
            strftime(datestr, 24, "%Y%m%d", &now);

            logtemplate.insert(nl, datestr);
        } else if (op == 't') {
            time_t tnow;
            struct tm now;

            tnow = Globalreg::globalreg->start_time;
            gmtime_r(&tnow, &now);

            char timestr[12];
            strftime(timestr, 12, "%H-%M-%S", &now);

            logtemplate.insert(nl, timestr);
        } else if (op == 'T') {
            time_t tnow;
            struct tm now;

            // tnow = time(0);
            tnow = Globalreg::globalreg->start_time;
            gmtime_r(&tnow, &now);

            char timestr[12];
            strftime(timestr, 12, "%H%M%S", &now);

            logtemplate.insert(nl, timestr);
        } else if (op == 'l') {
            logtemplate.insert(nl, type.c_str());
        } else if (op == 'i') {
            logtemplate.insert(nl, fmt::format("{}", iteration));
        } else if (op == 'I') {
            logtemplate.insert(nl, fmt::format("{:06}", iteration));
        } else if (op == 'h') { 
            if (Globalreg::globalreg->homepath == "") {
                char *pwbuf;
                ssize_t pwbuf_sz;
                struct passwd pw, *pw_result = NULL;

                if ((pwbuf_sz = sysconf(_SC_GETPW_R_SIZE_MAX)) == -1) {
                    pwbuf_sz = 8192;
                }

                pwbuf = new char[pwbuf_sz];

                if (getpwuid_r(getuid(), &pw, pwbuf, pwbuf_sz, &pw_result) != 0 || 
                        pw_result == NULL) {
                    fprintf(stderr, "ERROR:  Could not explode home directory path, getpwuid() failed.\n");
                    exit(1);
                } else {
                    logtemplate.insert(nl, pw_result->pw_dir);
                }

                delete[] pwbuf;
            } else {
                logtemplate.insert(nl, Globalreg::globalreg->homepath);
            }
        } else if (op == 'p') {
            std::string pfx = Globalreg::globalreg->log_prefix;

            if (pfx == "") 
                pfx = fetch_opt_dfl("logging.prefix", "./");

            if (pfx != "") 
                if (pfx[pfx.length() - 1] != '/')
                    pfx += "/";

            logtemplate.insert(nl, pfx);
        } else if (op == 'S') {
            logtemplate.insert(nl, Globalreg::globalreg->data_dir);
        } else if (op == 'E') {
            logtemplate.insert(nl, Globalreg::globalreg->etc_dir);
        } else if (op == 'B') {
            logtemplate.insert(nl, BIN_LOC);
        }

        nl += logtemplate.length() - before;
    }

    return logtemplate;
}

// A log name is taken by anything at it (a link too), its compressed copies, or the side
// files a sqlite log leaves, which sqlite would take into a new log of that name
static bool log_name_taken(const std::string& logfile) {
    struct stat filstat;

    for (const auto suffix : {"", ".gz", ".bz2", "-journal", "-wal", "-shm"}) {
        if (lstat((logfile + suffix).c_str(), &filstat) == 0)
            return true;
    }

    return false;
}

std::string config_file::expand_log_path(const std::string& path, const std::string& logname, 
        const std::string& type, int start, int overwrite) {
    kis_lock_guard<kis_mutex> lk(config_locker, "config_file expand_log_path");

    auto have_incremental = path.find("%i") != std::string::npos || path.find("%I") != std::string::npos;

    if (have_incremental) {
        // If we don't have a number we want to use, find the next free
        for (unsigned int i = start; i < 10000; i++) {
            auto logfile = process_log_template(path, logname, type, i);

            if (overwrite)
                return logfile;

            if (log_name_taken(logfile))
                continue;

            return logfile;
        } 

        _MSG_ERROR("Could not allocate file for {} ({}) within a reasonable search, try moving "
                "similarly named log files out of the logging directory?", logname, type);
        return "";
    }

    auto logfile = process_log_template(path, logname, type, 0);

    if (overwrite)
        return logfile;

    if (log_name_taken(logfile))
        return "";

    return logfile;
}

uint32_t config_file::fetch_file_checksum() {
    kis_lock_guard<kis_mutex> lk(config_locker, "config_file fetch_file_checksum");

    if (checksum == 0)
        calculate_file_checksum();

    return checksum;
}

void config_file::calculate_file_checksum() {
    kis_lock_guard<kis_mutex> lk(config_locker, "config_file calculate_file_checksum");

    std::string cks;

    for (auto x = config_map.begin(); x != config_map.end(); ++x) {
        cks += x->first;
        for (unsigned int y = 0; y < x->second.size(); y++) {
            cks += x->second[y].value;
        }
    }

    checksum = adler32_checksum(cks.c_str(), cks.length());
}

header_value_config::header_value_config(const std::string& in_confline) {
    parse_line(in_confline);
}

header_value_config::header_value_config() {
}

void header_value_config::parse_line(const std::string& in_confline) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config parse_line");

    auto cpos = in_confline.find(":");

    content_map.clear();

    if (cpos == std::string::npos) {
        header = in_confline;
    } else {
        header = in_confline.substr(0, cpos);
        raw = in_confline.substr(cpos + 1, in_confline.length() - (cpos + 1));
        std::vector<opt_pair> opt_vec;
        string_to_opts(in_confline.substr(cpos + 1, in_confline.size() - cpos), ",", &opt_vec);

        for (auto oi : opt_vec)
            content_map[oi.opt] = oi.val;
    }
}

std::string header_value_config::get_header() {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config get_header");
    return header;
}

void header_value_config::set_header(const std::string& in_str) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config set_header");
    header = in_str;
}

bool header_value_config::has_key(const std::string& in_str) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config has_key");
    return (content_map.find(in_str) != content_map.end());
}

std::string header_value_config::get_value(const std::string& in_str) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config get_value");
    
    auto vi = content_map.find(in_str);

    if (vi == content_map.end()) {
        const auto e = fmt::format("no such key in content map: {}", in_str);
        throw std::runtime_error(e);
    }

    return vi->second;
}

std::string header_value_config::get_value(const std::string& in_str, const std::string& in_defl) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config get_value");

    auto vi = content_map.find(in_str);

    if (vi == content_map.end())
        return in_defl;

    return vi->second;
}

void header_value_config::erase_key(const std::string& in_key) {
    kis_lock_guard<kis_mutex> lk(mutex, "header_value_config erase_key");

    auto vi = content_map.find(in_key);

    if (vi == content_map.end())
        return;

    content_map.erase(vi);
}

std::string header_value_config::to_string() {
    std::stringstream ss;

    ss << header << ":";

    bool add_comma = false;
    for (auto kv : content_map) {
        if (add_comma)
            ss << ",";
        add_comma = true;

        ss << kv.first << "=\"" << kv.second << "\"";
    }

    return ss.str();
}

std::ostream& operator<<(std::ostream& os, const header_value_config& h) {
    os << h.header << ":";

    bool add_comma = false;
    for (auto kv : h.content_map) {
        if (add_comma)
            os << ",";
        add_comma = true;

        os << kv.first << "=\"" << kv.second << "\"";
    }

    return os;
}

std::istream& operator>>(std::istream& is, header_value_config& h) {
    std::string sline;
    std::getline(is, sline);
    h.parse_line(sline);
    return is;
}

