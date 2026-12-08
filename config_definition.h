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

#ifndef __CONFIG_DEFINITION_H__
#define __CONFIG_DEFINITION_H__

// A definition written header:key=value,... (a data source, a GPS), split the way every
// reader of one splits it: the header is everything before the first ':', and the rest goes
// through string_to_opts.  line() gives back what the code that opens it reads.
//
// It can also be assembled from a tree group of config lines under a group root:
//
//   kismet.source.<label>                 bare root line: the label, as written, is the header
//   kismet.source.<label>=<header>        root line with a value; adds name=<label> when the
//                                         group sets no name and the root's label_names is set
//   kismet.source.<label>.<option>=<v>    one option; the whole value, commas included
//
// Each root's rules (config_group_root) say whether a root line is required, whether a valued
// root line adds name=, and which option names a group may set.
//
// A group's line() is header:options with the options stable-sorted by name, so it doesn't
// change when the lines are reordered or one is overridden.  An option set twice keeps both,
// in load order, as in one line.  A group line the parser couldn't keep (too long, or an empty
// value) arrives as an entry with no value and rejects its group.
//
// No Kismet state, so the tests and fuzzers build it alone (with util.cc).

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "util.h"

// The per-root group rules, in config_names.h
struct config_group_root;

// Where a config line is, for messages
struct config_location {
    std::string file;
    int line = 0;
};

// A config line under a group root, as the config file stored it
struct config_definition_entry {
    // Lowercased: the root itself for a one-line definition, else root.<label>[.<option>]
    std::string key;
    // As the file spelled it, for the label's case; empty when set at run time
    std::string key_as_written;
    // For a bare root line, the label as written
    std::string value;
    bool bare = false;
    // A line too long for the parser; its value is lost, so its group is rejected
    bool overlong = false;
    config_location where;
    // Load order across every config file
    uint64_t seq = 0;
};

struct config_definition_set;

class config_definition {
public:
    enum class origin : uint8_t { line, group };

    // Never fails, and keeps the line byte for byte.  in_file and in_file_line say where it
    // was defined; empty for -c and the REST API.
    static config_definition from_line(std::string in_line, std::string in_file = "",
            int in_file_line = 0);

    const std::string& header() const { return header_text; }

    // A ':' was present
    bool has_options() const { return options_present; }

    // Everything after the first ':', as written
    const std::string& options_text() const { return options_raw; }

    // In the order written, with duplicates and the quoted flag kept
    const std::vector<opt_pair>& elements() const { return option_elements; }

    // string_to_opts accepted the options text.  It never refuses one today; readers that
    // must fail closed (redaction) still check it.
    bool options_split() const { return options_ok; }

    // The definition to hand to the code that opens it
    const std::string& line() const { return line_text; }

    // The three ways readers look options up: the first match with the key as given
    // (fetch_opt), every match of the lowercased key against the names as written
    // (fetch_opt_vec), and a map of lowercased names where the last duplicate wins (the
    // datasource and the GPS)
    std::string first(const std::string& in_key, const std::string& in_dfl = "") const;
    std::vector<std::string> all(const std::string& in_key) const;
    std::map<std::string, std::string> last_wins_map() const;

    // One option as last_wins_map() holds it, so a check made before the open (a UUID already
    // in use) reads the value the source itself will use
    std::string last_wins(const std::string& in_key, const std::string& in_dfl = "") const;

    origin get_origin() const { return def_origin; }

    // The group label as written; empty for a one-line definition
    const std::string& label() const { return group_label; }

    // Where it was defined; the root line for a group
    const std::string& file() const { return source_file; }
    int file_line() const { return source_line; }

    // Load order position in the config; 0 when not from a config file.  A group stands at its
    // first root line, wherever its options are, even when its options come first; only a group
    // with no root line under a root that doesn't need one stands at its first option.
    uint64_t seq() const { return load_seq; }

    // The load order position of its latest line: seq() for a one-line definition, the latest
    // of the root line and options for a group (an option an override replaced is that late).
    // Root lines after the first are ignored, so they never count here.
    uint64_t last_seq() const { return last_load_seq; }

private:
    friend config_definition_set assemble_config_definitions(std::string_view in_root,
            std::vector<config_definition_entry> in_entries, size_t in_max_line_len,
            const config_group_root& in_rules);

    config_definition() = default;

    std::string line_text;
    std::string header_text;
    std::string options_raw;
    bool options_present = false;
    bool options_ok = true;
    std::vector<opt_pair> option_elements;

    origin def_origin = origin::line;
    std::string group_label;
    std::string source_file;
    int source_line = 0;
    uint64_t load_seq = 0;
    uint64_t last_load_seq = 0;
};

struct config_definition_set {
    std::vector<config_definition> definitions;
    // One per problem, naming labels, option names, files and lines but never a value
    std::vector<std::string> errors;
    // Under a root with reject_fatal, the groups left out, in the same form; they stop Kismet
    std::vector<std::string> fatal;
};

// An option name that may hold a secret: password, passwd, secret, token, psk, apikey or
// api_key anywhere in it, or key and *_key, in any case
bool config_definition_secret_option(const std::string& in_name);

// A definition for logs, messages and API output: secret options become <redacted>, as does
// userinfo in a value (from the first :// to the last '@' in the value, or everything before
// the last '@' when there's no :// before it and that part holds a ':', user:pass@host),
// everything before the last '@' in an option name, and everything from the first :// in the
// line to its last '@' outside secret values (a password holding ',' or '='); options keep the
// order written, and the text is made printable with munge_to_display.  Options that don't
// split show as <redacted>.
std::string config_definition_redacted(const std::string& in_line);

// The definition as written with only the secrets config_definition_redacted() removes replaced
// by <redacted> (each run of adjacent ones as one); every other byte is kept, so a definition
// with no secret option value and no userinfo (as above) comes back unchanged, and the result
// doesn't depend on any secret value.  For identifiers computed from a definition, which must
// not change for those.
std::string config_definition_secrets_redacted(const std::string& in_line);

// A name from a definition (a source or GPS name, a type) for the API and messages: valid
// printable UTF-8 is kept as it is, anything else escaped (munge_to_display)
std::string config_definition_display(const std::string& in_text);

// An option value (a host, a device) for messages: everything before its last '@' redacted, so
// user:pass@host and scheme://user:pass@host lose the userinfo, then made printable
std::string config_definition_display_value(const std::string& in_value);

// Messages name at most this many lines, then "and N more"
inline constexpr size_t max_reported_config_locations = 10;

// "file:line, file:line, and N more" for in_total lines, of which in_where holds the first
std::string config_locations_text(const std::vector<config_location>& in_where, size_t in_total);

// Groups under one root
inline constexpr size_t max_config_definition_groups = 1024;

// Groups with no root line, or set twice, share one message per root naming up to this many
inline constexpr size_t max_reported_config_groups = 10;

// Label length; option names are capped by max_config_group_option_len (config_names.h)
inline constexpr size_t max_config_group_label_len = 64;

// 1-64 of [a-z0-9_-], starting with a letter or '_'; the label as the key holds it, lowercased
bool config_group_label_valid(std::string_view in_label);

// 1-64 of [a-z0-9_], starting with a letter
bool config_group_option_valid(std::string_view in_name);

// Every definition of in_root from its config lines: one-line values and tree groups, in load
// order.  A group with any bad line is left out whole, with one error (in fatal under a root with
// reject_fatal, as are bad labels and groups past the cap).  in_max_line_len is the
// config parser's line limit, newline included; a group must fit in one in_root= line.
// in_rules are the root's group rules; its name isn't read.  Without them, the rules of
// default_config_group_rules (config_names.h).
config_definition_set assemble_config_definitions(std::string_view in_root,
        std::vector<config_definition_entry> in_entries, size_t in_max_line_len);
config_definition_set assemble_config_definitions(std::string_view in_root,
        std::vector<config_definition_entry> in_entries, size_t in_max_line_len,
        const config_group_root& in_rules);

// A key an override file sets under a group root; replaces is false when every line for it is +=
struct config_override_key {
    std::string key;
    bool replaces = true;
};

// The earlier keys an override file removes before its own are merged: every group when it sets
// in_root (not +=), and each group whose root line it sets.  Other keys follow the per-key rule.
std::vector<std::string> group_override_drops(std::string_view in_root,
        const std::vector<config_override_key>& in_override, const std::vector<std::string>& in_base_keys);

// A line under a group root that can't be part of a group, kept for the message when the root
// is fetched
struct config_stray_line {
    // Lowercased, under the root's current name (a line under its old name is renamed)
    std::string key;
    config_location where;
    // Load order, as config_definition_entry::seq
    uint64_t seq = 0;
};

// Remove the stray lines an override file makes irrelevant: those loaded before it
// (seq < in_override_seq) in the groups it replaces, by the rule of group_override_drops
void drop_overridden_stray_lines(std::string_view in_root, const std::vector<config_override_key>& in_override,
        uint64_t in_override_seq, std::vector<config_stray_line>& io_lines);

#endif
