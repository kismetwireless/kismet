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

// Stray text a message may echo is 1 to this many of [A-Za-z0-9._+-]
inline constexpr size_t max_config_stray_text_len = 32;

// Strays a definition keeps for its message; the rest are only counted
inline constexpr size_t max_config_strays = 4;

// A piece of a definition's options text a stray's message may name
struct config_definition_text_ref {
    // Its first max_config_stray_text_len + 1 bytes, so a longer one is seen as too long
    std::string text;
    // Where it starts in options_text(), and its whole length
    size_t at = 0;
    size_t len = 0;
};

// A ','-separated element of the options with no '=', or an empty one (",,").  string_to_opts
// drops it at the end of the options, and elsewhere reads it as the start of the next option's
// name: "a=1,19,b=2" sets a=1 and "19,b"=2, so b is never set.
struct config_definition_stray {
    config_definition_text_ref token;
    // Strays between the same two options (or after the last one) share a run number
    size_t run = 0;
    // The option it follows: the part of its name after any ',' (the name the user meant), and
    // its value as written; has_after is false at the start of the options
    bool has_after = false;
    config_definition_text_ref after;
    config_definition_text_ref after_value;
    // That option's whole name is a secret option (config_definition_secret_option)
    bool after_secret = false;
    // The name of the option it became part of: the part after the last ','; trailing when
    // nothing follows and it was dropped
    bool trailing = false;
    config_definition_text_ref swallowed;
};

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

    // The first max_config_strays elements with no '=' (config_definition_stray), in order,
    // and how many there are in all.  The split above is unchanged by them.
    const std::vector<config_definition_stray>& strays() const { return stray_list; }
    size_t stray_count() const { return stray_total; }

    // The first max_config_strays option names with spaces or tabs before or after them, each
    // without them (the part of a name after any ',' a stray left, if not all spaces), and how
    // many there are in all.  The options keep their names as written, so neither Kismet nor
    // a capture tool reads the option meant.
    const std::vector<config_definition_text_ref>& spaced_names() const { return spaced_list; }
    size_t spaced_name_count() const { return spaced_total; }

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

    void find_strays();

    std::string line_text;
    std::string header_text;
    std::string options_raw;
    bool options_present = false;
    bool options_ok = true;
    std::vector<opt_pair> option_elements;
    std::vector<config_definition_stray> stray_list;
    size_t stray_total = 0;
    std::vector<config_definition_text_ref> spaced_list;
    size_t spaced_total = 0;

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
// api_key anywhere in it, or key and *_key, in any case, with spaces and tabs around it
// ignored; in a name holding ',' (a stray read into it, "19,key"), any ','-separated part of
// it as well
bool config_definition_secret_option(const std::string& in_name);

// A definition for logs, messages and API output: secret options become <redacted>, as do
// strays (config_definition_stray) after a secret option, which may be the rest of an unquoted
// value, and userinfo in a value (from the first :// to the last '@' in the value, or
// everything before the last '@' when there's no :// before it and that part holds a ':',
// user:pass@host), searched both in the value alone and run on through the strays and the
// option name after it to the next '=', which may be the rest of an unquoted value
// (host=user:pw,x@h), everything before the last '@' in an option name, and everything from the
// first :// in the line to its last '@' outside secret values, searched both with and without
// the strays after secret options and the values of names a stray was read into (a password
// holding ',' or '='); options keep the order written, and the text is made printable with
// munge_to_display.  Options that don't split show as <redacted>.
std::string config_definition_redacted(const std::string& in_line);

// The definition as written with only the secrets config_definition_redacted() removes replaced
// by <redacted> (each run of adjacent ones as one); every other byte is kept, so a definition
// with no secret option value, no stray after a secret option and no userinfo (as above) comes
// back unchanged, and the result doesn't depend on the value of an option whose whole name is
// secret (an '@', ':' or '/' in a stray after one, or in the value of a name secret only
// through a stray or the spaces around it, may still bound userinfo as above).  For identifiers computed from a
// definition, which must not change for those.
std::string config_definition_secrets_redacted(const std::string& in_line);

// Messages about strays are at most this long, hint included
inline constexpr size_t max_config_stray_message_len = 640;

// Where to quote a definition, for the hint of a stray's message: a shell drops the quotes
// around a value
inline constexpr std::string_view config_definition_local_quote_hint{
    "on a command line, put the whole definition in single quotes"};
inline constexpr std::string_view config_definition_remote_quote_hint{
    "in the remote capture's --source, put the whole definition in single quotes"};

// A warning naming a definition's strays and its option names with spaces around them
// (spaced_names), or empty when it has neither: which strays were dropped or read into another
// option's name and how to quote the value, then which names have spaces, then, with strays,
// in_hint (where to quote it).  Stray text, option names and values are echoed only when they
// are 1-32 of [A-Za-z0-9._+-], and never after a secret option, where
// config_definition_secrets_redacted() removes any byte of them, or before the last '@' of
// userinfo in the options (as config_definition_display_value); otherwise they show as
// <not shown>.
std::string config_definition_stray_message(const config_definition& in_def, std::string_view in_hint);

// A definition's name for a message: its name= option, else its header, with userinfo
// redacted as config_definition_display_value() does, then cut to max_config_stray_text_len * 2
// bytes and made printable
std::string config_definition_message_name(const config_definition& in_def);

// A name from a definition (a source or GPS name, a type) for the API and messages: valid
// printable UTF-8 is kept as it is, anything else escaped (munge_to_display)
std::string config_definition_display(const std::string& in_text);

// An option value (a host, a device) for messages: everything before its last '@' redacted, so
// user:pass@host and scheme://user:pass@host lose the userinfo, then made printable
std::string config_definition_display_value(const std::string& in_value);

// For each option name of in_def (lowercased) whose last value config_definition_secrets_redacted()
// changes: that value as the redaction leaves it, or <redacted> when the redaction merges an
// option of that name into another.  For text rebuilt from the options (a source writing its
// definition back from its option map), which loses the strays that bound userinfo cut short by
// an unquoted comma (host=user:pw,x@h): use these values in it, then redact it.
std::map<std::string, std::string> config_definition_redacted_values(const config_definition& in_def);

// The last in_key option of in_line (names in any case) for messages, as
// config_definition_secrets_redacted() leaves it, then as config_definition_display_value():
// userinfo that runs on past the value through an unquoted comma (host=user:pw,x@h) is redacted
// too, and when the redaction merges an in_key option into another it shows as <redacted>.
// Without one in in_line, in_fallback (an option kept from an earlier definition) as
// config_definition_display_value().
std::string config_definition_display_option(const std::string& in_line, const std::string& in_key,
        const std::string& in_fallback);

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
