/* The definition readers moved onto config_definition (T-271 phase 3), each against the split
 * it replaced, copied from master e5181afd5: on the shared corpus (reader_corpus.h) and on
 * seeded random lines.
 *
 *  - datasource_tracker::open_datasource: interface, type (first match, exact case, then
 *    lowercased; "auto" when unset) and uuid (first match, exact case), read only with a ':';
 *    since T-272 type and uuid are the source's own reading instead (last match, any case),
 *    checked against the source's option map, and equal to master where every name is
 *    lowercase and given once;
 *  - datasource_tracker_source_probe::probe_sources: the ',' typo check and the text it shows;
 *  - kis_datasource::parse_source_definition and kis_gps::open_gps: the interface, the name
 *    with no options, and the lowercased last-wins map merged over the options already held;
 *  - kis_datasource::redact_source_definition: options in order, secrets redacted;
 *  - gps_tracker::create_gps: the type is the header;
 *  - alerts.startup: the header and the raw text after the first ':' (header_value_config).
 *
 * The redaction's secret-name test is copied from kis_datasource.cc; the test checks the split
 * and the output around it.  test/datasource_definition/readers_test runs the readers
 * themselves.
 *
 *   make test/config_definition/reader_test && test/config_definition/reader_test
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include "config_definition.h"
#include "reader_corpus.h"
#include "util.h"

static int failures = 0;

#define CHECK_IN(c, in) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for '%s' (%zu bytes)\n", __FILE__, __LINE__, #c, \
                (in).size() > 80 ? "(long)" : std::string{in}.c_str(), (in).size()); \
        failures++; \
    } \
} while (0)

using opt_map = std::map<std::string, std::string>;

struct open_fields {
    std::string interface;
    std::string type;
    std::string uuid;

    bool operator==(const open_fields& o) const {
        return interface == o.interface && type == o.type && uuid == o.uuid;
    }
};

struct typo_check {
    bool flagged = false;
    std::string shown;

    bool operator==(const typo_check& o) const {
        return flagged == o.flagged && shown == o.shown;
    }
};

struct parsed_source {
    bool ok = false;
    std::string interface;
    std::string name;
    opt_map opts;

    bool operator==(const parsed_source& o) const {
        return ok == o.ok && interface == o.interface && name == o.name && opts == o.opts;
    }
};

struct startup_alert {
    std::string header;
    std::string text;

    bool operator==(const startup_alert& o) const {
        return header == o.header && text == o.text;
    }
};

// Options a reader already holds from an earlier definition, kept by the merge
static const opt_map& held_opts() {
    static const opt_map m{{"name", "earlier"}, {"zz_held", "kept"}, {"a", "old"}};
    return m;
}

// kis_datasource::is_secret_definition_opt, as in kis_datasource.cc
static bool secret_opt(const std::string& in_key) {
    auto k = str_lower(in_key);

    for (const auto& s : {"password", "passwd", "secret", "token", "psk", "apikey", "api_key"}) {
        if (k.find(s) != std::string::npos)
            return true;
    }

    return k == "key" || (k.size() > 4 && k.compare(k.size() - 4, 4, "_key") == 0);
}

namespace master {

open_fields open_datasource(const std::string& in_source) {
    open_fields r;
    std::string options;
    std::vector<opt_pair> opt_vec;

    size_t cpos = in_source.find(":");

    if (cpos == std::string::npos) {
        r.interface = in_source;
        r.type = "auto";
    } else {
        r.interface = in_source.substr(0, cpos);
        options = in_source.substr(cpos + 1, in_source.size() - cpos);

        string_to_opts(options, ",", &opt_vec);

        r.type = str_lower(fetch_opt("type", &opt_vec));

        if (r.type == "")
            r.type = "auto";

        r.uuid = fetch_opt("uuid", &opt_vec);
    }

    return r;
}

typo_check probe_typo(const std::string& definition) {
    typo_check r;

    auto comma_pos = definition.find(",");
    auto colon_pos = definition.find(":");

    if ((comma_pos != std::string::npos && colon_pos == std::string::npos) || comma_pos < colon_pos) {
        r.flagged = true;
        r.shown = definition.substr(0, comma_pos) + ",...";
    }

    return r;
}

parsed_source parse_source_definition(const std::string& in_definition) {
    parsed_source r;
    r.opts = held_opts();

    size_t cpos = in_definition.find(":");
    std::vector<opt_pair> options;

    if (cpos == std::string::npos) {
        r.interface = in_definition;
        r.name = in_definition;
    } else {
        r.interface = in_definition.substr(0, cpos);

        if (string_to_opts(in_definition.substr(cpos + 1,
                        in_definition.size() - cpos - 1), ",", &options) < 0) {
            return r;
        }

        for (auto i = options.begin(); i != options.end(); ++i) {
            r.opts[str_lower((*i).opt)] = (*i).val;
        }
    }

    r.ok = true;
    return r;
}

parsed_source open_gps(const std::string& in_definition) {
    parsed_source r;
    r.opts = held_opts();

    size_t cpos = in_definition.find(":");
    std::vector<opt_pair> options;

    if (cpos != std::string::npos) {
        if (string_to_opts(in_definition.substr(cpos + 1,
                        in_definition.size() - cpos - 1), ",", &options) < 0) {
            return r;
        }

        for (auto i = options.begin(); i != options.end(); ++i) {
            r.opts[str_lower((*i).opt)] = (*i).val;
        }
    }

    r.ok = true;
    return r;
}

std::string redact_source_definition(const std::string& in_definition) {
    auto cpos = in_definition.find(':');

    if (cpos == std::string::npos)
        return in_definition;

    std::vector<opt_pair> options;

    if (string_to_opts(in_definition.substr(cpos + 1), ",", &options) < 0)
        return in_definition.substr(0, cpos) + ":<redacted>";

    std::stringstream ss;
    ss << in_definition.substr(0, cpos) << ":";

    bool comma = false;

    for (const auto& o : options) {
        if (comma)
            ss << ",";
        comma = true;

        if (secret_opt(o.opt))
            ss << o.opt << "=<redacted>";
        else if (o.val.find(',') != std::string::npos)
            ss << o.opt << "=\"" << o.val << "\"";
        else
            ss << o.opt << "=" << o.val;
    }

    return ss.str();
}

std::string create_gps_type(const std::string& in_definition) {
    size_t cpos = in_definition.find(":");

    if (cpos == std::string::npos)
        return in_definition;

    return in_definition.substr(0, cpos);
}

// header_value_config::parse_line, as alerts.startup read it
startup_alert alerts_startup(const std::string& in_confline) {
    startup_alert r;
    auto cpos = in_confline.find(":");

    if (cpos == std::string::npos) {
        r.header = in_confline;
    } else {
        r.header = in_confline.substr(0, cpos);
        r.text = in_confline.substr(cpos + 1, in_confline.length() - (cpos + 1));
    }

    return r;
}

}

// The same readings, as each reader now takes them from config_definition
namespace moved {

open_fields open_datasource(const std::string& in_source) {
    open_fields r;
    const auto def = config_definition::from_line(in_source);

    r.interface = def.header();
    r.type = "auto";

    if (def.has_options()) {
        r.type = str_lower(def.last_wins("type"));

        if (r.type == "")
            r.type = "auto";

        r.uuid = def.last_wins("uuid");
    }

    return r;
}

typo_check probe_typo(const std::string& definition) {
    typo_check r;

    const auto header = config_definition::from_line(definition).header();
    const auto comma_pos = header.find(',');

    if (comma_pos != std::string::npos) {
        r.flagged = true;
        r.shown = header.substr(0, comma_pos) + ",...";
    }

    return r;
}

parsed_source parse_source_definition(const std::string& in_definition) {
    parsed_source r;
    r.opts = held_opts();

    const auto def = config_definition::from_line(in_definition);

    r.interface = def.header();

    if (!def.has_options()) {
        r.name = def.header();
    } else {
        if (!def.options_split())
            return r;

        for (const auto& [k, v] : def.last_wins_map())
            r.opts[k] = v;
    }

    r.ok = true;
    return r;
}

parsed_source open_gps(const std::string& in_definition) {
    parsed_source r;
    r.opts = held_opts();

    const auto def = config_definition::from_line(in_definition);

    if (def.has_options()) {
        if (!def.options_split())
            return r;

        for (const auto& [k, v] : def.last_wins_map())
            r.opts[k] = v;
    }

    r.ok = true;
    return r;
}

std::string redact_source_definition(const std::string& in_definition) {
    const auto def = config_definition::from_line(in_definition);

    if (!def.has_options())
        return in_definition;

    if (!def.options_split())
        return def.header() + ":<redacted>";

    std::stringstream ss;
    ss << def.header() << ":";

    bool comma = false;

    for (const auto& o : def.elements()) {
        if (comma)
            ss << ",";
        comma = true;

        if (secret_opt(o.opt))
            ss << o.opt << "=<redacted>";
        else if (o.val.find(',') != std::string::npos)
            ss << o.opt << "=\"" << o.val << "\"";
        else
            ss << o.opt << "=" << o.val;
    }

    return ss.str();
}

std::string create_gps_type(const std::string& in_definition) {
    return config_definition::from_line(in_definition).header();
}

startup_alert alerts_startup(const std::string& in_confline) {
    const auto def = config_definition::from_line(in_confline);
    return startup_alert{def.header(), def.options_text()};
}

}

// Since T-272 the tracker reads type and uuid as the source reads them: the same interface as
// master, and the type and uuid the source's own option map holds
static void check_open_reading(const std::string& in) {
    const auto o = moved::open_datasource(in);
    const auto def = config_definition::from_line(in);

    CHECK_IN(o.interface == master::open_datasource(in).interface, in);

    if (!def.has_options()) {
        CHECK_IN(o == master::open_datasource(in), in);
        return;
    }

    parsed_source fresh;
    for (const auto& [k, v] : def.last_wins_map())
        fresh.opts[k] = v;

    const auto t = fresh.opts.find("type");
    const auto u = fresh.opts.find("uuid");
    const std::string want_type = t == fresh.opts.end() || t->second.empty() ? "auto" : str_lower(t->second);

    CHECK_IN(o.type == want_type, in);
    CHECK_IN(o.uuid == (u == fresh.opts.end() ? "" : u->second), in);

    // Where every name is lowercase and appears once, nothing changed
    std::map<std::string, int> seen;
    bool plain = true;

    for (const auto& e : def.elements()) {
        if (e.opt != str_lower(e.opt) || ++seen[e.opt] > 1)
            plain = false;
    }

    if (plain)
        CHECK_IN(o == master::open_datasource(in), in);
}

static void check_readers(const std::string& in) {
    CHECK_IN(config_definition::from_line(in).options_split(), in);
    check_open_reading(in);
    CHECK_IN(master::probe_typo(in) == moved::probe_typo(in), in);
    CHECK_IN(master::parse_source_definition(in) == moved::parse_source_definition(in), in);
    CHECK_IN(master::open_gps(in) == moved::open_gps(in), in);
    CHECK_IN(master::redact_source_definition(in) == moved::redact_source_definition(in), in);

    // The shared redaction (T-273) is master's made printable, plus userinfo in values and names,
    // and since T-371 strays after a secret option and secret names a stray was read into, and
    // since T-403 secret names with spaces around them (definition_test and stray_test check those)
    const auto d = config_definition::from_line(in);
    const auto spaced = [](const std::string& n) {
        constexpr std::string_view sp{" \t\r\n\v\f"};
        return !n.empty() && (sp.find(n.front()) != std::string_view::npos || sp.find(n.back()) != std::string_view::npos);
    };
    const bool stray_secret = d.stray_count() > d.strays().size() ||
        std::any_of(d.strays().begin(), d.strays().end(), [](const config_definition_stray& s) { return s.after_secret; }) ||
        std::any_of(d.elements().begin(), d.elements().end(), [&spaced](const opt_pair& o) {
                return (o.opt.find(',') != std::string::npos || spaced(o.opt)) &&
                    config_definition_secret_option(o.opt) != secret_opt(o.opt);
            });

    if (in.find("://") == std::string::npos && in.find('@') == std::string::npos && !stray_secret)
        CHECK_IN(config_definition_redacted(in) == config_definition_display(master::redact_source_definition(in)), in);
    CHECK_IN(master::create_gps_type(in) == moved::create_gps_type(in), in);
    CHECK_IN(master::alerts_startup(in) == moved::alerts_startup(in), in);
}

// Known values, so a reader that changed on both sides still shows here
static void test_known_values() {
    // The last type and uuid, names in any case (T-272); master took the first exact match
    const std::string dup_type{"wlan0:TYPE=nosuch,type=rdtest,type=other"};
    CHECK_IN(moved::open_datasource(dup_type).type == "other", dup_type);
    CHECK_IN(master::open_datasource(dup_type).type == "rdtest", dup_type);

    const std::string dup_uuid{"wlan0:uuid=A,UUID=B"};
    CHECK_IN(moved::open_datasource(dup_uuid).uuid == "B", dup_uuid);
    CHECK_IN(master::open_datasource(dup_uuid).uuid == "A", dup_uuid);
    CHECK_IN(moved::parse_source_definition(dup_uuid).opts.at("uuid") == "B", dup_uuid);

    const std::string upper{"wlan0:TYPE=rdtest,Uuid=C"};
    CHECK_IN(moved::open_datasource(upper).type == "rdtest" && moved::open_datasource(upper).uuid == "C", upper);
    CHECK_IN(master::open_datasource(upper).type == "auto" && master::open_datasource(upper).uuid.empty(), upper);

    const std::string no_opts{"wlan0"};
    CHECK_IN(moved::open_datasource(no_opts).type == "auto", no_opts);
    CHECK_IN(moved::parse_source_definition(no_opts).name == "wlan0", no_opts);
    CHECK_IN(moved::parse_source_definition(no_opts).opts == held_opts(), no_opts);

    const std::string typo{"wlan0,channel=6:name=x"};
    CHECK_IN(moved::probe_typo(typo).flagged && moved::probe_typo(typo).shown == "wlan0,...", typo);

    const std::string comma_after{"wlan0:a=1,b=2"};
    CHECK_IN(!moved::probe_typo(comma_after).flagged, comma_after);

    const std::string last{"wlan0:Name=first,NAME=last,a=new"};
    const auto p = moved::parse_source_definition(last);
    CHECK_IN(p.opts.at("name") == "last" && p.opts.at("a") == "new" && p.opts.at("zz_held") == "kept", last);

    const std::string secret{"wlan0:password=hunter2,channels=\"1,6\",password=two"};
    CHECK_IN(moved::redact_source_definition(secret) ==
            "wlan0:password=<redacted>,channels=\"1,6\",password=<redacted>", secret);

    const std::string alert{"HDR:text, with: colons"};
    CHECK_IN(moved::alerts_startup(alert).header == "HDR", alert);
    CHECK_IN(moved::alerts_startup(alert).text == "text, with: colons", alert);
    CHECK_IN(moved::alerts_startup("HDR").text.empty(), alert);
}

static void test_random(unsigned in_runs) {
    std::mt19937 rng(271);
    static const char pool[] = {':', ':', ',', ',', '=', '=', '"', '"', 'a', 'A', 't', 'y', 'p', 'e',
        'u', 'i', 'd', ' ', '\t', '\0', '\x7f', '\x80', '\xc3', '\xff'};
    static const char *words[] = {"type", "TYPE", "uuid", "name", "password", "key", "channels"};
    std::string s;

    for (unsigned i = 0; i < in_runs; i++) {
        s.clear();

        for (unsigned n = rng() % 64; n > 0; n--) {
            if (rng() % 6 == 0)
                s += words[rng() % (sizeof(words) / sizeof(words[0]))];
            else if (rng() % 8 == 0)
                s += static_cast<char>(rng());
            else
                s += pool[rng() % sizeof(pool)];
        }

        check_readers(s);
    }
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 100000;

    const auto corpus = reader_corpus();

    for (const auto& in : corpus)
        check_readers(in);

    test_known_values();
    test_random(runs);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("definition reader tests passed: %zu corpus lines, %u random\n", corpus.size(), runs);
    return 0;
}
