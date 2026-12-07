/* libFuzzer harness for the alert rate readers (alert_config).
 *
 * The input as one NAME,limit,burst line and as one rate, checked on every input whose numbers
 * fit an int: parse_alert_rate_line and parse_alert_rate accept exactly what master's
 * alertracker parsers accepted, with the same name, units and counts (rate_oracle.h).  Past
 * INT_MAX they reject it.
 *
 * The same input as config lines under alerts.rate (one per '\n'; the first byte of each picks a
 * one-line value, a group option, a bare or a valued root line, and its load position),
 * assembled with the real alerts.rate row and resolved, checked on every input:
 *
 *  - fatal or not, no message, the assembler's or the resolver's, holds a '@' (no name, label,
 *    option or file may hold one, so any '@' in a message came from a value);
 *  - the assembler reports a group it leaves out only as fatal (alerts.rate is reject_fatal);
 *  - a fatal result has no rates; otherwise each name appears once, every count is 0 to INT_MAX,
 *    every unit is a known one and no burst unit is longer than its limit's;
 *  - each rate equals the NAME,limit,burst line it would have been written as.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "alert_config.h"
#include "config_definition.h"
#include "config_names.h"
#include "rate_oracle.h"
#include "util.h"

namespace {

void fail(const char *what, const std::string& s) {
    fprintf(stderr, "rate_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

const std::string root{"alerts.rate"};

bool overflows(const std::string& in_text) {
    size_t run = 0;

    for (const auto c : in_text) {
        run = (c >= '0' && c <= '9') ? run + 1 : 0;
        if (run >= 10)
            return true;
    }

    return false;
}

bool same_rate(const alert_rate& a, const alert_rate& b) {
    return a.unit == b.unit && a.count == b.count;
}

bool valid_rate(const alert_rate& r) {
    return r.count >= 0 && r.count <= INT_MAX && r.unit >= sat_second && r.unit <= sat_day;
}

void run_parsers(const std::string& in) {
    alert_rate_line n;
    const auto e = parse_alert_rate_line(in, n);
    const auto r = parse_alert_rate(in);

    if (overflows(in)) {
        if (e == alert_rate_line_error::none && (!valid_rate(n.limit) || !valid_rate(n.burst)))
            fail("rate out of range", in);
        if (r && !valid_rate(*r))
            fail("rate out of range", in);
        return;
    }

    alert_rate_line o;
    const bool old_ok = rate_oracle::parse_line(in, o);

    if (old_ok != (e == alert_rate_line_error::none))
        fail("line accepted differently", in);

    if (old_ok && (o.name != n.name || !same_rate(o.limit, n.limit) || !same_rate(o.burst, n.burst)))
        fail("line read differently", in);

    alert_rate orate;
    const bool old_rate = rate_oracle::parse_rate_unit(str_lower(in), &orate.unit, &orate.count) == 1;

    if (old_rate != r.has_value() || (r && !same_rate(orate, *r)))
        fail("rate read differently", in);
}

void run_resolve(const std::string& in) {
    static const auto row = config_group_root_index(root);

    if (!row)
        fail("alerts.rate isn't a group root", in);

    std::vector<config_definition_entry> entries;
    size_t pos = 0;
    int lineno = 0;

    while (pos < in.size()) {
        auto nl = in.find('\n', pos);
        if (nl == std::string::npos)
            nl = in.size();

        const auto l = in.substr(pos, nl - pos);
        pos = nl + 1;
        lineno++;

        if (l.empty())
            continue;

        // First byte: the kind (low 2 bits) and the load position (the rest)
        const auto b = static_cast<uint8_t>(l[0]);
        const auto text = l.substr(1);
        config_definition_entry e;
        e.where = {"f.conf", lineno};
        e.seq = 1 + (b >> 2);

        const auto eq = text.find('=');
        const auto key = text.substr(0, eq);
        const auto value = eq == std::string::npos ? std::string{} : text.substr(eq + 1);

        switch (b & 3) {
            case 0:
                e.key = root;
                e.key_as_written = root;
                e.value = text;
                break;
            case 1:
                e.key = str_lower(root + "." + key);
                e.key_as_written = root + "." + key;
                e.value = value;
                break;
            case 2:
                e.key = str_lower(root + "." + text);
                e.key_as_written = root + "." + text;
                e.value = text;
                e.bare = true;
                break;
            default:
                e.key = str_lower(root + "." + key);
                e.key_as_written = root + "." + key;
                e.value = value;
                e.overlong = value.size() > 40;
                break;
        }

        entries.push_back(std::move(e));
    }

    const auto defs = assemble_config_definitions(root, std::move(entries), 160, config_group_roots[*row]);
    const auto set = resolve_alert_rates(defs.definitions);

    for (const auto& m : defs.errors) {
        if (m.find('@') != std::string::npos)
            fail("an assembler message holds a value", in);
        // alerts.rate is reject_fatal: a group left out is never only an error
        if (m.find("set more than once") == std::string::npos)
            fail("a group left out as an error", in);
    }

    for (const auto& m : defs.fatal) {
        if (m.find('@') != std::string::npos)
            fail("an assembler fatal message holds a value", in);
    }

    for (const auto& m : set.errors) {
        if (m.find('@') != std::string::npos)
            fail("a message holds a value", in);
    }

    if (set.fatal.find('@') != std::string::npos)
        fail("the fatal message holds a value", in);

    if (!set.fatal.empty()) {
        if (!set.rates.empty())
            fail("rates after a fatal error", in);
        return;
    }

    std::set<std::string> names;

    for (const auto& r : set.rates) {
        if (!names.insert(r.rate.name).second)
            fail("a name twice", in);

        if (!valid_rate(r.rate.limit) || !valid_rate(r.rate.burst))
            fail("rate out of range", in);

        // register_alert would refuse it
        if (r.rate.burst.unit > r.rate.limit.unit)
            fail("a burst unit longer than the limit's", in);

        alert_rate_line again;
        const auto spelled = fmt::format("{},{}/{},{}/{}", r.rate.name, r.rate.limit.count,
                r.rate.limit.unit == sat_second ? "sec" : r.rate.limit.unit == sat_minute ? "min" :
                r.rate.limit.unit == sat_hour ? "hr" : "day", r.rate.burst.count,
                r.rate.burst.unit == sat_second ? "sec" : r.rate.burst.unit == sat_minute ? "min" :
                r.rate.burst.unit == sat_hour ? "hr" : "day");

        // A name holding ',' never comes out of a group, and a one-line name can't hold one
        if (r.rate.name.find(',') != std::string::npos)
            fail("a name with ','", in);

        if (parse_alert_rate_line(spelled, again) != alert_rate_line_error::none ||
                !same_rate(again.limit, r.rate.limit) || !same_rate(again.burst, r.rate.burst))
            fail("a rate that doesn't read back", in);
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string in(reinterpret_cast<const char *>(data), size);
    run_parsers(in);
    run_resolve(in);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    unsigned long runs = 200000;

    if (argc > 1) {
        char *end = nullptr;
        errno = 0;
        runs = std::strtoul(argv[1], &end, 10);

        if (end == argv[1] || *end != '\0' || errno == ERANGE || argv[1][0] == '-') {
            fprintf(stderr, "usage: %s [runs]\n", argv[0]);
            return 1;
        }
    }

    std::mt19937 rng(279);
    std::string buf;

    static const char pool[] = "0123456789,,//=.\n\n@ +-xsecminhrdayAPSOFlimtburs\"\t";

    for (unsigned long i = 0; i < runs; i++) {
        buf.resize(rng() % 64);
        for (auto& b : buf)
            b = rng() % 8 == 0 ? static_cast<char>(rng()) : pool[rng() % (sizeof(pool) - 1)];
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
    }

    // Line sets that mostly form groups and one-line rates, so the resolver sees winners,
    // fills and duplicates as well as broken lines
    static const char *names[] = {"apspoof", "ApSpoof", "x", "my_alert", "9x", "a b", "a.b", "", "\xc3\xa9"};
    static const char *options[] = {".limit", ".burst", ".limt", ".name", "", ".x.y"};
    static const char *values[] = {"1", "10/min", "0/sec", "5/Hour@", "@", "1,2", "\"3/day\"", "fast", "",
        "4294967306", "APSPOOF", "A,B", "a:b", "1/hr", "2/day", "0/min", "a-b_9"};
    static const char *lines[] = {"APSPOOF,1/min,1/sec", "apspoof,2,3@", "X,1,1", "A,1", "MY.ALERT,0,0", ",,",
        "APSPOOF,1/sec,1/min", "X,1/day,1/hr", "A,1/hr,1/day"};
    std::string text;

    for (unsigned long i = 0; i < runs / 4; i++) {
        text.clear();

        for (unsigned n = rng() % 12; n > 0; n--) {
            const auto kind = rng() % 4;
            text += static_cast<char>((rng() % 64) << 2 | kind);

            if (kind == 0) {
                text += lines[rng() % std::size(lines)];
            } else if (kind == 2) {
                text += names[rng() % std::size(names)];
            } else {
                text += names[rng() % std::size(names)];
                text += options[rng() % std::size(options)];
                text += '=';
                text += values[rng() % std::size(values)];
            }

            text += '\n';
        }

        run_resolve(text);
    }

    printf("rate_fuzz: %lu inputs, %lu line sets\n", runs, runs / 4);
    return 0;
}
#endif
