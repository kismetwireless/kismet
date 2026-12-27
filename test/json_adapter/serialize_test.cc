// make test/json_adapter/serialize_test && test/json_adapter/serialize_test
#include "config.h"

#include <algorithm>
#include <cstdio>
#include <limits>
#include <sstream>

#include "entrytracker.h"
#include "future_chainbuf.h"
#include "json_adapter.h"

namespace {

int failures = 0;

void check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "failed: %s\n", what);
        ++failures;
    }
}

std::string encode(shared_tracker_element e,
        std::shared_ptr<tracker_element_serializer::rename_map> names = nullptr, bool pretty = false) {
    std::ostringstream os;
    json_adapter::pack(os, e, names, pretty);
    return os.str();
}

void keys(entry_tracker& tracker) {
    auto id = tracker.register_field("a.\"b", std::make_shared<tracker_element_string>(), "test\nfield");
    auto value = std::make_shared<tracker_element_string>(id, "v\n");
    auto alias = std::make_shared<tracker_element_alias>(id, value);
    alias->set_name("c.\\d");
    auto missing = std::make_shared<tracker_element_placeholder>(id, "missing");
    auto rows = std::make_shared<tracker_element_vector>();
    for (shared_tracker_element e : std::vector<shared_tracker_element>{value, alias, missing, value}) {
        auto row = std::make_shared<tracker_element_map>();
        row->insert(e);
        rows->push_back(row);
    }
    check(encode(rows) == R"([{"a.\"b": "v\n"},{"c.\\d": "v\n"},{"missing": 0},{"a.\"b": "v\n"}])",
            "aliases and placeholders sharing a registered id");

    std::ostringstream translated;
    translated_adapter::serializer().serialize(rows, translated);
    check(translated.str() == R"([{"a_\"b": "v\n"},{"c_\\d": "v\n"},{"missing": 0},{"a_\"b": "v\n"}])",
            "translated keys");
    int calls = 0;
    std::ostringstream custom;
    json_adapter::pack(custom, rows, nullptr, false, 0, [&](const std::string&) { return std::to_string(++calls); });
    check(custom.str() == R"([{"1": "v\n"},{"2": "v\n"},{"3": 0},{"4": "v\n"}])", "custom key transform");

    alias->set_name("");
    missing->set_name("");
    std::ostringstream iterative, ek;
    it_json_adapter::serializer().serialize(rows, iterative);
    ek_json_adapter::serializer().serialize(rows, ek);
    check(iterative.str() == "{\"a.\\\"b\": \"v\\n\"}\n{\"a.\\\"b\": \"v\\n\"}\n"
            "{\"a.\\\"b\": 0}\n{\"a.\\\"b\": \"v\\n\"}\n", "iterative keys and newlines");
    check(ek.str() == "{\"a_\\\"b\": \"v\\n\"}\n{\"a_\\\"b\": \"v\\n\"}\n"
            "{\"a_\\\"b\": 0}\n{\"a_\\\"b\": \"v\\n\"}\n", "ELK keys and newlines");

    auto summary = std::make_shared<tracker_element_mapvec>();
    summary->push_back(alias);
    summary->push_back(value);
    summary->push_back(missing);
    auto names = std::make_shared<tracker_element_serializer::rename_map>();
    auto rename = std::make_shared<tracker_element_summary>();
    rename->rename = "renamed\t";
    (*names)[value] = rename;
    check(encode(summary, names) == R"({"a.\"b": "v\n","renamed\t": "v\n","a.\"b": 0})",
            "summary rename and blank name fallback");
    auto map = std::make_shared<tracker_element_map>();
    map->insert(value);
    auto nested = std::make_shared<tracker_element_mapvec>();
    nested->push_back(value);
    nested->push_back(std::make_shared<tracker_element_alias>(id, map));
    check(encode(nested, names) == R"({"renamed\t": "v\n","a.\"b": {"a.\"b": "v\n"}})",
            "renames stop at the summary field");
    check(encode(map, nullptr, true) == "\r\n{\r\n\"description.a.\\\"b\": \"" +
            value->get_type_as_string() + ", test\\nfield\",\r\n\"a.\\\"b\": \"v\\n\"\r\n}", "pretty description");
}

// Simulate a new field registered between two rows of one response.
class late_field : public tracker_element_string {
public:
    using tracker_element_string::tracker_element_string;
    void post_serialize() override {
        Globalreg::globalreg->entrytracker->register_field("later", std::make_shared<tracker_element_string>(), "");
    }
};

void registration(entry_tracker& tracker) {
    auto id = tracker.register_field("before", std::make_shared<tracker_element_string>(), "");
    auto row = std::make_shared<tracker_element_map>();
    row->insert(std::make_shared<late_field>(id + 1, "v"));
    auto rows = std::make_shared<tracker_element_vector>();
    rows->push_back(row);
    rows->push_back(row);
    check(encode(rows) == R"([{"field.unknown.not.registered": "v"},{"later": "v"}])", "registration during output");
}

class counting_chain : public future_chainbuf {
public:
    std::streamsize xsputn(const char *data, std::streamsize n) override {
        ++writes;
        return future_chainbuf::xsputn(data, n);
    }

    std::string drain() {
        std::string result;
        while (size()) {
            char *data;
            auto n = get(&data);
            if (!n)
                break;
            result.append(data, n);
            consume(n);
            ++chunks;
        }
        return result;
    }

    size_t writes = 0;
    size_t chunks = 0;
};

// Two devices may point to the same source. Change a tracked field, an
// independent counter and a child with serialization hooks between reads.
class live_value : public tracker_element_string {
public:
    using tracker_element_string::tracker_element_string;
    void pre_serialize() override { set(std::to_string(++reads)); }
    unsigned reads = 0;
};

class test_source : public tracker_element_map {
public:
    void pre_serialize() override {
        ++reads;
        if (reads == 3) {
            name->set("other\n");
            count->set(42);
        }
    }
    void post_serialize() override { ++releases; }
    std::shared_ptr<tracker_element_string> name;
    std::shared_ptr<tracker_element_atomic_uint64> count;
    unsigned reads = 0, releases = 0;
};

void seenby(entry_tracker& tracker) {
    auto id = tracker.register_field("kismet.common.seenby.source", std::make_shared<tracker_element_alias>(), "");
    auto src = std::make_shared<test_source>();
    auto add = [&](const std::string& name, auto field) {
        field->set_id(tracker.register_field(name, field, ""));
        src->insert(field);
        return field;
    };
    src->name = add("name", std::make_shared<tracker_element_string>("first"));
    add("stable", std::make_shared<tracker_element_string>("quoted\""));
    src->count = add("count", std::make_shared<tracker_element_atomic_uint64>());
    src->count->set(1);
    add("live", std::make_shared<live_value>());
    auto rows = std::make_shared<tracker_element_vector>();
    for (int i = 0; i < 3; ++i)
        rows->push_back(std::make_shared<tracker_element_alias>(id, src));
    check(encode(rows) == R"([{"name": "first","stable": "quoted\"","count": 1,"live": "1"},)"
            R"({"name": "first","stable": "quoted\"","count": 1,"live": "2"},)"
            R"({"name": "other\n","stable": "quoted\"","count": 42,"live": "3"}])",
            "source fields, counters and hooks stay live");
    check(src->reads == 3 && src->releases == 3, "each source alias takes and releases its lock");

    auto names = std::make_shared<tracker_element_serializer::rename_map>();
    auto rename = std::make_shared<tracker_element_summary>();
    rename->rename = "renamed";
    (*names)[src->name] = rename;
    check(encode(rows, names) == R"([{"renamed": "other\n","stable": "quoted\"","count": 42,"live": "4"},)"
            R"({"renamed": "other\n","stable": "quoted\"","count": 42,"live": "5"},)"
            R"({"renamed": "other\n","stable": "quoted\"","count": 42,"live": "6"}])",
            "source field rename on every row");
}

// Like an RRD, update the history under its own serialization scope. The
// fourth read happens after both the source and its child have been cached.
class live_history : public tracker_element_map {
public:
    explicit live_history(uint16_t id) : tracker_element_map(id) { }
    void pre_serialize() override {
        ++reads;
        if (reads == 4)
            values->get()[1] = 4.5;
        if (reads == 5)
            erase(values);
        if (reads == 6)
            insert(values);
    }
    void post_serialize() override { ++releases; }
    std::shared_ptr<tracker_element_vector_double> values;
    unsigned reads = 0, releases = 0;
};

void source_histories(entry_tracker& tracker) {
    auto alias = tracker.get_field_id("kismet.common.seenby.source");
    auto history = tracker.register_field("history", std::make_shared<tracker_element_map>(), "");
    auto series = tracker.register_field("series", std::make_shared<tracker_element_vector_double>(), "");
    auto counter = tracker.register_field("counter", std::make_shared<tracker_element_uint32>(), "");
    auto label = tracker.register_field("label", std::make_shared<tracker_element_string>(), "");
    auto rows = std::make_shared<tracker_element_vector>();
    std::vector<std::shared_ptr<live_history>> histories;
    // Also exercise falling back after the per-response record limit.
    for (unsigned i = 0; i < 36; ++i) {
        auto src = std::make_shared<tracker_element_map>();
        auto h = std::make_shared<live_history>(history);
        h->values = std::make_shared<tracker_element_vector_double>(series);
        h->values->set({double(i), 1.25});
        h->insert(h->values);
        h->insert(std::make_shared<tracker_element_uint32>(counter, i));
        src->insert(std::make_shared<tracker_element_string>(label, std::string(i == 0 ? 513 : 12, 'z')));
        src->insert(h);
        histories.push_back(h);
        for (int n = 0; n < 6; ++n)
            rows->push_back(std::make_shared<tracker_element_alias>(alias, src));
    }
    auto actual = encode(rows);
    for (auto& h : histories) {
        check(h->reads == 6 && h->releases == 6, "every nested history hook runs");
        h->reads = 0;
        h->erase(h->values);
        h->values->get()[1] = 1.25;
        // Restore the original insertion order for the reference walk.
        auto count = h->get_sub(counter);
        h->erase(count);
        h->insert(h->values);
        h->insert(count);
    }
    // Caller-supplied key transforms take the ordinary recursive path.
    std::ostringstream reference;
    json_adapter::pack(reference, rows, nullptr, false, 0, [](const std::string& s) { return s; });
    check(actual == reference.str(), "live series, layout changes and capacity fallback match uncached output");
}

// Filter maps are ordered maps, a different container from the hashed mac map, and every
// type dispatch (serializers, path walks, counts, summaries) must treat them as themselves
void mac_filters(entry_tracker& tracker) {
    auto value_id = tracker.register_field("test.macfilter.value", std::make_shared<tracker_element_uint8>(), "");
    auto map_id = tracker.register_field("test.macfilter.map", std::make_shared<tracker_element_macfilter_map>(), "");
    auto hashed_id = tracker.register_field("test.macmap.map", std::make_shared<tracker_element_mac_map>(), "");

    auto filters = std::make_shared<tracker_element_macfilter_map>(map_id);
    auto hashed = std::make_shared<tracker_element_mac_map>(hashed_id);
    check(filters->get_type() == tracker_type::tracker_macfilter_map, "filter map type");
    check(hashed->get_type() == tracker_type::tracker_mac_map, "hashed mac map type");
    check(filters->get_type_as_string() == "mapfilter[macaddr, x]", "filter map type name");

    // Enough entries that the tree has interior nodes, inserted out of order
    for (unsigned int i = 0; i < 8; ++i) {
        auto v = std::make_shared<tracker_element_uint8>(value_id);
        v->set(i % 2);
        filters->insert(mac_addr(fmt::format("02:00:00:00:00:{:02X}", 8 - i)), v);
        hashed->insert(mac_addr(fmt::format("02:00:00:00:00:{:02X}", 8 - i)), v);
    }
    filters->insert(mac_addr("06:00:00:00:00:00/FF:FF:FF:00:00:00"), std::make_shared<tracker_element_uint8>(value_id, 1));

    const std::string body = R"({"02:00:00:00:00:01": 1,"02:00:00:00:00:02": 0,"02:00:00:00:00:03": 1,)"
        R"("02:00:00:00:00:04": 0,"02:00:00:00:00:05": 1,"02:00:00:00:00:06": 0,"02:00:00:00:00:07": 1,)"
        R"("02:00:00:00:00:08": 0,"06:00:00:00:00:00": 1})";
    check(encode(filters) == body, "filter map json");

    auto by_phy = std::make_shared<tracker_element_string_map>();
    by_phy->insert("IEEE802.11", filters);
    auto phy_json = std::string(R"({"IEEE802.11": )") + body + "}";
    check(encode(by_phy) == phy_json, "filter map in a phy map");

    std::ostringstream iterative, ek, pretty;
    it_json_adapter::serializer().serialize(by_phy, iterative);
    ek_json_adapter::serializer().serialize(by_phy, ek);
    pretty_json_adapter::serializer().serialize(by_phy, pretty);
    check(iterative.str() == phy_json + "\n", "filter map iterative json");
    check(ek.str() == phy_json + "\n", "filter map ELK json");
    // Pretty output only adds line breaks and indents; no key or value here has a space
    auto squash = [](std::string s) {
        s.erase(std::remove_if(s.begin(), s.end(), [](char c) { return c == '\r' || c == '\n' || c == ' '; }), s.end());
        return s;
    };
    check(squash(pretty.str()) == squash(phy_json), "filter map pretty json");

    filters->set_as_key_vector(true);
    check(encode(filters) == R"(["02:00:00:00:00:01","02:00:00:00:00:02","02:00:00:00:00:03","02:00:00:00:00:04",)"
            R"("02:00:00:00:00:05","02:00:00:00:00:06","02:00:00:00:00:07","02:00:00:00:00:08","06:00:00:00:00:00"])",
            "filter map key vector");
    filters->set_as_key_vector(false);
    filters->set_as_vector(true);
    check(encode(filters) == "[1,0,1,0,1,0,1,0,1]", "filter map value vector");
    filters->set_as_vector(false);

    check(tracker_path_walk::is_container(filters.get()), "filter map is a container");
    unsigned int walked = 0;
    auto count_values = [&](const shared_tracker_element& e) {
        if (e != nullptr && e->get_id() == value_id)
            ++walked;
        return false;
    };
    tracker_path_walk::each(filters.get(), count_values);
    check(walked == 9, "path walk over a filter map");
    walked = 0;
    tracker_path_walk::each(hashed.get(), count_values);
    check(walked == 8, "path walk over a mac map");

    auto records_id = tracker.register_field("test.macfilter.records", std::make_shared<tracker_element_macfilter_map>(), "");
    auto records = std::make_shared<tracker_element_macfilter_map>(records_id);
    for (unsigned int i = 1; i <= 3; ++i) {
        auto r = std::make_shared<tracker_element_map>();
        r->insert(std::make_shared<tracker_element_uint8>(value_id, i));
        records->insert(mac_addr(fmt::format("02:00:00:00:01:{:02X}", i)), r);
    }
    auto holder = std::make_shared<tracker_element_map>();
    holder->insert(filters);
    holder->insert(records);
    auto values = get_tracker_element_multi_path(std::vector<int>{records_id, value_id}, holder);
    check(values.size() == 3, "multi path through a filter map");

    auto count = std::make_shared<tracker_element_summary>("test.macfilter.map");
    count->as_count = true;
    auto counted = std::static_pointer_cast<tracker_element_mapvec>(summarize_tracker_element(holder, {count}, nullptr));
    check(counted->size() == 1 && get_tracker_value<uint32_t>(*counted->begin()) == 9, "filter map count");

    auto summarized = summarize_tracker_element(shared_tracker_element(filters), {}, nullptr);
    check(summarized != nullptr && summarized->get_type() == tracker_type::tracker_macfilter_map &&
            std::static_pointer_cast<tracker_element_macfilter_map>(summarized)->size() == 9, "filter map summary");
}

void output() {
    auto values = std::make_shared<tracker_element_vector_double>();
    std::ostringstream padded;
    padded.width(3);
    json_adapter::pack(padded, values);
    check(padded.str() == "   []" && padded.width() == 0, "first insertion consumes the stream width");

    for (double i : {0., -0., 1., -12., 1.25, 1e19, std::numeric_limits<double>::infinity(),
                std::numeric_limits<double>::quiet_NaN()})
        values->push_back(i);
    check(encode(values) == "[0,0,1,-12,1.250000,10000000000000000000.000000,0,0]", "numeric formats");
    auto edges = std::make_shared<tracker_element_vector_double>();
    for (double i : {-9.2e18, 9.2e18, -1.e-8, std::numeric_limits<double>::max()})
        edges->push_back(i);
    // The pretty path formats each number independently.
    auto pretty = encode(edges, nullptr, true);
    pretty.erase(std::remove_if(pretty.begin(), pretty.end(), [](char c) { return c == '\r' || c == '\n'; }), pretty.end());
    check(encode(edges) == pretty, "compact and pretty number formatting agree");
    for (int i = 0; i < 16000; ++i)
        values->push_back(i);
    auto rows = std::make_shared<tracker_element_vector>();
    rows->push_back(values);
    rows->push_back(std::make_shared<tracker_element_string>(std::string(50000, 'z')));
    rows->push_back(values);
    auto expected = encode(rows);

    counting_chain chain;
    std::ostream os(&chain);
    json_adapter::serializer serializer;
    serializer.serialize(rows, os);
    auto result = chain.drain();
    check(result == expected, "complete output across chunk boundaries and final partial write");
    std::printf("%zu bytes in %zu chain writes and %zu HTTP chunks\n", result.size(), chain.writes, chain.chunks);
    check(chain.writes < 100, "batch small chain writes");
    check(chain.chunks <= 5, "large responses reach the HTTP writer in large chunks");

    // A short reply should still use the original chunk size. If the caller
    // has already started a response, the first chunk can be in use when
    // the producer switches sizes. Its bytes and address must remain valid.
    counting_chain prefixed;
    std::ostream other(&prefixed);
    serializer.serialize(std::make_shared<tracker_element_string>(std::string(5000, 'a')), other);
    char *first;
    auto first_size = prefixed.get(&first);
    check(first_size == 4096, "short reply uses default chunks");
    serializer.serialize(rows, other);
    char *current;
    check(prefixed.get(&current) == first_size && first == current, "outstanding read remains valid");
    check(prefixed.drain() == "\"" + std::string(5000, 'a') + "\"" + expected, "exact bytes across a change of chunk size");

    future_chainbuf custom(8192);
    std::ostream sized(&custom);
    serializer.serialize(rows, sized);
    check(custom.get(&current) == 8192, "preserve a custom chunk size");

    chain.cancel();
    os.exceptions(std::ios::badbit);
    try {
        serializer.serialize(rows, os);
        check(false, "cancelled chain must throw");
    } catch (const future_chainbuf::cancelled_error&) {
        check(os.bad(), "cancellation sets badbit");
    }
    os.exceptions(std::ios::goodbit);
    os.clear();
    serializer.serialize(std::make_shared<tracker_element_string>("short"), os);
    check(os.bad(), "final write failure without exceptions");
}

}

int main() {
    global_registry registry;
    Globalreg::globalreg = &registry;
    auto tracker = entry_tracker::create_entrytracker();
    keys(*tracker);
    registration(*tracker);
    seenby(*tracker);
    source_histories(*tracker);
    mac_filters(*tracker);
    output();
    registry.shutdown_deferred();
    registry.delete_lifetime_globals();
    registry.remove_global(entry_tracker::global_name());
    return failures ? 1 : 0;
}
