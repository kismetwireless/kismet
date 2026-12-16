/* Tests for the source-definition overrides set by the update_definition route, and clearing
 * them again (T-407): what a cleared key reverts to, for local and remote sources.
 *
 *   make test/datasource_def_override/override_test && test/datasource_def_override/override_test
 */

#include "config.h"

#include <cstdio>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "datasource_def_override.h"

using namespace datasource_def_override;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// A local source re-opens with the definition written from its options, overrides folded in
static void reopen(opt_map& opts, const override_map& ov) {
    fold(opts, ov);
}

static void test_set_fold_clear_one() {
    opt_map opts{{"mask", "0x2"}, {"foo", "1"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    CHECK(opts.at("mask") == "0x1");
    CHECK((keys(ov) == std::vector<std::string>{"mask"}));

    reopen(opts, ov);
    CHECK((opts == opt_map{{"foo", "1"}, {"mask", "0x1"}}));

    auto c = clear(ov, opts, "mask");
    CHECK(c.has_value());
    if (c.has_value()) {
        CHECK(c->key == "mask");
        CHECK(c->restored == std::optional<std::string>("0x2"));
        CHECK(c->previous == std::optional<std::string>("0x1"));
    }
    CHECK(ov.empty());
    CHECK((opts == opt_map{{"foo", "1"}, {"mask", "0x2"}}));

    reopen(opts, ov);
    CHECK((opts == opt_map{{"foo", "1"}, {"mask", "0x2"}}));
}

// Cleared before the source re-opened
static void test_clear_before_reopen() {
    opt_map opts{{"mask", "0x2"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    CHECK((opts == opt_map{{"mask", "0x1"}}));
    auto c = clear(ov, opts, "mask");
    CHECK(c.has_value() && c->restored == std::optional<std::string>("0x2"));
    CHECK((opts == opt_map{{"mask", "0x2"}}));
}

static void test_absent_key() {
    opt_map opts{{"foo", "1"}};
    override_map ov;

    set(ov, opts, "debug", "true");
    reopen(opts, ov);
    CHECK((opts == opt_map{{"debug", "true"}, {"foo", "1"}}));

    auto c = clear(ov, opts, "debug");
    CHECK(c.has_value() && !c->restored.has_value());
    CHECK(c.has_value() && c->previous == std::optional<std::string>("true"));
    CHECK((opts == opt_map{{"foo", "1"}}));
}

static void test_unique_keys() {
    CHECK((unique_keys({"mask", "f3", "mask", "mask"}) == std::vector<std::string>{"f3", "mask"}));
    CHECK(unique_keys({}).empty());
}

static void test_second_override_keeps_first_base() {
    opt_map opts{{"mask", "0x2"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    reopen(opts, ov);
    set(ov, opts, "mask", "0x4");
    reopen(opts, ov);
    CHECK(opts.at("mask") == "0x4");

    auto c = clear(ov, opts, "mask");
    CHECK(c.has_value() && c->restored == std::optional<std::string>("0x2"));
    CHECK(opts.at("mask") == "0x2");
}

// Nothing to clear is a no-op, not an error, and leaves the options alone
static void test_clear_not_overridden() {
    opt_map opts{{"mask", "0x2"}};
    override_map ov;

    CHECK(!clear(ov, opts, "mask").has_value());
    CHECK(!clear(ov, opts, "debug").has_value());
    CHECK(clear_all(ov, opts).empty());
    CHECK((opts == opt_map{{"mask", "0x2"}}));

    set(ov, opts, "f3", "x");
    CHECK(!clear(ov, opts, "mask").has_value());
    CHECK(ov.size() == 1);

    // Twice in a row: the second is a no-op
    CHECK(clear(ov, opts, "f3").has_value());
    CHECK(!clear(ov, opts, "f3").has_value());
}

static void test_clear_all() {
    opt_map opts{{"mask", "0x2"}, {"foo", "1"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    set(ov, opts, "debug", "true");
    reopen(opts, ov);
    CHECK((keys(ov) == std::vector<std::string>{"debug", "mask"}));

    auto all = clear_all(ov, opts);
    CHECK(all.size() == 2);
    if (all.size() == 2) {
        CHECK(all[0].key == "debug" && !all[0].restored.has_value());
        CHECK(all[1].key == "mask" && all[1].restored == std::optional<std::string>("0x2"));
    }
    CHECK(ov.empty());
    CHECK(keys(ov).empty());
    CHECK((opts == opt_map{{"foo", "1"}, {"mask", "0x2"}}));
}

// A remote helper sends its own definition on every connect: that is the base, not the
// value from when the override was set
static void test_remote_refresh() {
    opt_map opts{{"mask", "0x2"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    set(ov, opts, "debug", "true");

    // Reconnect with a changed helper definition
    opt_map incoming{{"mask", "0x3"}, {"debug", "false"}};
    refresh_bases(ov, incoming);
    fold(incoming, ov);
    opts = incoming;
    CHECK((opts == opt_map{{"debug", "true"}, {"mask", "0x1"}}));

    auto c = clear(ov, opts, "mask");
    CHECK(c.has_value() && c->restored == std::optional<std::string>("0x3"));
    CHECK(opts.at("mask") == "0x3");

    // And one without the key at all
    opt_map again;
    refresh_bases(ov, again);
    fold(again, ov);
    opts = again;
    c = clear(ov, opts, "debug");
    CHECK(c.has_value() && !c->restored.has_value());
    CHECK(opts.empty());

    // Refreshing never adds an override
    refresh_bases(ov, opt_map{{"mask", "0x9"}});
    CHECK(ov.empty());
}

// Clear first, then set, as the route applies a request carrying both
static void test_clear_then_set() {
    opt_map opts{{"mask", "0x2"}};
    override_map ov;

    set(ov, opts, "mask", "0x1");
    reopen(opts, ov);

    clear_all(ov, opts);
    set(ov, opts, "mask", "0x4");
    reopen(opts, ov);
    CHECK(opts.at("mask") == "0x4");

    auto c = clear(ov, opts, "mask");
    CHECK(c.has_value() && c->restored == std::optional<std::string>("0x2"));
}

static void test_valid_clear_key() {
    CHECK(valid_clear_key("mask"));
    CHECK(valid_clear_key(std::string(clear_key_max_len, 'a')));
    CHECK(!valid_clear_key(std::string(clear_key_max_len + 1, 'a')));
    CHECK(!valid_clear_key(""));
}

int main() {
    test_set_fold_clear_one();
    test_clear_before_reopen();
    test_absent_key();
    test_second_override_keeps_first_base();
    test_clear_not_overridden();
    test_clear_all();
    test_remote_refresh();
    test_clear_then_set();
    test_valid_clear_key();
    test_unique_keys();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("datasource_def_override: all tests passed\n");
    return 0;
}
