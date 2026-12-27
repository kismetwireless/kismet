/* uuid::from_string: exactly 8-4-4-4-12 hex digits, either case; anything else (trailing
 * bytes, short or long text, bad digits, signs, 0x prefixes, misplaced hyphens) is an error
 * with every field zero.  Built with -ftrivial-auto-var-init=pattern, a parse that reads
 * uninitialized bytes into a field fails the zero check.
 *
 *   tools/unit.sh <tree> test/uuid/uuid_test.cc uuid.cc --set util --cflags -ftrivial-auto-var-init=pattern
 */

#include "config.h"

#include <cstdio>
#include <string>

#include "uuid.h"

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (!ok) {
        fprintf(stderr, "FAIL %s\n", what.c_str());
        failures++;
    }
}

bool all_zero(const uuid& u) {
    return u.time_low == 0 && u.time_mid == 0 && u.time_hi == 0 && u.clock_seq == 0 && u.node == 0;
}

const std::string good{"01234567-89AB-CDEF-0123-456789ABCDEF"};

void valid() {
    const uuid u{good};
    check(!u.error, "valid: no error");
    check(u.time_low == 0x01234567 && u.time_mid == 0x89AB && u.time_hi == 0xCDEF && u.clock_seq == 0x0123,
            "valid: fields");
    // The first node byte is the low byte
    check(u.node == 0xEFCDAB896745ULL, "valid: node byte order");
    check(u.uuid_to_string() == good, "valid: round trip");

    const uuid lower{"01234567-89ab-cdef-0123-456789abcdef"};
    check(!lower.error && lower == u && lower.uuid_to_string() == good, "valid: lower case");

    const uuid mixed{"01234567-89aB-CdEf-0123-456789AbCdEf"};
    check(!mixed.error && mixed == u, "valid: mixed case");

    const uuid zero{"00000000-0000-0000-0000-000000000000"};
    check(!zero.error && all_zero(zero), "valid: all zero");

    const uuid ones{"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"};
    check(!ones.error && ones.time_low == 0xFFFFFFFF && ones.node == 0xFFFFFFFFFFFFULL, "valid: all ones");

    // Generated ones parse back
    uuid gen;
    gen.generate_random_uuid();
    const uuid back{gen.uuid_to_string()};
    check(!back.error && back == gen && back.hash == gen.hash, "valid: generated round trip");

    // Equal text, equal hash
    check(uuid{good}.hash == u.hash, "valid: stable hash");
}

void invalid() {
    for (const auto& bad : {
            std::string{""},
            std::string{"0123"},
            std::string{"kq7"},
            good.substr(0, 35),
            good + "0",
            good + " ",
            good + "\n",
            good + "-",
            good + std::string{"\0kq7", 4},
            std::string{"{"} + good + "}",
            std::string{" "} + good.substr(1),
            std::string{"1-2-3-4-5"},
            std::string{"1-1-1-1-010203040506"},
            std::string{"0x234567-89AB-CDEF-0123-456789ABCDEF"},
            std::string{"+1234567-89AB-CDEF-0123-456789ABCDEF"},
            std::string{"-1234567-89AB-CDEF-0123-456789ABCDEF"},
            std::string{"0123456g-89AB-CDEF-0123-456789ABCDEF"},
            std::string{"01234567-89AB-CDEF-0123-456789ABCDEG"},
            std::string{"01234567+89AB-CDEF-0123-456789ABCDEF"},
            std::string{"012345678-9AB-CDEF-0123-456789ABCDEF"},
            std::string{"01234567-89ABC-DEF-0123-456789ABCDEF"},
            std::string{"01234567-89AB-CDEF-01234-56789ABCDEF"},
            std::string{"0123456789ABCDEF0123456789ABCDEF----"},
            std::string{"01234567-89AB-CDEF-0123-456789ABCD\xc3\xa9"},
            std::string{"01234567-89AB-CDEF-0123\x00" "456789ABCDEF", 36},
            std::string(4000, 'A')}) {
        const auto label = "invalid '" + bad.substr(0, 40) + "' (" + std::to_string(bad.size()) + ")";

        const uuid u{bad};
        check(u.error, label + ": error");
        check(all_zero(u), label + ": fields zero");

        // A uuid that held a value keeps nothing of it
        uuid reused{good};
        reused.from_string(bad);
        check(reused.error && all_zero(reused), label + ": reused, fields zero");
    }

    // A failed parse after a good one, then a good one again
    uuid u{good};
    u.from_string("kq7");
    u.from_string(good);
    check(!u.error && u.uuid_to_string() == good, "good after bad");
}

}

int main() {
    valid();
    invalid();

    if (failures != 0) {
        fprintf(stderr, "uuid_test: %d failures\n", failures);
        return 1;
    }

    printf("uuid_test: PASS\n");
    return 0;
}
