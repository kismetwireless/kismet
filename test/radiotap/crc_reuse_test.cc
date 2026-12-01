// tools/unit.sh <tree> test/radiotap/crc_reuse_test.cc packet.cc packetchain.cc kis_dlt_radiotap.cc crc32.cc --flavor asan
#include <cstdio>
#include "kis_dlt_radiotap.h"
#include "crc32.h"

struct test_chain : packet_chain {
    using packet_chain::pc_chains;
    using packet_chain::set_frame_hash;
};

struct test_radiotap : kis_dlt_radiotap {
    using kis_dlt_radiotap::validate_fcs;
};

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "failed at line %d: %s\n", __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main() {
    auto p = std::make_shared<kis_packet>();
    p->set_data(std::string("123456789"));
    constexpr uint32_t known = 0xcbf43926;
    uint32_t fcs = known;
    using access = packet_chain::postcap_bytes;
    test_chain::pc_chains chain;
    packet_chain::pc_link validate{};
    validate.frame_access = access::preserves_radiotap;
    validate.auxdata = &fcs;
    validate.callback = [](void *arg, const std::shared_ptr<kis_packet>& packet) {
        test_radiotap::validate_fcs(*packet, packet->data, *static_cast<uint32_t *>(arg));
        return 1;
    };
    chain.postcap.push_back(validate);
    chain.update_postcap_access();

    for (auto trailer : {known, 0x2639f4cbu, 1u}) {
        p->crc_ok = false;
        fcs = trailer;
        chain.run_postcap(p);
        CHECK(p->crc_ok && p->checksum_valid == (trailer != 1u));
        CHECK(p->hash == known && p->hash_frame.data() == p->data.data());
        test_chain::set_frame_hash(*p, p->data);
        CHECK(p->hash == known);
    }
    fcs = 0;
    p->crc_ok = false;
    chain.run_postcap(p);
    CHECK(!p->crc_ok && p->hash_frame.empty());
    fcs = known;
    p->crc_ok = true;
    p->checksum_valid = false;
    chain.run_postcap(p);
    CHECK(p->crc_ok && !p->checksum_valid && p->hash_frame.empty());

    packet_chain::pc_link rewrite{};  // Existing registrations default to may_change.
    rewrite.callback = [](void *, const std::shared_ptr<kis_packet>& packet) {
        packet->raw_data[0] = 'x';
        return 1;
    };
    auto old = chain;
    chain.postcap.push_back(rewrite);
    chain.update_postcap_access();
    p->crc_ok = false;
    chain.run_postcap(p);
    CHECK(p->checksum_valid && p->hash_frame.empty() && old.preserves_radiotap);
    test_chain::set_frame_hash(*p, p->data);
    CHECK(p->hash == crc32_fast(p->data.data(), p->data.size()) && p->hash != known);

    p->raw_data[0] = '1';
    p->crc_ok = false;
    old.run_postcap(p);
    auto shorter = p->data.substr(0, 8);
    test_chain::set_frame_hash(*p, shorter);
    CHECK(p->hash == crc32_fast(shorter.data(), shorter.size()));
    p->crc_ok = false;
    old.run_postcap(p);
    const std::string other = "abcdefghi";
    test_chain::set_frame_hash(*p, other);
    CHECK(p->hash == crc32_fast(other.data(), other.size()));

    p->set_data(std::string("\x9d\x0a\xd9\x6d", 4));
    p->crc_ok = false;
    fcs = 1;
    old.run_postcap(p);
    CHECK(p->crc_ok && !p->checksum_valid && p->hash == 0 && p->hash_frame.data() == p->data.data());
    p->reset();
    CHECK(p->hash == 0 && p->hash_frame.empty());
    std::puts("radiotap FCS, snapshot invalidation, frame span and packet reuse passed");
}
