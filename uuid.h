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

#ifndef __UUID_H__
#define __UUID_H__

#include "config.h"

#include <array>
#include <compare>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sstream>
#include <thread>
#include <tuple>
#include <sys/time.h>
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

#include "util.h"
#include "fmt.h"
#include "wire_order.h"

// UUID Generation
// From e2fstools, Theodore Ts'o

/* Assume that the gettimeofday() has microsecond granularity */
#define MAX_ADJUSTMENT 10

class uuid {
public:
    uuid() {
        time_low = 0;
        time_mid = 0;
        time_hi = 0;
        clock_seq = 0;
        node = 0;
        hash = 0;

        error = 1;
    }

    uuid(const uuid& u) {
        time_low = u.time_low;
        time_mid = u.time_mid;
        time_hi = u.time_hi;
        clock_seq = u.clock_seq;
        node = u.node;
        error = u.error;
        hash = u.hash;
    }

    uuid(uuid&& o) noexcept :
        time_low{o.time_low},
        time_mid{o.time_mid},
        time_hi{o.time_hi},
        clock_seq{o.clock_seq},
        node{o.node},
        hash{o.hash},
        error{o.error} { }

    uuid(const std::string& in) {
        from_string(in);
    }

    uuid(uint8_t *in_node) {
        generate_time_uuid(in_node);
    }

    // Exactly 8-4-4-4-12 hex digits; anything else, trailing bytes included, is an error with
    // every field zero
    void from_string(const std::string& in) {
        time_low = 0;
        time_mid = 0;
        time_hi = 0;
        clock_seq = 0;
        node = 0;
        error = 1;

        if (const auto f = parse_fields(in)) {
            time_low = static_cast<uint32_t>((*f)[0]);
            time_mid = static_cast<uint16_t>((*f)[1]);
            time_hi = static_cast<uint16_t>((*f)[2]);
            clock_seq = static_cast<uint16_t>((*f)[3]);

            // The first node byte is the low byte of node
            for (unsigned int i = 0; i < 6; i++)
                node |= (((*f)[4] >> (8 * (5 - i))) & 0xFF) << (8 * i);

            error = 0;
        }

        hash = gen_hash();
    }

    void generate_random_time_uuid() {
        uint32_t clock_mid;

        time_low = 0;
        time_mid = 0;
        time_hi = 0;
        clock_seq = 0;
        node = 0;

        get_clock(&clock_mid, &time_low, &clock_seq);

        clock_seq |= 0x8000;
        time_mid = (uint16_t) clock_mid;
        time_hi = ((clock_mid >> 16) & 0x0FFF) | 0x1000;
        uint8_t node_b[8] = {0};
        get_random_bytes(node_b, 6);
        // RFC 4122 4.5: set the multicast bit (LSB of the first printed node octet, the low byte
        // of node) so a random node never matches a real interface MAC
        node_b[0] |= 0x01;
        node = kismet::load_le<uint64_t>(node_b);
        error = 0;
        hash = gen_hash();
    }

    // RFC 4122 v4, fully random; carries no time or host information
    void generate_random_uuid() {
        uint8_t b[16] = {0};
        get_random_bytes(b, sizeof(b));

        time_low = kismet::load_be<uint32_t>(b);
        time_mid = kismet::load_be<uint16_t>(b + 4);
        time_hi = (kismet::load_be<uint16_t>(b + 6) & 0x0FFF) | 0x4000;
        clock_seq = (kismet::load_be<uint16_t>(b + 8) & 0x3FFF) | 0x8000;

        uint8_t node_b[8] = {0};
        memcpy(node_b, b + 10, 6);
        node = kismet::load_le<uint64_t>(node_b);
        error = 0;
        hash = gen_hash();
    }

    void generate_time_uuid(uint8_t *in_node) {
        uint32_t clock_mid;

        time_low = 0;
        time_mid = 0;
        time_hi = 0;
        clock_seq = 0;
        node = 0;

        get_clock(&clock_mid, &time_low, &clock_seq);

        clock_seq |= 0x8000;
        time_mid = (uint16_t) clock_mid;
        time_hi = ((clock_mid >> 16) & 0x0FFF) | 0x1000;
        uint8_t node_b[8] = {0};
        memcpy(node_b, in_node, 6);
        node = kismet::load_le<uint64_t>(node_b);
        error = 0;
        hash = gen_hash();
    }

    std::string as_string() const {
        return uuid_to_string();
    }

    std::string uuid_to_string() const {
        return fmt::format("{:08X}-{:04X}-{:04X}-{:04X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                time_low, time_mid, time_hi, clock_seq, 
                (uint8_t) (node), (uint8_t) (node >> 8), (uint8_t) (node >> 16),
                (uint8_t) (node >> 24), (uint8_t) (node >> 32),
                (uint8_t) (node >> 40));
    }

    // Stub compares - this cannot hold the full hash and should only be used to compare to 0
    inline bool operator== (const unsigned int op) const {
        if (op != 0)
            throw std::runtime_error("attempt to compare uuid to non-zero unsigned int");

        return (unsigned int) hash == op;
    }

    inline bool operator== (const int op) const {
        if (op != 0)
            throw std::runtime_error("attempt to compare uuid to non-zero int");

        return (int) hash == op;
    }

    inline bool operator== (const void *op) const {
        if (op == nullptr && hash == 0)
            return true;

        return false;
    }

    bool operator==(const uuid& op) const {
        return time_low == op.time_low && time_mid == op.time_mid && time_hi == op.time_hi &&
            clock_seq == op.clock_seq && node == op.node;
    }

    std::strong_ordering operator<=>(const uuid& op) const {
        return std::tie(time_low, time_mid, time_hi, clock_seq, node) <=>
            std::tie(op.time_low, op.time_mid, op.time_hi, op.clock_seq, op.node);
    }

    uuid& operator= (const uuid& op) {
        time_low = op.time_low;
        time_mid = op.time_mid;
        time_hi = op.time_hi;
        clock_seq = op.clock_seq;
        node = op.node;
        hash = op.hash;

        error = op.error;
        return *this;
    }

    uint32_t time_low;
    uint16_t time_mid;
    uint16_t time_hi;
    uint16_t clock_seq;
    uint64_t node;

    std::size_t hash;

    uint8_t error;

protected:
    std::size_t gen_hash() {
        return std::hash<std::string>{}(as_string());
    }

    static constexpr int hex_value(char c) {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }

    // The five hex fields of an 8-4-4-4-12 UUID, or nullopt
    static constexpr std::optional<std::array<uint64_t, 5>> parse_fields(std::string_view in) {
        constexpr size_t text_len = 36;

        if (in.size() != text_len)
            return std::nullopt;

        std::array<uint64_t, 5> fields{};
        size_t field = 0;

        for (size_t i = 0; i < text_len; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (in[i] != '-')
                    return std::nullopt;
                field++;
                continue;
            }

            const auto v = hex_value(in[i]);

            if (v < 0)
                return std::nullopt;

            fields[field] = (fields[field] << 4) | static_cast<uint64_t>(v);
        }

        return fields;
    }

    // Unbuffered: stdio would pull a whole buffer from the device for a few bytes
    static bool read_urandom(void *buf, size_t nbytes) {
        int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return false;

        unsigned char *cp = static_cast<unsigned char *>(buf);
        size_t got = 0;

        while (got < nbytes) {
            auto r = ::read(fd, cp + got, nbytes - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            got += static_cast<size_t>(r);
        }

        ::close(fd);
        return got == nbytes;
    }

    static void get_random_bytes(void *buf, int nbytes) {
        int i, r;
        unsigned char *cp = (unsigned char *) buf;

        FILE *random;

        if (nbytes <= 0)
            return;

        // getentropy takes at most 256 bytes a call
        if (nbytes <= 256 && getentropy(buf, nbytes) == 0)
            return;

        if (read_urandom(buf, nbytes))
            return;

        if ((random = fopen("/dev/random", "rb")) != NULL) {
            r = fread(buf, nbytes, 1, random);
            fclose(random);

            if (r >= 1)
                return;
        }

        // If we didn't get enough random data or couldn't open our random files
        // use a crappy rand(); this is NOT crypto sensitive

        for (cp = (unsigned char *) buf, i = 0; i < nbytes; i++)
            *cp++ ^= (rand() >> 7) & 0xFF;

        return;
    }

    // Clock state is shared by every thread; the random clock sequence is read once, outside the lock
    int get_clock(uint32_t *in_clock_high, uint32_t *in_clock_low,
            uint16_t *in_clock_seq) {
        static std::mutex clock_mutex;
        static uint16_t last_clock_seq = []() {
            uint16_t seq = 0;
            get_random_bytes(&seq, sizeof(seq));
            return static_cast<uint16_t>(seq & 0x3FFF);
        }();
        static int adjustment = 0;
        static struct timeval last = {0, 0};
        struct timeval tv;
        unsigned long long clock_reg;

        std::unique_lock<std::mutex> lock(clock_mutex);

try_again:
        gettimeofday(&tv, 0);
        if ((last.tv_sec == 0) && (last.tv_usec == 0)) {
            last = tv;
            last.tv_sec--;
        }
        if ((tv.tv_sec < last.tv_sec) ||
                ((tv.tv_sec == last.tv_sec) &&
                 (tv.tv_usec < last.tv_usec))) {
            last_clock_seq = (last_clock_seq+1) & 0x3FFF;
            adjustment = 0;
            last = tv;
        } else if ((tv.tv_sec == last.tv_sec) &&
                (tv.tv_usec == last.tv_usec)) {
            // Ticks 0-9 of this microsecond are used up (tick 10 is the next microsecond's 0);
            // let other threads in while it passes
            if (adjustment >= MAX_ADJUSTMENT - 1) {
                lock.unlock();
                std::this_thread::yield();
                lock.lock();
                goto try_again;
            }
            adjustment++;
        } else {
            adjustment = 0;
            last = tv;
        }

        clock_reg = tv.tv_usec * 10 + adjustment;
        clock_reg += ((unsigned long long) tv.tv_sec) * 10000000;
        clock_reg += (((unsigned long long) 0x01B21DD2) << 32) + 0x13814000;

        *in_clock_high = clock_reg >> 32;
        *in_clock_low = (uint32_t) clock_reg;
        *in_clock_seq = last_clock_seq;
        return 0;
    }

    friend std::ostream& operator<<(std::ostream& os, const uuid& u);
    friend std::istream& operator>>(std::istream &is, uuid& u);
};

std::ostream& operator<<(std::ostream& os, const uuid& u);
std::istream& operator>>(std::istream &is, uuid& u);

template <>struct fmt::formatter<uuid> : fmt::ostream_formatter {};

namespace std {
    // From the fields, so uuids which compare equal always hash equal
    template<> struct hash<uuid> {
        std::size_t operator()(uuid const& u) const noexcept {
            const uint64_t a = ((uint64_t) u.time_low << 32) | ((uint64_t) u.time_mid << 16) | u.time_hi;
            const uint64_t b = ((uint64_t) u.clock_seq << 48) | u.node;
            return std::hash<uint64_t>{}(a) ^ (std::hash<uint64_t>{}(b) << 1);
        }
    };
}

#endif

