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

#include <stdio.h>
#include <time.h>
#include <list>
#include <map>
#include <vector>
#include <algorithm>
#include <string>
#include <math.h>
#include <cmath>

#include "globalregistry.h"
#include "trackedelement.h"
#include "macaddr.h"
#include "entrytracker.h"
#include "uuid.h"
#include "devicetracker_component.h"
#include "future_chainbuf.h"
#include "json_adapter.h"

// The HTTP chain takes a lock on every insertion. Give the serializer its
// own put area, checking for a disconnected client at each block boundary.
namespace {
class json_chain_buffer : public std::streambuf {
public:
    json_chain_buffer(std::ostream& out, future_chainbuf& in_chain) : destination(out), chain(in_chain) {
        setp(block, block + sizeof(block));
    }

    // Finish explicitly, never from a destructor during exception unwinding.
    bool drain() {
        if (pptr() != pbase()) {
            destination.write(pbase(), pptr() - pbase());
            setp(block, block + sizeof(block));
        }
        return destination.good();
    }

protected:
    int_type overflow(int_type ch) override {
        // Small replies never overflow the local buffer. Keep their usual
        // allocation size, including on the single-device endpoint.
        chain.use_bulk_chunks();
        if (!drain())
            return traits_type::eof();
        if (!traits_type::eq_int_type(ch, traits_type::eof())) {
            *pptr() = traits_type::to_char_type(ch);
            pbump(1);
        }
        return traits_type::not_eof(ch);
    }

private:
    std::ostream& destination;
    future_chainbuf& chain;
    char block[16384];
};
}

int json_adapter::serializer::serialize(shared_tracker_element in_elem, std::ostream& stream,
        std::shared_ptr<rename_map> name_map) {
    auto chain = dynamic_cast<future_chainbuf *>(stream.rdbuf());
    if (!chain || !stream.good() || (stream.flags() & std::ios::unitbuf)) {
        pack(stream, in_elem, name_map);
        return 0;
    }

    json_chain_buffer buffer(stream, *chain);
    std::ostream out(&buffer);
    out.imbue(stream.getloc());
    out.flags(stream.flags());
    out.precision(stream.precision());
    out.fill(stream.fill());
    out.width(stream.width());
    out.exceptions(stream.exceptions());
    pack(out, in_elem, name_map);
    stream.width(out.width());
    buffer.drain();
    return 0;
}

// RRDs contain long runs of small integer samples. Format a bounded batch
// at a time, including for log writers backed by a string stream.
void json_adapter::detail::write_numbers(std::ostream& stream, const tracker_element_vector_double& values) {
    fmt::memory_buffer block;
    block.push_back('[');
    bool comma = false;
    for (double value : values) {
        if (comma)
            block.push_back(',');
        comma = true;

        if (value == 0 || !std::isfinite(value)) {
            block.push_back('0');
        } else if (std::floor(value) == value && std::fabs(value) < 9.2e18) {
            fmt::format_int number(static_cast<long long>(value));
            block.append(number.data(), number.data() + number.size());
        } else {
            fmt::format_to(std::back_inserter(block), "{:f}", value);
        }

        if (block.size() >= 448) {
            stream.write(block.data(), block.size());
            block.clear();
        }
    }
    block.push_back(']');
    stream.write(block.data(), block.size());
}

/* sanitize_extra_space and sanitize_string taken from nlohmann's jsonhpp library,
   Copyright 2013-2015 Niels Lohmann. and under the MIT license */
std::size_t json_adapter::sanitize_extra_space(const std::string& s) noexcept {
    std::size_t result = 0;

    for (const auto& c : s) {
        switch (c) {
            case '"':
            case '\\':
            case '\b':
            case '\f':
            case '\n':
            case '\r':
            case '\t':
                {
                    // from c (1 byte) to \x (2 bytes)
                    result += 1;
                    break;
                }

            default:
                {
                    if (c >= 0x00 and c <= 0x1f)
                    {
                        // from c (1 byte) to \uxxxx (6 bytes)
                        result += 5;
                    }
                    break;
                }
        }
    }

    return result;
}

std::string json_adapter::sanitize_string(const std::string& s) noexcept {
    const auto space = sanitize_extra_space(s);
    if (space == 0) {
        return s;
    }

    // create a result string of necessary size
    std::string result(s.size() + space, '\\');
    std::size_t pos = 0;

    for (const auto& c : s) {
        switch (c) {
            // quotation mark (0x22)
            case '"':
                {
                    result[pos + 1] = '"';
                    pos += 2;
                    break;
                }

                // reverse solidus (0x5c)
            case '\\':
                {
                    // nothing to change
                    pos += 2;
                    break;
                }

                // backspace (0x08)
            case '\b':
                {
                    result[pos + 1] = 'b';
                    pos += 2;
                    break;
                }

                // formfeed (0x0c)
            case '\f':
                {
                    result[pos + 1] = 'f';
                    pos += 2;
                    break;
                }

                // newline (0x0a)
            case '\n':
                {
                    result[pos + 1] = 'n';
                    pos += 2;
                    break;
                }

                // carriage return (0x0d)
            case '\r':
                {
                    result[pos + 1] = 'r';
                    pos += 2;
                    break;
                }

                // horizontal tab (0x09)
            case '\t':
                {
                    result[pos + 1] = 't';
                    pos += 2;
                    break;
                }

            default:
                {
                    if (c >= 0x00 and c <= 0x1f)
                    {
                        // print character c as \uxxxx
                        constexpr char hexdigits[] = "0123456789abcdef";
                        result[pos + 1] = 'u';
                        result[pos + 2] = '0';
                        result[pos + 3] = '0';
                        result[pos + 4] = hexdigits[(c >> 4) & 0x0f];
                        result[pos + 5] = hexdigits[c & 0x0f];
                        pos += 6;
                    }
                    else
                    {
                        // all other characters are added as-is
                        result[pos++] = c;
                    }
                    break;
                }
        }
    }

    return result;
}


