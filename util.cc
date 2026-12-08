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

#include "util.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <errno.h>
#include <stdarg.h>
#include <math.h>
#include <cmath>
#include <string.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <string>

#include "kis_l3_parse.h"

#ifdef HAVE_LIBPCRE1
#include <pcre.h>
#endif

#ifdef HAVE_LIBPCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#ifdef HAVE_LIBUTIL_H
# include <libutil.h>
#endif /* HAVE_LIBUTIL_H */

#if PF_ARGV_TYPE == PF_ARGV_PSTAT
#error "pstat?"
#endif

#if PF_ARGV_TYPE == PF_ARGV_PSTAT
# ifdef HAVE_SYS_PSTAT_H
#  include <sys/pstat.h>
# else
#  undef PF_ARGV_TYPE
#  define PF_ARGV_TYPE PF_ARGV_WRITEABLE
# endif /* HAVE_SYS_PSTAT_H */
#endif /* PF_ARGV_PSTAT */

#if PF_ARGV_TYPE == PF_ARGV_PSSTRINGS
# ifndef HAVE_SYS_EXEC_H
#  undef PF_ARGV_TYPE
#  define PF_ARGV_TYPE PF_ARGV_WRITEABLE
# else
#  include <machine/vmparam.h>
#  include <sys/exec.h>
# endif /* HAVE_SYS_EXEC_H */
#endif /* PF_ARGV_PSSTRINGS */

// We need this to make uclibc happy since they don't even have rintf...
#ifndef rintf
#define rintf(x) (float) rint((double) (x))
#endif

#include <sstream>
#include <iomanip>
#include <stdexcept>

#include "packet.h"

#include <pthread.h>

uint32_t adler32_append_checksum(const void *in_buf, size_t in_len, uint32_t cs) {
    size_t i{0};
    uint32_t ls1 = cs & 0xFFFF;
    uint32_t ls2 = (cs >> 16) & 0xffff;
    const uint32_t *buf = (const uint32_t *) in_buf;
    const uint8_t *sub_buf = nullptr;

    if (in_len < 4)
        return 0;

    for (i = 0; i < (in_len - 4); i += 4, buf++) {
        ls2 += (4 * (ls1 + ((*buf) & 0xFF))) + 
            (3 * ((*buf >> 8) & 0xFF)) +
            (2 * ((*buf >> 16) & 0xFF)) + 
            ((*buf >> 24) & 0xFF);

        ls1 += ((*buf >> 24) & 0xFF) +
            ((*buf >> 16) & 0xFF) +
            ((*buf >> 8) & 0xFF) +
            ((*buf) & 0xFF);
    }

    switch (in_len - i) {
        case 4:
            ls1 += ((*buf) & 0xFF);
            ls2 += ls1;
            ls1 += ((*buf >> 8) & 0xFF);
            ls2 += ls1;
            ls1 += ((*buf >> 16) & 0xFF);
            ls2 += ls1;
            ls1 += ((*buf >> 24) & 0xFF);
            ls2 += ls1;
            break;
        case 3:
            sub_buf = (uint8_t *) buf;
            // ls1 += ((*buf) & 0xFF);
            ls1 += sub_buf[0];
            ls2 += ls1;
            // ls1 += ((*buf >> 8) & 0xFF);
            ls1 += sub_buf[1];
            ls2 += ls1;
            // ls1 += ((*buf >> 16) & 0xFF);
            ls1 += sub_buf[2];
            ls2 += ls1;
            break;
        case 2:
            sub_buf = (uint8_t *) buf;
            // ls1 += ((*buf) & 0xFF);
            ls1 += sub_buf[0];
            ls2 += ls1;
            // ls1 += ((*buf >> 8) & 0xFF);
            ls1 += sub_buf[1];
            ls2 += ls1;
            break;
        case 1:
            sub_buf = (uint8_t *) buf;
            // ls1 += ((*buf) & 0xFF);
            ls1 += sub_buf[0];
            ls2 += ls1;
            break;
    }

    return (ls1 & 0xffff) + (ls2 << 16);
}

uint32_t adler32_checksum(const void *in_buf, size_t in_len) {
    return adler32_append_checksum(in_buf, in_len, 0);
}

uint32_t adler32_checksum(const std::string& in_buf) {
    return adler32_checksum(in_buf.data(), in_buf.length());
}

#if 0 

// Old munge-to-print code

// Convert a byte to an octal escape
std::string d2oa(uint8_t n) {
    std::string oa = "\\000";

    // make sure n is in the correct range (currently redundant, since n is declared a uint8, but
    // protects against future changes)
    n &= 0377;

    int i = 3;
    while (n > 0) {
        oa[i--] =  '0' + (n & 07);
        n >>= 3;
    }

    return oa;
}

// Munge text down to printable characters only.  Simpler, cleaner munger than
// before (and more blatant when munging)
std::string munge_to_printable(const char *in_data, unsigned int max, int nullterm) {
    std::stringstream ret;
    unsigned int i;

    for (i = 0; i < max; i++) {
        if ((unsigned char) in_data[i] == 0 && nullterm == 1)
            return ret.str();

        if (in_data[i] == '\\') {
            // replace any input backslash by two backslashes,
            // to distinguish it from a backslash created by
            // the "octalize" process.
            ret << "\\\\";
        } else if ((unsigned char) in_data[i] >= 32 && (unsigned char) in_data[i] <= 126) {
            ret << in_data[i];
        } else {
            // "octalize" (convert to a printed octal representation)
            // any characters outside the printable range
            ret << d2oa(in_data[i]);
        }
    }

    return ret.str();
}

#endif

// Length of the well-formed UTF-8 sequence at s[i] (i < len), or 0 if there isn't one.
// Well-formed as RFC 3629 section 4 defines it: no overlong forms, no UTF-16 surrogates
// (U+D800-DFFF), nothing above U+10FFFF.  is_valid_utf8 runs on every SSID: forced inline
// and indexed rather than given s + i, so its ASCII loop stays as tight as before the split
static __attribute__((always_inline)) inline size_t utf8_sequence_len(const unsigned char *s, size_t i,
        size_t len) {
    const unsigned char c = s[i];

    if (c < 0x80)
        return 1;

    // Continuation bytes after the lead, and the range the first of them must be in
    size_t n;
    unsigned char lo = 0x80, hi = 0xBF;

    if (c >= 0xC2 && c <= 0xDF) {
        n = 1;
    } else if (c == 0xE0) {
        n = 2;
        lo = 0xA0;
    } else if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) {
        n = 2;
    } else if (c == 0xED) {
        n = 2;
        hi = 0x9F;
    } else if (c == 0xF0) {
        n = 3;
        lo = 0x90;
    } else if (c >= 0xF1 && c <= 0xF3) {
        n = 3;
    } else if (c == 0xF4) {
        n = 3;
        hi = 0x8F;
    } else {
        return 0;
    }

    if (len - i - 1 < n)
        return 0;

    if (s[i + 1] < lo || s[i + 1] > hi)
        return 0;

    for (size_t k = 2; k <= n; k++) {
        if ((s[i + k] & 0xC0) != 0x80)
            return 0;
    }

    return n + 1;
}

// Code point of a sequence utf8_sequence_len accepted
static uint32_t utf8_code_point(const unsigned char *s, size_t len) {
    switch (len) {
        case 1:
            return s[0];
        case 2:
            return ((s[0] & 0x1Fu) << 6) | (s[1] & 0x3Fu);
        case 3:
            return ((s[0] & 0x0Fu) << 12) | ((s[1] & 0x3Fu) << 6) | (s[2] & 0x3Fu);
        default:
            return ((s[0] & 0x07u) << 18) | ((s[1] & 0x3Fu) << 12) | ((s[2] & 0x3Fu) << 6) | (s[3] & 0x3Fu);
    }
}

// C0 controls, and what hides or reorders text on screen (DEL, C1, bidi and zero-width marks...)
static bool unprintable_code_point(uint32_t cp) {
    return cp < 0x20 || kis_l3::hidden_codepoint(cp);
}

bool is_valid_utf8(const char *subject, size_t length) {
    const auto *s = reinterpret_cast<const unsigned char *>(subject);

    for (size_t i = 0; i < length; ) {
        if (s[i] < 0x80) {
            i++;
            continue;
        }

        const auto n = utf8_sequence_len(s, i, length);
        if (n == 0)
            return false;
        i += n;
    }

    return true;
}

bool is_valid_utf8(const std::string& subject) {
    return is_valid_utf8(subject.data(), subject.size());
}

bool is_printable_utf8(std::string_view subject) {
    const auto *s = reinterpret_cast<const unsigned char *>(subject.data());

    for (size_t i = 0; i < subject.size(); ) {
        if (s[i] >= 0x20 && s[i] < 0x7F) {
            i++;
            continue;
        }

        const auto n = utf8_sequence_len(s, i, subject.size());
        if (n == 0 || unprintable_code_point(utf8_code_point(s + i, n)))
            return false;
        i += n;
    }

    return true;
}


/* sanitize_extra_space and sanitize_string taken from nlohmann's jsonhpp library,
   Copyright 2013-2015 Niels Lohmann. and under the MIT license */
std::size_t munge_extra_space(const char *s, size_t len, bool utf8) noexcept {
    std::size_t result = 0;

    for (size_t i = 0; i < len; i++) {
        u_char c = s[i];

        switch (c & 0xFF) {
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
                if (!utf8) {
                    // from c (1 byte) to \xNN (4 bytes)
                    if (c < 32 || c > 126) {
                        result += 3;
                    }
                } else {
                    if (c >= 0x00 and c <= 0x1f) {
                        // from c (1 byte) to \uxxxx (6 bytes)
                        result += 5;
                    }
                }


                break;
        }
    }

    return result;
}

std::size_t munge_extra_space(const std::string& s, bool utf8) noexcept {
    return munge_extra_space(s.data(), s.size(), utf8);
}

std::string munge_to_printable(const char *s, size_t len) noexcept {
    if (len == 0) {
        return "";
    }

    // Bounded by len throughout; s may not be null terminated and may contain nulls
    const auto utf8 = is_valid_utf8(s, len);
    const auto space = munge_extra_space(s, len, utf8);

    if (space == 0) {
        return std::string(s, len);
    }

    constexpr char hex_upper[] = "0123456789ABCDEF";
    constexpr char hex_lower[] = "0123456789abcdef";

    // create a result string of necessary size
    std::string result(len + space, '\\');
    std::size_t pos = 0;

    for (size_t i = 0; i < len; i++) {
        u_char c = s[i];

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
                if (!utf8) {
                    if (c >= 32 && c <= 126) {
                        result[pos++] = c;
                    } else {
                        // \xNN; result[pos] is already the backslash
                        result[pos + 1] = 'x';
                        result[pos + 2] = hex_upper[c >> 4];
                        result[pos + 3] = hex_upper[c & 0x0F];
                        pos += 4;
                    }
                } else {

                    if (c >= 0x00 and c <= 0x1f) {
                        // print character c as \u00xx
                        result[pos + 1] = 'u';
                        result[pos + 2] = '0';
                        result[pos + 3] = '0';
                        result[pos + 4] = hex_lower[c >> 4];
                        result[pos + 5] = hex_lower[c & 0x0F];
                        pos += 6;
                    } else {
                        // all other characters are added as-is
                        result[pos++] = c;
                    }
                }

                break;
        }
    }

    return result;
}

std::string munge_to_printable(const std::string& s) noexcept {
    return munge_to_printable(s.data(), s.length());
}

std::string_view ipv4_text(uint32_t addr, std::array<char, 16>& buf) {
    // Four octets of at most 3 digits and 3 dots fit in 15
    size_t p = 0;

    for (int shift = 24; shift >= 0; shift -= 8) {
        const unsigned int o = (addr >> shift) & 0xFF;

        if (o >= 100)
            buf[p++] = static_cast<char>('0' + o / 100);
        if (o >= 10)
            buf[p++] = static_cast<char>('0' + (o / 10) % 10);
        buf[p++] = static_cast<char>('0' + o % 10);

        if (shift != 0)
            buf[p++] = '.';
    }

    return std::string_view(buf.data(), p);
}

std::string munge_to_display(std::string_view in_str, size_t max_len) {
    size_t len = in_str.length();
    const bool cut = len > max_len;

    // s[len] exists while len < length; back up over up to 3 continuation bytes so the cut
    // lands before the lead byte of a split character
    if (cut) {
        len = max_len;
        for (unsigned int back = 0; back < 3 && len > 0 &&
                (static_cast<unsigned char>(in_str[len]) & 0xC0) == 0x80; back++)
            len--;
    }

    constexpr char hex_upper[] = "0123456789ABCDEF";
    constexpr char hex_lower[] = "0123456789abcdef";

    const auto *s = reinterpret_cast<const unsigned char *>(in_str.data());
    std::string r;
    r.reserve(len + (cut ? 3 : 0));

    for (size_t i = 0; i < len; ) {
        if (s[i] >= 0x20 && s[i] < 0x7F) {
            r.push_back(in_str[i]);
            i++;
            continue;
        }

        const auto n = utf8_sequence_len(s, i, len);

        if (n == 0) {
            r += "\\x";
            r.push_back(hex_upper[s[i] >> 4]);
            r.push_back(hex_upper[s[i] & 0x0F]);
            i++;
            continue;
        }

        const auto cp = utf8_code_point(s + i, n);

        if (unprintable_code_point(cp)) {
            const int digits = cp > 0xFFFF ? 8 : 4;
            r += cp > 0xFFFF ? "\\U" : "\\u";
            for (int sh = (digits - 1) * 4; sh >= 0; sh -= 4)
                r.push_back(hex_lower[(cp >> sh) & 0xF]);
        } else {
            r.append(in_str.data() + i, n);
        }

        i += n;
    }

    if (cut)
        r += "...";

    return r;
}


std::string str_lower(const std::string& in_str) {
    std::string retstr(in_str);
    std::transform(retstr.begin(), retstr.end(), retstr.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return retstr;
}

std::string str_upper(const std::string& in_str) {
    std::string retstr(in_str);
    std::transform(retstr.begin(), retstr.end(), retstr.begin(),
            [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return retstr;
}

std::string str_strip(const std::string& in_str) {
    std::string temp;
    unsigned int start, end;

    start = 0;
    end = in_str.length();

    if (in_str[0] == '\n')
        return "";

    for (unsigned int x = 0; x < in_str.length(); x++) {
        if (in_str[x] != ' ' && in_str[x] != '\t') {
            start = x;
            break;
        }
    }
    for (unsigned int x = in_str.length(); x > 1; ) {
        x--;
        if (in_str[x] != ' ' && in_str[x] != '\t' && in_str[x] != '\n') {
            end = x;
            break;
        }
    }

    return in_str.substr(start, end-start+1);
}

std::string uint8_to_hex_str(uint8_t *in_buf, int in_buflen) {
    std::string rs;

    rs.reserve(in_buflen * 2);

    for (int i = 0; i < in_buflen; i++) {
        char c = in_buf[i];

        auto n = (c >> 4) & 0x0F;
        if (n <= 9)
            rs += '0' + n;
        else
            rs += 'A' + n - 10;

        auto n2 = c & 0x0F;
        if (n2 <= 9)
            rs += '0' + n2;
        else
            rs += 'A' + n2 - 10;
    }

    return rs;
}

int x_to_i(char x) {
    if (isxdigit(static_cast<unsigned char>(x))) {
        if (x <= '9')
            return x - '0';
        return toupper(static_cast<unsigned char>(x)) - 'A' + 10;
    }

    return -1;
}

int hex_to_uchar(unsigned char *in_hex, unsigned char *in_chr) {
    memset(in_chr, 0, sizeof(unsigned char) * WEPKEY_MAX);
    int chrpos = 0;

    for (unsigned int strpos = 0; strpos < WEPKEYSTR_MAX && chrpos < WEPKEY_MAX; strpos++) {
        if (in_hex[strpos] == 0)
            break;

        if (in_hex[strpos] == ':')
            strpos++;

        if (strpos >= WEPKEYSTR_MAX || in_hex[strpos] == 0)
            break;

        // Assume we're going to eat the pair here
        if (isxdigit(in_hex[strpos])) {
            if (strpos > (WEPKEYSTR_MAX - 2))
                return 0;

            int d1, d2;
            if ((d1 = x_to_i(in_hex[strpos++])) == -1)
                return 0;
            if ((d2 = x_to_i(in_hex[strpos])) == -1)
                return 0;

            in_chr[chrpos++] = (d1 * 16) + d2;
        }

    }

    return(chrpos);
}

// Complex string tokenizer which understands nested delimiters, such as
// "foo","bar","baz,foo",something
// and network protocols like
// foo bar \001baz foo\001
std::vector<smart_word_token> base_str_tokenize(const std::string& in_str,
        const std::string& in_split, const std::string& in_quote) {
    size_t begin = 0;
    size_t end = 0;
    std::vector<smart_word_token> ret;
    smart_word_token stok;
    int special = 0;
    std::string val;

    if (in_str.length() == 0)
        return ret;

    for (unsigned int x = 0; x < in_str.length(); x++) {
        if (in_str.find(in_quote, x) == x) {
            if (special == 0) {
                // reset beginning on string if we're in a special block
                begin = x;
                special = 1;
            } else {
                special = 0;
            }

            continue;
        }

        if (special == 0 && in_str.find(in_split, x) == x) {
            stok.begin = begin;
            stok.end = end;
            stok.word = val;

            ret.push_back(stok);

            val = "";
            x += in_split.length() - 1;

            begin = x;

            continue;
        }

        val += in_str[x];
        end = x;
    }

    stok.begin = begin;
    stok.end = end;
    stok.word = val;
    ret.push_back(stok);

    return ret;
}

// No-frills tokenize with no intelligence about nested delimiters
std::vector<std::string> str_tokenize(const std::string& in_str, const std::string& in_split,
        int return_partial) {
    size_t begin = 0;
    size_t end = in_str.find(in_split);
    std::vector<std::string> ret;

    if (in_str.length() == 0)
        return ret;

    while (end != std::string::npos) {
        std::string sub = in_str.substr(begin, end-begin);
        begin = end+1;
        end = in_str.find(in_split, begin);
        ret.push_back(sub);
    }

    if (return_partial && begin != in_str.size())
        ret.push_back(in_str.substr(begin, in_str.size() - begin));

    return ret;
}

std::string str_join(const std::vector<std::string>& in_content, const std::string& in_delim, bool in_first) {
    std::ostringstream ostr;

    bool d = false;

    for (auto x = in_content.begin(); x != in_content.end(); ++x) {
        if (d || in_first)
            ostr << in_delim;

        if (!d)
            d = true;

        ostr << (*x);
    }

    return ostr.str();
}

// Collapse into basic tokenizer rewrite
std::vector<std::string> quote_str_tokenize(const std::string& in_str, const std::string& in_split) {
    std::vector<std::string> ret;
    std::vector<smart_word_token> bret;

    bret = base_str_tokenize(in_str, in_split, "\"");

    for (unsigned int b = 0; b < bret.size(); b++) {
        ret.push_back(bret[b].word);
    }

    return ret;
}

std::vector<std::string_view> base_sv_tokenize(const std::string_view& in_str,
        const std::string& in_split, const std::string& in_quote) {

    std::vector<std::string_view> ret;

    if (in_str.length() == 0)
        return ret;

    if (in_split.length() == 0) {
        ret.push_back(in_str);
        return ret;
    }

    // Every pass returns, throws, or moves begin past a separator, so begin stays
    // <= in_str.length(); a separator at the very end yields a final empty field
    size_t begin = 0;

    while (true) {
        if (in_quote.length() != 0 && in_str.compare(begin, in_quote.length(), in_quote) == 0) {
            begin += in_quote.length();

            const auto close = in_str.find(in_quote, begin);
            if (close == std::string_view::npos) {
                throw std::runtime_error("invalid string missing end delimiter");
            }

            ret.push_back(in_str.substr(begin, close - begin));

            const auto after = close + in_quote.length();
            if (after == in_str.length())
                return ret;

            if (in_str.compare(after, in_split.length(), in_split) != 0) {
                throw std::runtime_error("invalid string, separated block not delimited");
            }

            begin = after + in_split.length();
            continue;
        }

        const auto end = in_str.find(in_split, begin);
        if (end == std::string_view::npos) {
            ret.push_back(in_str.substr(begin));
            return ret;
        }

        ret.push_back(in_str.substr(begin, end - begin));
        begin = end + in_split.length();
    }
}

std::vector<std::string_view> quote_sv_tokenize(const std::string_view& in_str,
        const std::string& in_split) {
    return base_sv_tokenize(in_str, in_split, "\"");
}

// Quick fetch of strings from a map of options
std::string fetch_opt(const std::string& in_key, std::vector<opt_pair> *in_vec,
        const std::string& dvalue) {
    if (in_vec == nullptr)
        return dvalue;

    return fetch_opt(in_key, *in_vec, dvalue);
}

std::string fetch_opt(const std::string& in_key, const std::vector<opt_pair>& in_vec,
        const std::string& dvalue) {
    for (const auto& x : in_vec) {
        if (x.opt == in_key)
            return x.val;
    }

    return dvalue;
}

std::string fetch_opt(const std::string& in_key, const std::map<std::string, std::string>& in_map, 
        std::string dvalue) {

    auto i = in_map.find(in_key);

    if (i == in_map.end())
        return dvalue;

    return i->second;
}

int fetch_opt_bool(const std::string& in_key, std::vector<opt_pair> *in_vec, int dvalue) {
    std::string s = fetch_opt(in_key, in_vec);

    return string_to_bool(s, dvalue);
}


int fetch_opt_bool(const std::string& in_key, const std::map<std::string, std::string>& in_map, int dvalue) {
    auto i = in_map.find(in_key);

    if (i == in_map.end())
        return dvalue;

    return string_to_bool(i->second, dvalue);
}

std::vector<std::string> fetch_opt_vec(const std::string& in_key, std::vector<opt_pair> *in_vec) {
    if (in_vec == nullptr)
        return {};

    return fetch_opt_vec(in_key, *in_vec);
}

std::vector<std::string> fetch_opt_vec(const std::string& in_key, const std::vector<opt_pair>& in_vec) {
    std::string lkey = str_lower(in_key);
    std::vector<std::string> ret;

    for (const auto& x : in_vec) {
        if (x.opt == lkey)
            ret.push_back(x.val);
    }

    return ret;
}

int string_to_opts(const std::string& in_line, const std::string& in_sep, std::vector<opt_pair> *in_vec) {
    std::vector<std::string> optv;
    opt_pair optp;

    int in_tag = 1, in_quote = 0;

    optp.quoted = 0;

    for (unsigned int x = 0; x < in_line.length(); x++) {
        if (in_tag && in_line[x] != '=') {
            optp.opt += in_line[x];
            continue;
        }

        if (in_tag && in_line[x] == '=') {
            in_tag = 0;
            continue;
        }

        if (in_line[x] == '"') {
            if (in_quote == 0) {
                in_quote = 1;
                optp.quoted = 1;
            } else {
                in_quote = 0;
            }

            continue;
        }

        if (in_quote == 0 && in_line[x] == in_sep[0]) {
            in_vec->push_back(optp);
            optp.quoted = 0;
            optp.opt = "";
            optp.val = "";
            in_tag = 1;
            continue;
        }

        optp.val += in_line[x];
    }

    if (optp.opt.length() > 0 && optp.val.length() > 0)
        in_vec->push_back(optp);

    return 1;
}

void append_to_opts(const std::string& opt, const std::string& val, std::vector<opt_pair> *in_vec) {
    opt_pair optp;

    optp.opt = str_lower(opt);
    optp.val = val;

    in_vec->push_back(optp);
}

void replace_all_opts(const std::string& opt, const std::string& val, std::vector<opt_pair> *in_vec) {
    opt_pair optp;

    optp.opt = str_lower(opt);
    optp.val = val;

    for (unsigned int x = 0; x < in_vec->size(); x++) {
        if ((*in_vec)[x].val == optp.val) {
            in_vec->erase(in_vec->begin() + x);
            x--;
            continue;
        }
    }

    in_vec->push_back(optp);
}

std::vector<std::string> line_wrap(const std::string& in_txt, unsigned int in_hdr_len,
        unsigned int in_maxlen) {
    std::vector<std::string> ret;

    size_t pos, prev_pos, start, hdroffset;
    start = hdroffset = 0;

    for (pos = prev_pos = in_txt.find(' ', in_hdr_len); pos != std::string::npos;
            pos = in_txt.find(' ', pos + 1)) {
        if ((hdroffset + pos) - start >= in_maxlen) {
            if (pos - prev_pos > (in_maxlen / 4)) {
                pos = prev_pos = start + (in_maxlen - hdroffset);
            }

            std::string str(hdroffset, ' ');
            hdroffset = in_hdr_len;
            str += in_txt.substr(start, prev_pos - start);
            ret.push_back(str);

            start = prev_pos;
        }

        prev_pos = pos + 1;
    }

    while (in_txt.length() - start > (in_maxlen - hdroffset)) {
        std::string str(hdroffset, ' ');
        hdroffset = in_hdr_len;

        str += in_txt.substr(start, (prev_pos - start));
        ret.push_back(str);

        start = prev_pos;

        prev_pos+= (in_maxlen - hdroffset);
    }

    std::string str(hdroffset, ' ');
    str += in_txt.substr(start, in_txt.length() - start);
    ret.push_back(str);

    return ret;
}

std::string in_line_wrap(const std::string& in_txt, unsigned int in_hdr_len,
        unsigned int in_maxlen) {
    std::vector<std::string> raw = line_wrap(in_txt, in_hdr_len, in_maxlen);
    std::stringstream ss;

    for (unsigned int x = 0; x < raw.size(); x++) {
        ss << raw[x] << "\n";
    }

    return ss.str();
}

#ifdef SYS_LINUX
int fetch_sys_loadavg(uint8_t *in_avgmaj, uint8_t *in_avgmin) {
    FILE *lf;
    short unsigned int tmaj, tmin;

    if ((lf = fopen("/proc/loadavg", "r")) == NULL) {
        return -1;
    }

    if (fscanf(lf, "%hu.%hu", &tmaj, &tmin) != 2) {
        fclose(lf);
        return -1;
    }

    (*in_avgmaj) = tmaj;
    (*in_avgmin) = tmin;

    fclose(lf);

    return 1;
}
#endif

int subtract_timeval(struct timeval *in_tv1, struct timeval *in_tv2,
        struct timeval *out_tv) {
    if (in_tv1->tv_usec < in_tv2->tv_usec) {
        int nsec = (in_tv2->tv_usec - in_tv2->tv_usec) / 1000000 + 1;
        in_tv2->tv_usec -= 1000000 * nsec;
        in_tv2->tv_sec += nsec;
    }

    if (in_tv1->tv_usec - in_tv2->tv_usec > 1000000) {
        int nsec = (in_tv1->tv_usec - in_tv2->tv_usec) / 1000000;
        in_tv2->tv_usec += 1000000 * nsec;
        in_tv2->tv_sec -= nsec;
    }

    out_tv->tv_sec = in_tv1->tv_sec - in_tv2->tv_sec;
    out_tv->tv_usec = in_tv1->tv_usec - in_tv2->tv_usec;

    return in_tv1->tv_sec < in_tv2->tv_sec;
}

/* Airware PPI gps conversion code from Johnny Csh */

/*
 * input: a unsigned 32-bit (native endian) value between 0 and 3600000000 (inclusive)
 * output: a signed floating point value between -180.0000000 and + 180.0000000, inclusive)
 */
double fixed3_7_to_double(u_int32_t in) {
    int32_t remapped_in = in - (180 * 10000000);
    double ret = (double) ((double) remapped_in / 10000000);
    return ret;
}
/*
 * input: a native 32 bit unsigned value between 0 and 999999999
 * output: a positive floating point value between 000.0000000 and 999.9999999
 */
double fixed3_6_to_double(u_int32_t in) {
    double ret = (double) in  / 1000000.0;
    return ret;
}
/*
 * input: a native 32 bit unsigned value between 0 and 999.999999
 * output: a signed floating point value between -180000.0000 and +180000.0000
 */
double fixed6_4_to_double(u_int32_t in) {
    int32_t remapped_in = in - (180000 * 10000);
    double ret = (double) ((double) remapped_in / 10000);
    return ret;
}
/*
 * input: a native 32 bit nano-second counter
 * output: a signed floating point second counter
 */
double ns_to_double(u_int32_t in) {
    double ret;
    ret = (double) in / 1000000000;
    return ret;
}

/*
 * input: a signed floating point value between -180.0000000 and + 180.0000000, inclusive)
 * output: a unsigned 32-bit (native endian) value between 0 and 3600000000 (inclusive)
 */
u_int32_t double_to_fixed3_7(double in) 
{
    if (in < -180 || in >= 180) 
        return 0;
    //This may be positive or negative.
    int32_t scaled_in =  (int32_t) ((in) * (double) 10000000); 
    //If the input conditions are met, this will now always be positive.
    u_int32_t  ret = (u_int32_t) (scaled_in +  ((int32_t) 180 * 10000000)); 
    return ret;
}
/*
 * input: a signed floating point value between -180000.0000 and + 180000.0000, inclusive)
 * output: a unsigned 32-bit (native endian) value between 0 and 3600000000 (inclusive)
 */
u_int32_t double_to_fixed6_4(double in) 
{
    if (in < -180000.0001 || in >= 180000.0001) 
        return 0;
    //This may be positive or negative.
    int32_t scaled_in =  (int32_t) ((in) * (double) 10000); 
    //If the input conditions are met, this will now always be positive.
    u_int32_t  ret = (u_int32_t) (scaled_in +  ((int32_t) 180000 * 10000)); 
    return ret;
}
/*
 * input: a positive floating point value between 000.0000000 and 999.9999999
 * output: a native 32 bit unsigned value between 0 and 999999999
 */
u_int32_t double_to_fixed3_6(double in) {
    u_int32_t ret = (u_int32_t) (in  * (double) 1000000.0);
    return ret;
}

/*
 * input: a signed floating point second counter
 * output: a native 32 bit nano-second counter
 */
u_int32_t double_to_ns(double in) {
    u_int32_t ret;
    ret =  in * (double) 1000000000;
    return ret;
}

int string_to_bool(const std::string& s, int dvalue) {
    std::string ls = str_lower(s);

	if (ls == "true" || ls == "t") {
		return 1;
	} else if (ls == "false" || ls == "f") {
		return 0;
	}

	return dvalue;
}

int string_to_int(const std::string& s) {
    return string_to_n<int>(s);
}

unsigned int string_to_uint(const std::string& s) {
    return string_to_n<unsigned int>(s);
}

std::string string_append(const std::string& s, const std::string& a, const std::string& d) {
    std::stringstream ss;

    if (s.length() == 0)
        return a;

    if (s.length() > d.length() && s.substr(s.length() - d.length(), d.length()) == d) {
        ss << s << a;
        return ss.str();
    }

    ss << s << d << a;
    return ss.str();
}

std::string multi_replace_all(const std::string& in, const std::string& match, const std::string& repl) {
    std::string work = in;

    for (size_t pos = 0; (pos = in.find(match, pos)) != std::string::npos;
            pos += repl.length()) {
        work.replace(pos, match.length(), repl);
    }

    return work;
}

static const char *strerror_result(int, const char *s) { 
    return s;
}

static const char *strerror_result(const char *s, const char *) {
    return s;
}

std::string kis_strerror_r(int errnum) {
    char d_errstr[1024];

    using namespace std;
    auto r = std::string(strerror_result(strerror_r(errnum, d_errstr, sizeof(d_errstr)), d_errstr));

    if (r.length() == 0)
        return fmt::format("Unknown error: {}", errnum);

    return r;
}

std::optional<std::string> realpath_string(const std::string& path) {
    std::unique_ptr<char, decltype(&free)> rp{realpath(path.c_str(), nullptr), &free};

    if (rp == nullptr)
        return std::nullopt;

    return std::string{rp.get()};
}

bool write_file_atomic(const std::string& path, const std::string& data, mode_t mode,
        std::string& err) {
    std::vector<char> tmpl(path.begin(), path.end());
    for (auto c : std::string{".XXXXXX"})
        tmpl.push_back(c);
    tmpl.push_back('\0');

    int fd = mkostemp(tmpl.data(), O_CLOEXEC);
    if (fd < 0) {
        err = kis_strerror_r(errno);
        return false;
    }

    const std::string tmp{tmpl.data()};

    auto fail = [&](int e) {
        err = kis_strerror_r(e);
        close(fd);
        unlink(tmp.c_str());
        return false;
    };

    if (fchmod(fd, mode) != 0)
        return fail(errno);

    size_t off = 0;
    while (off < data.size()) {
        ssize_t w = write(fd, data.data() + off, data.size() - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return fail(errno);
        }
        off += static_cast<size_t>(w);
    }

    if (fsync(fd) != 0)
        return fail(errno);

    if (close(fd) != 0) {
        err = kis_strerror_r(errno);
        unlink(tmp.c_str());
        return false;
    }

    if (rename(tmp.c_str(), path.c_str()) != 0) {
        err = kis_strerror_r(errno);
        unlink(tmp.c_str());
        return false;
    }

    // The rename itself is only durable once the directory is synced
    auto slash = path.find_last_of('/');
    auto dir = slash == std::string::npos ? std::string{"."} :
        (slash == 0 ? std::string{"/"} : path.substr(0, slash));
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }

    return true;
}

bool write_private_file(const std::string& path, const std::string& data, std::string& err) {
    return write_file_atomic(path, data, 0600, err);
}

double ts_to_double(struct timeval ts) {
    return (double) ts.tv_sec + (double) ((double) ts.tv_usec / (double) 1000000);
}

double ts_now_to_double() {
    struct timeval ts;
    gettimeofday(&ts, NULL);
    return (double) ts.tv_sec + (double) ((double) ts.tv_usec / (double) 1000000);
}

std::string hex_to_bytes(const std::string& in) {
    std::string ret;
    ret.resize((in.length() / 2) + 1);

    uint8_t chartable[256];
    memset(chartable, 0, 256);
    chartable[(uint8_t) '0'] = 0x0;
    chartable[(uint8_t) '1'] = 0x1;
    chartable[(uint8_t) '2'] = 0x2;
    chartable[(uint8_t) '3'] = 0x3;
    chartable[(uint8_t) '4'] = 0x4;
    chartable[(uint8_t) '5'] = 0x5;
    chartable[(uint8_t) '6'] = 0x6;
    chartable[(uint8_t) '7'] = 0x7;
    chartable[(uint8_t) '8'] = 0x8;
    chartable[(uint8_t) '9'] = 0x9;
    chartable[(uint8_t) 'A'] = 0xA;
    chartable[(uint8_t) 'B'] = 0xB;
    chartable[(uint8_t) 'C'] = 0xC;
    chartable[(uint8_t) 'D'] = 0xD;
    chartable[(uint8_t) 'E'] = 0xE;
    chartable[(uint8_t) 'F'] = 0xF;
    chartable[(uint8_t) 'a'] = 0xA;
    chartable[(uint8_t) 'b'] = 0xB;
    chartable[(uint8_t) 'c'] = 0xC;
    chartable[(uint8_t) 'd'] = 0xD;
    chartable[(uint8_t) 'e'] = 0xE;
    chartable[(uint8_t) 'f'] = 0xF;

    size_t i = 0;
    size_t bi = 0;

    if (in.length() % 2 != 0) {
        ret[0] = chartable[(uint8_t) in[0]];
        i = 1;
        bi = 1;
    }

    for (; i + 1 < in.length(); i += 2) {
        ret[bi++] = chartable[(uint8_t) in[i]] << 4 | chartable[(uint8_t) in[i+1]];
    }

    ret.resize(bi);

    return ret;
}

size_t hex_to_bytes(const std::string_view& in, uint8_t *buf_begin, size_t buf_len) {
    if (in.length() % 2 == 0) {
        if (buf_len < in.length() / 2) {
            throw std::runtime_error("destination buffer too small");
        }
    } else {
        if (buf_len < (in.length() / 2) + 1) {
            throw std::runtime_error("destination buffer too small");
        }
    }

    uint8_t chartable[256];
    memset(chartable, 0, 256);
    chartable[(uint8_t) '0'] = 0x0;
    chartable[(uint8_t) '1'] = 0x1;
    chartable[(uint8_t) '2'] = 0x2;
    chartable[(uint8_t) '3'] = 0x3;
    chartable[(uint8_t) '4'] = 0x4;
    chartable[(uint8_t) '5'] = 0x5;
    chartable[(uint8_t) '6'] = 0x6;
    chartable[(uint8_t) '7'] = 0x7;
    chartable[(uint8_t) '8'] = 0x8;
    chartable[(uint8_t) '9'] = 0x9;
    chartable[(uint8_t) 'A'] = 0xA;
    chartable[(uint8_t) 'B'] = 0xB;
    chartable[(uint8_t) 'C'] = 0xC;
    chartable[(uint8_t) 'D'] = 0xD;
    chartable[(uint8_t) 'E'] = 0xE;
    chartable[(uint8_t) 'F'] = 0xF;
    chartable[(uint8_t) 'a'] = 0xA;
    chartable[(uint8_t) 'b'] = 0xB;
    chartable[(uint8_t) 'c'] = 0xC;
    chartable[(uint8_t) 'd'] = 0xD;
    chartable[(uint8_t) 'e'] = 0xE;
    chartable[(uint8_t) 'f'] = 0xF;

    size_t i = 0;
    uint8_t *bi = buf_begin;

    if (in.length() % 2 != 0) {
        *bi++ = chartable[(uint8_t) in[0]];
        i = 1;
    }

    for (; i + 1 < in.length(); i += 2) {
        *bi++ = chartable[(uint8_t) in[i]] << 4 | chartable[(uint8_t) in[i+1]];
    }

    return bi - buf_begin;
}


#if defined(SYS_LINUX)
void thread_set_process_name(const std::string& name) { 
    pthread_setname_np(pthread_self(), name.c_str());
}
#else
void thread_set_process_name(const std::string& name) { }
#endif

bool socket_peer_closed(int fd) {
    if (fd < 0)
        return true;

    struct pollfd pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = fd;
    pfd.events = POLLIN;

#ifdef POLLRDHUP
    // Reports the peer's FIN even with data still queued in front of it, which a peek
    // can't see past (a TLS close_notify, a pipelined request)
    pfd.events |= POLLRDHUP;
#endif

    if (poll(&pfd, 1, 0) <= 0)
        return false;

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
        return true;

#ifdef POLLRDHUP
    if (pfd.revents & POLLRDHUP)
        return true;
#endif

    if (pfd.revents & POLLIN) {
        char c;
        auto r = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);

        if (r == 0)
            return true;

        if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return true;
    }

    return false;
}

bool iequals(const std::string& a, const std::string& b) {
    return std::equal(a.begin(), a.end(),
            b.begin(), b.end(),
            [](unsigned char a, unsigned char b) { return ::tolower(a) == ::tolower(b); });
}

uint64_t human_to_freq_khz(const std::string &s) {
    // A bare number is kHz; a Hz, kHz, MHz or GHz suffix is scaled to kHz
    auto ds = s;
    double scale = 1;

    auto has_unit = [&s](const std::string& unit) {
        return s.length() > unit.length() &&
            iequals(s.substr(s.length() - unit.length()), unit);
    };

    if (has_unit("khz")) {
        ds = s.substr(0, s.length() - 3);
    } else if (has_unit("mhz")) {
        ds = s.substr(0, s.length() - 3);
        scale = 1000;
    } else if (has_unit("ghz")) {
        ds = s.substr(0, s.length() - 3);
        scale = 1000 * 1000;
    } else if (has_unit("hz")) {
        ds = s.substr(0, s.length() - 2);
        scale = 0.001;
    }

    auto v = string_to_n<double>(ds) * scale;

    if (!std::isfinite(v) || v < 0 || v > 1e12)
        throw std::runtime_error(fmt::format("invalid frequency '{}'", s));

    return static_cast<uint64_t>(std::llround(v));
}

bool regex_string_compare(const std::string& restr, const std::string& content) {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)

    int rc;
#if defined(HAVE_LIBPCRE1)
    const char *compile_error, *study_error;
    int erroroffset;
    std::ostringstream errordesc;

    pcre *re = NULL;
    pcre_extra *study = NULL;

    re = pcre_compile(restr.c_str(), 0, &compile_error, &erroroffset, NULL);

    if (re == NULL) {
        const auto e = fmt::format("could not parse PCRE regex: {} at {}",
                compile_error, erroroffset);
        throw std::runtime_error(e);
    }

    study = pcre_study(re, 0, &study_error);

    if (study_error != NULL) {
        const auto e =
            fmt::format("could not parse PCRE regex, optimization failure: {}", study_error);

        pcre_free(re);

        throw std::runtime_error(e);
    }

    int ovector[128];
    rc = pcre_exec(re, study, content.c_str(), content.length(), 0, 0, ovector, 128);

    pcre_free(re);
    pcre_free_study(study);

#elif defined(HAVE_LIBPCRE2)
    PCRE2_SIZE erroroffset;
    int errornumber;

    pcre2_code *re = NULL;
    pcre2_match_data *match_data = NULL;

    re = pcre2_compile((PCRE2_SPTR8) restr.c_str(),
       PCRE2_ZERO_TERMINATED, 0, &errornumber, &erroroffset, NULL);

    if (re == nullptr) {
        PCRE2_UCHAR buffer[256];
        pcre2_get_error_message(errornumber, buffer, sizeof(buffer));
        pcre2_code_free(re);
        const auto e = fmt::format("could not parse PCRE regex: {} at {}",
                reinterpret_cast<const char *>(buffer), erroroffset);
        throw std::runtime_error(e);
    }

    match_data = pcre2_match_data_create_from_pattern(re, NULL);
    rc = pcre2_match(re, (PCRE2_SPTR8) content.c_str(), content.length(),
            0, 0, match_data, NULL);

    pcre2_match_data_free(match_data);
    pcre2_code_free(re);
#endif

    if (rc > 0) {
        return true;
    }

#endif

    return false;

}

bool regex_valid(const std::string& restr) {
#if defined(HAVE_LIBPCRE1)
    const char *compile_error = nullptr;
    const char *study_error = nullptr;
    int erroroffset = 0;

    pcre *re = pcre_compile(restr.c_str(), 0, &compile_error, &erroroffset, nullptr);

    if (re == nullptr)
        return false;

    pcre_extra *study = pcre_study(re, 0, &study_error);

    if (study != nullptr)
        pcre_free_study(study);
    pcre_free(re);

    return study_error == nullptr;
#elif defined(HAVE_LIBPCRE2)
    PCRE2_SIZE erroroffset;
    int errornumber;

    pcre2_code *re = pcre2_compile((PCRE2_SPTR8) restr.c_str(),
       PCRE2_ZERO_TERMINATED, 0, &errornumber, &erroroffset, nullptr);

    if (re == nullptr)
        return false;

    pcre2_code_free(re);

    return true;
#else
    (void) restr;
    return true;
#endif
}

struct compiled_regex::pattern {
#if defined(HAVE_LIBPCRE1)
    pcre *re = nullptr;
    pcre_extra *study = nullptr;
#elif defined(HAVE_LIBPCRE2)
    pcre2_code *re = nullptr;
#endif

    pattern() = default;
    pattern(const pattern&) = delete;
    pattern& operator=(const pattern&) = delete;

    ~pattern() {
#if defined(HAVE_LIBPCRE1)
        if (study != nullptr)
            pcre_free_study(study);
        if (re != nullptr)
            pcre_free(re);
#elif defined(HAVE_LIBPCRE2)
        if (re != nullptr)
            pcre2_code_free(re);
#endif
    }
};

#if defined(HAVE_LIBPCRE2) && !defined(HAVE_LIBPCRE1)
struct pcre2_match_data_free_fn {
    void operator()(pcre2_match_data *md) const { pcre2_match_data_free(md); }
};

// One match data block per thread, kept for the thread's life; one offset pair is enough to
// tell whether there was a match
static pcre2_match_data *compiled_regex_match_data() {
    thread_local std::unique_ptr<pcre2_match_data, pcre2_match_data_free_fn> md;

    if (md == nullptr)
        md.reset(pcre2_match_data_create(1, nullptr));

    return md.get();
}
#endif

compiled_regex::compiled_regex(const std::string& restr) :
    re{std::make_unique<pattern>()} {
#if defined(HAVE_LIBPCRE1)
    const char *compile_error = nullptr;
    const char *study_error = nullptr;
    int erroroffset = 0;

    re->re = pcre_compile(restr.c_str(), 0, &compile_error, &erroroffset, nullptr);

    if (re->re == nullptr)
        throw std::runtime_error(fmt::format("could not parse PCRE regex: {} at {}",
                    compile_error, erroroffset));

    re->study = pcre_study(re->re, 0, &study_error);

    if (study_error != nullptr)
        throw std::runtime_error(fmt::format("could not parse PCRE regex, optimization failure: {}",
                    study_error));
#elif defined(HAVE_LIBPCRE2)
    PCRE2_SIZE erroroffset = 0;
    int errornumber = 0;

    re->re = pcre2_compile(reinterpret_cast<PCRE2_SPTR8>(restr.c_str()),
            PCRE2_ZERO_TERMINATED, 0, &errornumber, &erroroffset, nullptr);

    if (re->re == nullptr) {
        PCRE2_UCHAR buffer[256];
        pcre2_get_error_message(errornumber, buffer, sizeof(buffer));
        throw std::runtime_error(fmt::format("could not parse PCRE regex: {} at {}",
                    reinterpret_cast<const char *>(buffer), erroroffset));
    }
#else
    (void) restr;
#endif
}

compiled_regex::~compiled_regex() = default;
compiled_regex::compiled_regex(compiled_regex&&) noexcept = default;
compiled_regex& compiled_regex::operator=(compiled_regex&&) noexcept = default;

bool compiled_regex::match(std::string_view content) const {
    if (re == nullptr)
        return false;

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    // An empty view may have no data pointer, which PCRE refuses even with a length of 0
    const char *subject = content.data() != nullptr ? content.data() : "";
#endif

#if defined(HAVE_LIBPCRE1)
    // A multiple of 3, as pcre_exec wants; a pattern with more groups than fit still matches,
    // with a return of 0
    constexpr int ovector_len = 129;
    int ovector[ovector_len];

    if (content.length() > static_cast<size_t>(std::numeric_limits<int>::max()))
        return false;

    return pcre_exec(re->re, re->study, subject, static_cast<int>(content.length()),
            0, 0, ovector, ovector_len) >= 0;
#elif defined(HAVE_LIBPCRE2)
    auto md = compiled_regex_match_data();

    if (md == nullptr)
        return false;

    // 0 is a match whose groups didn't fit the match data
    return pcre2_match(re->re, reinterpret_cast<PCRE2_SPTR8>(subject), content.length(),
            0, 0, md, nullptr) >= 0;
#else
    (void) content;
    return false;
#endif
}
