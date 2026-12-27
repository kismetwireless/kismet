/* What the web server answers when reading a request fails: each of beast's request parse
 * errors is a 400, the header limits a 431 and the body limit a 413; everything else closes
 * quietly, including beast's other http errors, a timeout, end of stream, an aborted read, a
 * truncated TLS stream, and a code of another category with a parse error's value.
 *
 *   tools/unit.sh <tree> test/httpd_param_errors/read_error_test.cc --libs "-lssl -lcrypto"
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <system_error>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/beast/core/error.hpp>
#include <boost/beast/http/error.hpp>

#include "kis_net_httpd_read_error.h"

namespace {

int failures = 0;

const char *reply_name(read_error_reply r) {
    switch (r) {
        case read_error_reply::close: return "close";
        case read_error_reply::bad_request: return "bad_request";
        case read_error_reply::header_too_large: return "header_too_large";
        case read_error_reply::body_too_large: return "body_too_large";
    }
    return "?";
}

void expect(const boost::system::error_code& ec, read_error_reply want, const char *label) {
    const auto got = read_error_reply_for(ec);
    if (got != want) {
        fprintf(stderr, "FAIL %s (%s %d): wanted %s, got %s\n", label, ec.category().name(), ec.value(),
                reply_name(want), reply_name(got));
        failures++;
    }
}

}

int main() {
    using boost::beast::http::error;
    using boost::beast::http::make_error_code;

    const std::pair<error, read_error_reply> table[] = {
        {error::end_of_stream, read_error_reply::close},
        {error::partial_message, read_error_reply::close},
        {error::need_more, read_error_reply::close},
        {error::unexpected_body, read_error_reply::close},
        {error::need_buffer, read_error_reply::close},
        {error::end_of_chunk, read_error_reply::close},
        {error::buffer_overflow, read_error_reply::close},
        {error::header_limit, read_error_reply::header_too_large},
        {error::body_limit, read_error_reply::body_too_large},
        {error::bad_alloc, read_error_reply::close},
        {error::bad_line_ending, read_error_reply::bad_request},
        {error::bad_method, read_error_reply::bad_request},
        {error::bad_target, read_error_reply::bad_request},
        {error::bad_version, read_error_reply::bad_request},
        {error::bad_status, read_error_reply::close},
        {error::bad_reason, read_error_reply::close},
        {error::bad_field, read_error_reply::bad_request},
        {error::bad_value, read_error_reply::bad_request},
        {error::bad_content_length, read_error_reply::bad_request},
        {error::bad_transfer_encoding, read_error_reply::bad_request},
        {error::bad_chunk, read_error_reply::bad_request},
        {error::bad_chunk_extension, read_error_reply::bad_request},
        {error::bad_obs_fold, read_error_reply::bad_request},
        {error::multiple_content_length, read_error_reply::bad_request},
        {error::stale_parser, read_error_reply::close},
        {error::short_read, read_error_reply::close},
        {error::header_field_name_too_large, read_error_reply::header_too_large},
        {error::header_field_value_too_large, read_error_reply::header_too_large},
    };

    // The table covers every enumerator, in order, so a new one in beast fails here
    int expected_value = static_cast<int>(error::end_of_stream);
    for (const auto& [e, want] : table) {
        if (static_cast<int>(e) != expected_value) {
            fprintf(stderr, "FAIL table not in enum order at %d\n", static_cast<int>(e));
            failures++;
        }
        expected_value = static_cast<int>(e) + 1;

        const auto ec = make_error_code(e);
        expect(ec, want, ec.message().c_str());
    }
    if (expected_value - 1 != static_cast<int>(error::header_field_value_too_large)) {
        fprintf(stderr, "FAIL table does not end at the last enumerator\n");
        failures++;
    }

    // Values past the enum, in beast's own category
    expect(boost::system::error_code(0, make_error_code(error::bad_method).category()), read_error_reply::close,
            "http category value 0");
    expect(boost::system::error_code(static_cast<int>(error::header_field_value_too_large) + 1,
                make_error_code(error::bad_method).category()), read_error_reply::close, "http category past the end");
    expect(boost::system::error_code(-1, make_error_code(error::bad_method).category()), read_error_reply::close,
            "http category -1");

    expect(boost::system::error_code{}, read_error_reply::close, "no error");
    expect(boost::asio::error::eof, read_error_reply::close, "asio eof");
    expect(boost::asio::error::operation_aborted, read_error_reply::close, "asio operation_aborted");
    expect(boost::asio::error::connection_reset, read_error_reply::close, "asio connection_reset");
    expect(boost::beast::error::timeout, read_error_reply::close, "beast timeout");
    expect(boost::asio::ssl::error::stream_truncated, read_error_reply::close, "ssl stream_truncated");

    // The values of parse errors and limits in other categories
    for (const auto e : {error::bad_method, error::bad_version, error::header_limit, error::body_limit}) {
        const int v = static_cast<int>(e);
        expect(boost::system::error_code(v, boost::system::generic_category()), read_error_reply::close,
                "generic category, parse error value");
        expect(boost::system::error_code(v, boost::system::system_category()), read_error_reply::close,
                "system category, parse error value");
        expect(boost::system::error_code(v, boost::asio::error::get_misc_category()), read_error_reply::close,
                "asio misc category, parse error value");
        expect(boost::system::error_code(v, boost::asio::ssl::error::get_stream_category()), read_error_reply::close,
                "ssl stream category, parse error value");
        expect(boost::system::error_code(std::error_code(v, std::generic_category())), read_error_reply::close,
                "std generic category, parse error value");
    }

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("read_error_test: all passed\n");
    return 0;
}
