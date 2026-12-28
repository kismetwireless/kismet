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

#ifndef __KIS_EXTERNAL_UUID_H__
#define __KIS_EXTERNAL_UUID_H__

#include "config.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "util.h"
#include "uuid.h"

// Source UUIDs a capture tool reports; pure, links only util and uuid
namespace kis_external_uuid {
    // Enough of a bad UUID to recognize it in the log
    constexpr size_t reported_uuid_log_len = 64;

    // True when the UUID parsed and isn't all zero; all-zero UUIDs would collide between sources
    inline bool usable(const uuid& in_uuid) {
        return !in_uuid.error && !(in_uuid == uuid{});
    }

    struct reported {
        // Set only when the UUID is usable
        std::optional<uuid> value;

        // Why a UUID that was sent isn't used, for the log; empty when it is, or when none was sent
        std::string problem;
    };

    // Empty text is no UUID; text that doesn't parse, or parses to all zero, is refused with a reason
    inline reported check_reported(std::string_view in_text) {
        if (in_text.empty())
            return {};

        uuid u{std::string(in_text)};

        if (u.error)
            return {std::nullopt, "a malformed UUID '" + munge_to_display(in_text, reported_uuid_log_len) + "'"};

        if (!usable(u))
            return {std::nullopt, "an all-zero UUID"};

        return {u, {}};
    }
}

#endif
