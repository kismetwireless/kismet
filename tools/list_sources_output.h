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

#ifndef __LIST_SOURCES_OUTPUT_H__
#define __LIST_SOURCES_OUTPUT_H__

#include "config.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "list_sources_run.h"

// What kismet_list_sources prints, from the per-tool results; pure.
namespace list_sources {
    // No server, so no source uses any interface; the web UI treats this UUID as free
    constexpr std::string_view unused_uuid = "00000000-0000-0000-0000-000000000000";

    // Bound on each piece of capture tool text shown on a terminal, as --list uses
    constexpr size_t display_text_max = 512;

    // Capture tool text made safe for a terminal: controls, escape sequences, bidi and
    // zero-width marks and invalid bytes are written as \uXXXX or \xNN, cut at display_text_max
    std::string display_text(std::string_view in);

    // Drops interfaces whose name or capture interface is excluded, as the server's
    // kismet.sources.mask_interface does (exact match)
    void drop_excluded_interfaces(helper_result& result, const std::vector<std::string>& excluded);

    // The /datasource/list_interfaces array: one object per interface, in result order
    std::string render_json(const std::vector<helper_result>& results);

    // The default output: interfaces grouped by source type, with the source line to use, then
    // the types without devices and the problems
    std::string render_human(const std::vector<helper_result>& results, bool verbose);

    // Per-tool status for stderr with --json: problems, or every tool when verbose
    std::string render_status(const std::vector<helper_result>& results, bool verbose);
}

#endif
