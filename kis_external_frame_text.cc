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

#include "kis_external_frame_text.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"

#include "mpack/mpack.h"
#include "mpack/mpack_cpp.h"

std::optional<std::string_view> kis_external_frame_text(std::string_view content, uint64_t field) {
    if (content.empty())
        return std::nullopt;

    mpack_tree_raii tree;
    mpack_tree_init_data(&tree, content.data(), content.size());

    if (!mpack_tree_try_parse(&tree))
        return std::nullopt;

    auto root = mpack_tree_root(&tree);
    auto n = mpack_node_map_uint_optional(root, field);
    if (mpack_tree_error(&tree) != mpack_ok)
        return std::nullopt;

    if (mpack_node_is_missing(n))
        return std::string_view();

    // Strings of a tree read in place point into content, so the view outlives the tree
    const char *s = mpack_node_str(n);
    const size_t len = mpack_node_data_len(n);
    if (mpack_tree_error(&tree) != mpack_ok || (s == nullptr && len != 0))
        return std::nullopt;

    if (s == nullptr)
        return std::string_view();

    return std::string_view(s, len);
}

std::optional<std::string> kis_external_error_text_v3(std::string_view content) {
    const auto text = kis_external_frame_text(content, KIS_EXTERNAL_V3_ERROR_FIELD_STRING);

    if (!text)
        return std::nullopt;

    return kis_external_text::clean_capture_text(*text);
}
