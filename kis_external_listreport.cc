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

#include <utility>

#include "datasource_hwid.h"
#include "kis_external_listreport.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"

#include "mpack/mpack.h"
#include "mpack/mpack_cpp.h"

namespace {
    enum class field_read : uint8_t { missing, present, malformed };

    // An optional string field of a map; a present field of the wrong type, or a lookup on a
    // node that isn't a map, is malformed
    field_read read_field(mpack_tree_t *tree, mpack_node_t map, uint64_t key, std::string_view& out) {
        auto n = mpack_node_map_uint_optional(map, key);
        if (mpack_node_is_missing(n))
            return field_read::missing;

        auto len = mpack_node_data_len(n);
        if (mpack_tree_error(tree) != mpack_ok)
            return field_read::malformed;

        out = std::string_view(mpack_node_data(n), len);
        return field_read::present;
    }
}

kis_listreport decode_listreport(std::string_view in_content, uint16_t in_code) {
    using kis_external_text::capture_id_ok;
    using kis_external_text::capture_text_max_len;
    using kis_external_text::clean_capture_text;

    kis_listreport report;

    if (in_content.empty())
        return report;

    mpack_tree_raii tree;
    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree))
        return report;

    auto root = mpack_tree_root(&tree);

    report.seqno = mpack_node_u32(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO));
    if (mpack_tree_error(&tree) != mpack_ok) {
        report.seqno = 0;
        report.status = kis_listreport_status::no_seqno;
        return report;
    }

    report.status = kis_listreport_status::malformed;

    std::string_view field;

    auto r = read_field(&tree, root, KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_MSG, field);
    if (r == field_read::malformed)
        return report;
    if (r == field_read::present)
        report.msg = clean_capture_text(field);

    // List reports use 0 for success; a failure carries its reason in the msg
    if (in_code != 0) {
        if (report.msg.empty())
            report.msg = std::string(kis_listreport_default_error);
        report.status = kis_listreport_status::helper_error;
        return report;
    }

    r = read_field(&tree, root, KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_VERSION, field);
    if (r == field_read::malformed)
        return report;
    if (r == field_read::present)
        report.version = clean_capture_text(field);

    auto ifaces_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST);
    if (!mpack_node_is_missing(ifaces_n)) {
        // Bounded by the parsed tree, which is bounded by the frame
        auto ifaces_sz = mpack_node_array_length(ifaces_n);
        if (mpack_tree_error(&tree) != mpack_ok)
            return report;

        for (size_t szi = 0; szi < ifaces_sz; szi++) {
            auto iface_n = mpack_node_array_at(ifaces_n, szi);

            std::string_view ifname, ifflags, capif;

            if (read_field(&tree, iface_n, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE, ifname) ==
                    field_read::malformed)
                return report;

            if (read_field(&tree, iface_n, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_FLAGS, ifflags) ==
                    field_read::malformed)
                return report;

            auto capif_r = read_field(&tree, iface_n, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CAPIFACE, capif);
            if (capif_r == field_read::malformed)
                return report;

            // An interface that couldn't be opened by the name it was listed under isn't offered
            if (!capture_id_ok(ifname, capture_text_max_len) || !capture_id_ok(ifflags, capture_text_max_len) ||
                    !capture_id_ok(capif, capture_text_max_len)) {
                report.n_refused++;
                continue;
            }

            kis_listreport_iface intf;
            intf.iface = std::string(ifname);
            intf.flags = std::string(ifflags);

            if (capif_r == field_read::present)
                intf.capif = std::string(capif);

            std::string_view hw;
            auto hw_r = read_field(&tree, iface_n, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW, hw);
            if (hw_r == field_read::malformed)
                return report;
            if (hw_r == field_read::present)
                intf.hardware = clean_capture_text(hw);

            // Only groups rows, so a bad one is dropped instead of failing the report; the type is
            // checked first because a failed read leaves the whole tree in error
            auto hwid_n = mpack_node_map_uint_optional(iface_n, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HWID);
            if (mpack_tree_error(&tree) != mpack_ok)
                return report;
            if (!mpack_node_is_missing(hwid_n)) {
                if (mpack_node_type(hwid_n) == mpack_type_str &&
                        datasource_hwid::hw_id_ok(std::string_view(mpack_node_data(hwid_n), mpack_node_data_len(hwid_n))))
                    intf.hw_id = std::string(mpack_node_data(hwid_n), mpack_node_data_len(hwid_n));
                else
                    report.n_hwid_ignored++;
            }

            report.ifaces.push_back(std::move(intf));
        }
    }

    report.status = kis_listreport_status::ok;
    return report;
}
