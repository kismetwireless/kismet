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

#ifndef __JSON_ADAPTER_H__
#define __JSON_ADAPTER_H__

#include "config.h"

#include <optional>
#include <type_traits>

#include "entrytracker.h"
#include "globalregistry.h"
#include "trackedelement.h"
#include "devicetracker_component.h"

// Standard JSON serialization adapter; will form complete JSON objects out
// of the input objects.  Best connected to a chainbuf output stream via a
// buffer_handler_ostream_buf or similar
namespace json_adapter {

std::string sanitize_string(const std::string& in) noexcept;
std::size_t sanitize_extra_space(const std::string& in) noexcept;

namespace detail {

using rename_map = tracker_element_serializer::rename_map;
struct seenby_cache;
struct serialization_cache {
    ankerl::unordered_dense::map<uint16_t, std::string> keys;
    std::shared_ptr<seenby_cache> seenby;
};

inline std::string original_name(const std::string& name) {
    return name;
}

inline std::string translated_name(const std::string& name) {
    return multi_replace_all(name, ".", "_");
}

// Maps and summaries use the same naming rules. Only registered names are
// stable by id. Aliases, placeholders and renames can differ in every row.
template <typename Permuter>
void write_key(std::ostream& stream, serialization_cache& cache, uint16_t id, const shared_tracker_element& field,
        const std::shared_ptr<rename_map>& names, Permuter& permute, bool pretty, const std::string& indent) {
    std::string name;
    if (names) {
        auto it = names->find(field);
        if (it != names->end())
            name = it->second->rename;
    }

    if (name.empty()) {
        if (field->get_type() == tracker_type::tracker_placeholder_missing)
            name = static_cast<tracker_element_placeholder *>(field.get())->get_name();
        else if (field->get_type() == tracker_type::tracker_alias)
            name = static_cast<tracker_element_alias *>(field.get())->get_alias_name();
    }

    if (name.empty()) {
        auto tracker = Globalreg::globalreg->entrytracker;
        // A caller-supplied transform may be stateful. Apply it on every occurrence.
        if constexpr (std::is_same_v<Permuter, decltype(&original_name)>) {
            if (!pretty && (permute == original_name || permute == translated_name)) {
                auto it = cache.keys.find(id);
                if (it != cache.keys.end()) {
                    stream << it->second;
                    return;
                }

                name = tracker->get_field_name(id);
                auto key = fmt::format("\"{}\": ", sanitize_string(permute(name)));
                stream << key;
                // A plugin can register this id before the next row.
                if (name != entry_tracker::unknown_field_name)
                    cache.keys.emplace(id, std::move(key));
                return;
            }
        }
        name = tracker->get_field_name(id);
    }

    name = sanitize_string(permute(name));
    if (pretty) {
        stream << indent << "\"description." << name << "\": \""
               << sanitize_string(field->get_type_as_string()) << ", "
               << sanitize_string(Globalreg::globalreg->entrytracker->get_field_description(id)) << "\",\r\n";
    }
    stream << indent << "\"" << name << "\": ";
}

void write_numbers(std::ostream& stream, const tracker_element_vector_double& values);
bool write_seenby(std::ostream& stream, serialization_cache& cache, uint16_t alias_id,
        const shared_tracker_element& source);

template <typename Permuter>
void pack_element(std::ostream &stream, serialization_cache& cache, shared_tracker_element e,
        std::shared_ptr<rename_map> name_map, bool prettyprint, unsigned int depth, Permuter name_permuter,
        bool summary_field = false, bool source_child = false) {

    std::string indent;
    std::string ppendl;

    if (e == nullptr) {
        return;
    }
    
    if (prettyprint) {
        indent = std::string(depth, ' ');
        ppendl = "\r\n";
    }

    serializer_scope s(e, name_map);

    // Renames are keyed by element, and apply to the fields a summary picked (the children of
    // a summary mapvec).  Below such a field the same element can show up again, e.g. through
    // an alias, and must keep its own name there, so don't pass the renames further down.
    auto sub_map = summary_field ? nullptr : name_map;
    
    bool prepend_comma = false;

    bool as_vector, as_key_vector;

    float_numerical_string<double> dblstr;

    // If we're serializing an alias, remap as the aliased element.  It belongs to another
    // object, such as the datasource behind a device's seen-by record, which guards its
    // fields with its own lock; its pre_serialize takes that lock.  Lock order is the
    // device, then the aliased object, so its lock must never be held while taking a device.
    std::optional<serializer_scope> alias_scope;
    uint16_t alias_id = 0;

    if (e->get_type() == tracker_type::tracker_alias) {
        alias_id = e->get_id();
        e = static_cast<tracker_element_alias *>(e.get())->get();

        if (e == nullptr) {
            return;
        }

        alias_scope.emplace(e, nullptr);
    }

    if (e->is_stringable()) {
        if (e->needs_quotes())
            stream << "\"" << sanitize_string(e->as_string()) << "\"";
        else
            stream << sanitize_string(e->as_string());
    } else {
        switch (e->get_type()) {
            case tracker_type::tracker_vector:
                stream << ppendl << indent << "[" << ppendl;

                prepend_comma = false;

                for (auto i : *static_cast<tracker_element_vector *>(e.get())) {
                    if (i == NULL)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (prettyprint)
                        stream << indent;

                    pack_element(stream, cache, i, sub_map, prettyprint, depth + 1, name_permuter);
                }
                stream << ppendl << indent << "]";
                break;
            case tracker_type::tracker_vector_double:
                // Unformatted writes would skip any padding on the first insertion.
                if (!prettyprint && stream.width() == 0) {
                    write_numbers(stream, *static_cast<tracker_element_vector_double *>(e.get()));
                    break;
                }
                stream << ppendl << indent << "[" << ppendl;

                prepend_comma = false;

                for (auto i : *static_cast<tracker_element_vector_double *>(e.get())) {
                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (prettyprint)
                        stream << indent;

                    // Integral values outside the long long range would overflow the cast
                    if (std::isnan(i) || std::isinf(i))
                        stream << "0";
                    else if (floor(i) == i && std::fabs(i) < 9.2e18)
                        stream << fmt::format("{}", (long long) i);
                    else
                        stream << fmt::format("{:f}", i);
                }
                stream << ppendl << indent << "]";
                break;
            case tracker_type::tracker_vector_string:
                stream << ppendl << indent << "[" << ppendl;

                prepend_comma = false;

                for (auto i : *static_cast<tracker_element_vector_string *>(e.get())) {
                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (prettyprint)
                        stream << indent;

                    stream << "\"" << sanitize_string(i) << "\"";
                }
                stream << ppendl << indent << "]";
                break;
            case tracker_type::tracker_map:
                // Check the source or its immediate children only after their
                // normal serialization hooks have locked and refreshed them.
                if constexpr (std::is_same_v<Permuter, decltype(&original_name)>) {
                    if ((alias_id || source_child) && name_permuter == original_name &&
                            !prettyprint && (!sub_map || sub_map->empty()) &&
                            write_seenby(stream, cache, alias_id, e))
                        return;
                }
                as_vector = static_cast<tracker_element_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_map *>(e.get())) {
                    if (i.second == NULL)
                        continue;

                    if (prepend_comma) {
                        stream << "," << ppendl;

                        if (prettyprint)
                            stream << ppendl;
                    }

                    prepend_comma = true;

                    if (!as_vector)
                        write_key(stream, cache, i.first, i.second, sub_map, name_permuter, prettyprint, indent);

                    pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);

                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_int_map:
                as_vector = static_cast<tracker_element_int_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_int_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *(std::static_pointer_cast<tracker_element_int_map>(e))) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        // Integer dictionary keys in json are still quoted as strings
                        stream << indent << "\"" << i.first << "\"";

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_mac_map:
            case tracker_type::tracker_macfilter_map: {
                // The hashed and the ordered (filter) mac maps are different containers
                auto pack_mac_map = [&](auto *m) {
                    as_vector = m->as_vector();
                    as_key_vector = m->as_key_vector();

                    if (as_vector || as_key_vector)
                        stream << ppendl << indent << "[" << ppendl;
                    else
                        stream << ppendl << indent << "{" << ppendl;

                    prepend_comma = false;
                    for (auto i : *m) {
                        if (i.second == nullptr && !as_key_vector)
                            continue;

                        if (prepend_comma)
                            stream << "," << ppendl;
                        prepend_comma = true;

                        if (!as_vector) {
                            // Mac keys are strings and we push only the mac not the mask */
                            stream << indent << "\"" << i.first << "\"";

                            if (!as_key_vector)
                                stream << ": ";
                        }

                        if (!as_key_vector) {
                            pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                        }
                    }

                    if (as_vector || as_key_vector)
                        stream << ppendl << indent << "]";
                    else
                        stream << ppendl << indent << "}";
                };

                if (e->get_type() == tracker_type::tracker_mac_map)
                    pack_mac_map(static_cast<tracker_element_mac_map *>(e.get()));
                else
                    pack_mac_map(static_cast<tracker_element_macfilter_map *>(e.get()));

                break;
            }
            case tracker_type::tracker_uuid_map:
                as_vector = static_cast<tracker_element_uuid_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_uuid_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_uuid_map *>(e.get())) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        // Mac keys are strings and we push only the mac not the mask */
                        stream << indent << "\"" << i.first << "\"";

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_string_map:
                as_vector = static_cast<tracker_element_string_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_string_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_string_map *>(e.get())) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        stream << indent << "\"" << json_adapter::sanitize_string(i.first) << "\"";

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_double_map:
                as_vector = static_cast<tracker_element_double_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_double_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_double_map *>(e.get())) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        // Double keys are handled as strings in json
                        if (std::isnan(i.first) || std::isinf(i.first)) {
                            stream << indent << "\"0\"";
                        } else if (floor(i.first) == i.first)  {
                            // Formatted directly so std::fixed and precision don't stick to the stream
                            stream << indent << "\"" << fmt::format("{:.0f}", i.first) << "\"";
                        } else {
                            stream << indent << "\"" << fmt::format("{:f}", i.first) << "\"";
                        }

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << indent << "}";

                break;
            case tracker_type::tracker_hashkey_map:
                as_vector = static_cast<tracker_element_hashkey_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_hashkey_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i: *static_cast<tracker_element_hashkey_map *>(e.get())) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        // Hash keys are integers, handled as strings in json
                        stream << indent << "\"" << (long) i.first << "\"";

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_double_map_double:
                as_vector = static_cast<tracker_element_double_map_double *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_double_map_double *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_double_map_double *>(e.get())) {
                    if (prepend_comma)
                        stream << "," << ppendl;

                    prepend_comma = true;

                    if (!as_vector) {
                        // Double keys are handled as strings in json
                        if (std::isnan(i.first) || std::isinf(i.first)) {
                            stream << indent << "\"0\"";
                        } else if (floor(i.first) == i.first && std::fabs(i.first) < 9.2e18)  {
                            stream << indent << "\"" << (long long) i.first << "\"";
                        } else if (floor(i.first) == i.first) {
                            stream << indent << "\"" << fmt::format("{:.0f}", i.first) << "\"";
                        } else {
                            // Formatted directly so std::fixed doesn't stick to the stream
                            stream << indent << "\"" << fmt::format("{:f}", i.first) << "\"";
                        }

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        if (std::isnan(i.second) || std::isinf(i.second))
                            stream << "0";
                        else if (floor(i.second) == i.second && std::fabs(i.second) < 9.2e18)
                            stream << fmt::format("{}", (long long) i.second);
                        else
                            stream << fmt::format("{:f}", i.second);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_key_map:
                as_vector = static_cast<tracker_element_device_key_map *>(e.get())->as_vector();
                as_key_vector = static_cast<tracker_element_device_key_map *>(e.get())->as_key_vector();

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "[" << ppendl;
                else
                    stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_device_key_map *>(e.get())) {
                    if (i.second == nullptr && !as_key_vector)
                        continue;

                    if (prepend_comma)
                        stream << "," << ppendl;
                    prepend_comma = true;

                    if (!as_vector) {
                        // Keymap keys are handled as strings
                        stream << indent << "\"" << i.first << "\"";

                        if (!as_key_vector)
                            stream << ": ";
                    }

                    if (!as_key_vector) {
                        pack_element(stream, cache, i.second, sub_map, prettyprint, depth + 1, name_permuter);
                    }
                }

                if (as_vector || as_key_vector)
                    stream << ppendl << indent << "]";
                else
                    stream << ppendl << indent << "}";

                break;
            case tracker_type::tracker_pair_double:
                stream << "[" << 
                    dblstr.as_string(std::get<0>(static_cast<tracker_element_pair_double *>(e.get())->get()))
                    << ", " << 
                    dblstr.as_string(std::get<1>(static_cast<tracker_element_pair_double *>(e.get())->get()))
                    << "]"; 
                break;
            case tracker_type::tracker_summary_mapvec:
                // _MSG_DEBUG("serializing mapvec {}", static_cast<tracker_element_mapvec*>(e.get())->size());
                stream << ppendl << indent << "{" << ppendl;

                prepend_comma = false;
                for (auto i : *static_cast<tracker_element_mapvec*>(e.get())) {
                    if (i == NULL) {
                        // _MSG_DEBUG("mapvec skipping null");
                        continue;
                    }

                    if (prepend_comma) {
                        stream << "," << ppendl;

                        if (prettyprint)
                            stream << ppendl;
                    }

                    prepend_comma = true;

                    write_key(stream, cache, i->get_id(), i, name_map, name_permuter, prettyprint, indent);

                    pack_element(stream, cache, i, name_map, prettyprint, depth + 1, name_permuter, true);
                }

                stream << ppendl << indent << "}";

                break;
            default:
                break;
        }
    }

}

}

// No cached data is shared between responses.
template <typename Permuter = decltype(&detail::original_name)>
void pack(std::ostream &stream, shared_tracker_element e,
        std::shared_ptr<tracker_element_serializer::rename_map> name_map = nullptr,
        bool prettyprint = false, unsigned int depth = 0, Permuter name_permuter = detail::original_name,
        bool summary_field = false) {
    detail::serialization_cache cache;
    detail::pack_element(stream, cache, e, name_map, prettyprint, depth, name_permuter, summary_field);
}

class serializer : public tracker_element_serializer {
public:
    serializer() :
        tracker_element_serializer() { }

    virtual int serialize(shared_tracker_element in_elem, std::ostream &stream,
            std::shared_ptr<rename_map> name_map = nullptr) override;
};

};

namespace translated_adapter {

class serializer : public tracker_element_serializer {
public:
    serializer() :
        tracker_element_serializer() { }

    virtual int serialize(shared_tracker_element in_elem, std::ostream &stream,
            std::shared_ptr<rename_map> name_map = nullptr) override {
        json_adapter::pack(stream, in_elem, name_map, false, 0, json_adapter::detail::translated_name);
        return 0;
    }
};

};


// "ELK-style" JSON adapter.  This will behave the same as the normal JSON
// serializer with a few important differences:  
// 1. If the top-level object *is a vector type*, it will serialize each 
// member of the vector independently as a complete JSON object separated 
// by newlines.  This allows for a 'streamed' JSON output which will not 
// require loading the entire object into RAM.
// 2. To avoid conflicts with the ELK interpretation of field names, all 
// dots are converted to underscores
namespace ek_json_adapter {

class serializer : public tracker_element_serializer {
public:
    serializer() :
        tracker_element_serializer() { }

    virtual int serialize(shared_tracker_element in_elem, std::ostream &stream,
            std::shared_ptr<rename_map> name_map = nullptr) override {
        kis_lock_guard<kis_mutex> lk(mutex, "ek_json serialize");

        json_adapter::detail::serialization_cache cache;
        if (in_elem->get_type() == tracker_type::tracker_vector) {
            for (auto i : *(std::static_pointer_cast<tracker_element_vector>(in_elem))) {
                if (i == nullptr)
                    continue;

                json_adapter::detail::pack_element(stream, cache, i, name_map, false, 0, json_adapter::detail::translated_name);
                stream << "\n";
            }
        } else {
            json_adapter::detail::pack_element(stream, cache, in_elem, name_map, false, 0, json_adapter::detail::translated_name);
            stream << "\n";
        }

        return 0;
    }
};

}

// Iterative JSON
// The 'old' ekjson format, iterative json converts all *vector objects* into *an object per
// newline*.  This retains the existing kismet names for fields.
namespace it_json_adapter {
class serializer : public tracker_element_serializer {
public:
    serializer() :
        tracker_element_serializer() { }

    virtual int serialize(shared_tracker_element in_elem, std::ostream &stream,
            std::shared_ptr<rename_map> name_map = nullptr) override {
        kis_lock_guard<kis_mutex> lk(mutex, "it_json serialize");

        json_adapter::detail::serialization_cache cache;
        if (in_elem->get_type() == tracker_type::tracker_vector) {
            for (auto i : *(std::static_pointer_cast<tracker_element_vector>(in_elem))) {
                json_adapter::detail::pack_element(stream, cache, i, name_map, false, 0, json_adapter::detail::original_name);
                stream << "\n";
            }
        } else {
            json_adapter::detail::pack_element(stream, cache, in_elem, name_map, false, 0, json_adapter::detail::original_name);
            stream << "\n";
        }

        return 1;
    }
};

}

// "Pretty" JSON adapter.  This will include metadata about the fields, and format
// it to be human readable.
namespace pretty_json_adapter {

class serializer : public tracker_element_serializer {
public:
    serializer() :
        tracker_element_serializer() { }

    virtual int serialize(shared_tracker_element in_elem, std::ostream &stream,
            std::shared_ptr<rename_map> name_map = nullptr) override {
        // Call the packer in pretty mode
        json_adapter::pack(stream, in_elem, name_map, true, 1);

        return 1;
    }

};

}

#endif
