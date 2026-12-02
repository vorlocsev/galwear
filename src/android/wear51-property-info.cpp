// SPDX-License-Identifier: Apache-2.0
// Host-only Android 15 property_info experiment. Never starts Android init.
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>
#include <property_info_serializer/property_info_serializer.h>
#include <property_info_parser/property_info_parser.h>

int main(int argc, char** argv) {
    using namespace android::properties;
    if (argc < 4 || argc > 8 || std::string(argv[2]) != "--strict") return 2;
    std::vector<PropertyInfoEntry> entries;
    std::vector<std::string> errors;
    for (int i = 3; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        if (!in) return 3;
        std::string text((std::istreambuf_iterator<char>(in)), {});
        if (in.bad() || text.empty() || text.size() > 4 * 1024 * 1024) return 3;
        ParsePropertyInfoFile(text, true, &entries, &errors);
        if (!errors.empty()) {
            std::cerr << "AOSP property parser rejected input index " << i-3
                      << " errors=" << errors.size() << "\n";
            return 4;
        }
    }
    if (entries.empty() || entries.size() > 65536) return 5;
    std::string data, again, error;
    const std::string context = "u:object_r:default_prop:s0";
    if (!BuildTrie(entries, context, "string", &data, &error) ||
        !BuildTrie(entries, context, "string", &again, &error)) {
        std::cerr << "AOSP BuildTrie rejected parsed entries\n";
        return 6;
    }
    if (data != again || data.size() < 24 || data.size() > 4 * 1024 * 1024) {
        std::cerr << "AOSP serialized output differs or exceeds bounds\n";
        return 6;
    }
    auto* area = reinterpret_cast<const PropertyInfoArea*>(data.data());
    if (area->size() != data.size() || area->current_version() != 1 ||
        area->minimum_supported_version() != 1) return 7;
    size_t exact = 0;
    for (const auto& entry : entries) {
        if (!entry.exact_match) continue;
        const char* found_context = nullptr;
        const char* found_type = nullptr;
        area->GetPropertyInfo(entry.name.c_str(), &found_context, &found_type);
        if (!found_context || !found_type || entry.context != found_context ||
            (!entry.type.empty() && entry.type != found_type)) return 8;
        ++exact;
    }
    if (!exact) return 9;
    const char* probe_context = nullptr;
    const char* probe_type = nullptr;
    area->GetPropertyInfo("debug.galwear.property_probe", &probe_context, &probe_type);
    if (!probe_context || !probe_type || !*probe_context || !*probe_type) return 11;
    // The runner supplies a fresh private destination.
    std::ofstream out(argv[1], std::ios::binary | std::ios::out);
    out.write(data.data(), data.size());
    out.close();
    if (!out) return 10;
    std::cout << entries.size() << " " << exact << " " << data.size() << " "
              << area->num_contexts() << " " << area->num_types() << "\n";
    std::cout << "debug.galwear.property_probe " << probe_context << " " << probe_type << "\n";
    return 0;
}
