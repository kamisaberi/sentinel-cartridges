#pragma once

#include "sentinel/sdk/abi.hpp"

#include <dlfcn.h>
#include <filesystem>
#include <string>
#include <vector>

namespace sentinel::cartridges {

struct DiscoveredCartridge {
    std::string plugin_id;
    std::string plugin_name;
    std::string target_protocol;
    std::string so_path;
};

// Safely scans /usr/local/lib/sentinel-cartridges/*/ and verifies each ARYOSDK1 plugin descriptor
[[nodiscard]] inline std::vector<DiscoveredCartridge> discover_installed_cartridges(
    const std::string& root_dir = "/usr/local/lib/sentinel-cartridges")
{
    namespace fs = std::filesystem;
    std::vector<DiscoveredCartridge> found;

    std::error_code ec;
    if (!fs::exists(root_dir, ec) || !fs::is_directory(root_dir, ec)) {
        return found;
    }

    for (const auto& entry : fs::recursive_directory_iterator(root_dir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec) || entry.path().extension() != ".so") continue;

        void* handle = dlopen(entry.path().c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!handle) continue;

        using GetDescFn = const SentinelPluginDescriptor* (*)(void);
        auto get_desc = reinterpret_cast<GetDescFn>(dlsym(handle, "sentinel_plugin_get_descriptor"));
        if (get_desc) {
            const auto* desc = get_desc();
            if (desc && desc->magic == SENTINEL_SDK_MAGIC && desc->plugin_id) {
                DiscoveredCartridge info;
                info.plugin_id       = desc->plugin_id;
                info.plugin_name     = desc->plugin_name ? desc->plugin_name : "";
                info.target_protocol = desc->target_protocol ? desc->target_protocol : "";
                info.so_path         = entry.path().string();
                found.push_back(std::move(info));
            }
        }
        dlclose(handle);
    }
    return found;
}

} // namespace sentinel::cartridges