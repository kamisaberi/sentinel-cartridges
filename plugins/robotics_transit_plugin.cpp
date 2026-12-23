#include "cartridge_wire.hpp"
#include <century/century.hpp>

namespace {

using namespace sentinel::cartridges;
namespace c = sentinel::century;

const SentinelHostInterface* g_host = nullptr;

int plugin_init(const SentinelHostInterface* host_iface) {
    g_host = host_iface;
    if (g_host && g_host->log_message) {
        g_host->log_message(1, "RoboticsTransitCartridge",
                            "Loaded P25,P38,P46,P47,P58,P65,P84-P89 ABI Cartridge.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA04U, 950U, "ROB_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 25: if (f.param_count >= 2U) ok = c::tier2::p25_etcs_headway_safe(f.params[0], f.params[1]); break;
        case 38: if (f.param_count >= 2U) ok = c::tier2::p38_crane_sway_safe(f.params[0], f.params[1]); break;
        case 46: if (f.param_count >= 2U) ok = c::tier4::p46_telesurgical_tdpa_safe(f.params[0], f.params[1]); break;
        case 47: if (f.param_count >= 2U) ok = c::tier2::p47_hyperloop_safe(f.params[0], f.params[1]); break;
        case 58: if (f.param_count >= 2U) ok = c::tier2::p58_icebreaker_safe(f.params[0], f.params[1]); break;
        case 65: if (f.param_count >= 5U) ok = c::tier1::p65_submarine_quieting_safe(f.params[0], f.params[1], f.params[2], f.params[3], f.params[4]); break;
        case 84: if (f.param_count >= 1U) ok = c::tier2::p84_hydrofoil_safe(f.params[0]); break;
        case 85: if (f.param_count >= 4U) ok = c::tier2::p85_tbm_rankine_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 86: if (f.param_count >= 1U) ok = c::tier2::p86_straddle_carrier_safe(f.params[0]); break;
        case 87: if (f.param_count >= 2U) ok = c::tier2::p87_ecp_brake_safe(f.params[0], f.params[1]); break;
        case 88: if (f.param_count >= 1U) ok = c::tier4::p88_vent_sampler_safe(f.params[0]); break;
        case 89: if (f.param_count >= 2U) ok = c::tier1::p89_maglev_dq_phase_safe(f.params[0], f.params[1]); break;
        default:
            reject(res, 0xCA04U, 900U, "ROB_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "ROB_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_rob_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.robotics_transit",
    "Robotics, Rail, Maritime & Tunneling Cartridge (12 Pillars)",
    "1.0.0",
    "CENTURY_ROBOTICS",
    0U,
    0U,
    plugin_init,
    plugin_shutdown,
    plugin_dissect
};

} // namespace

extern "C" ARY_SDK_API const SentinelPluginDescriptor* sentinel_plugin_get_descriptor(void) {
    return &g_descriptor;
}