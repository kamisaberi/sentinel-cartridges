#include "cartridge_wire.hpp"
#include <century/century.hpp>

namespace {

using namespace sentinel::cartridges;
namespace c = sentinel::century;

const SentinelHostInterface* g_host = nullptr;

int plugin_init(const SentinelHostInterface* host_iface) {
    g_host = host_iface;
    if (g_host && g_host->log_message) {
        g_host->log_message(1, "EnergyNuclearCartridge",
                            "Loaded P23,P37,P52,P53,P60,P67,P74-P78 ABI Cartridge.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA02U, 950U, "ENG_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 23: if (f.param_count >= 2U) ok = c::tier4::p23_fusion_mhd_safe(f.params[0], f.params[1]); break;
        case 37: if (f.param_count >= 2U) ok = c::tier3::p37_smr_decay_heat_safe(f.params[0], f.params[1]); break;
        case 52: if (f.param_count >= 2U) ok = c::tier3::p52_lunar_fission_safe(f.params[0], f.params[1]); break;
        case 53: if (f.param_count >= 3U) ok = c::tier1::p53_uhv_gis_safe(f.params[0], f.params[1], f.params[2]); break;
        case 60: if (f.param_count >= 3U) ok = c::tier1::p60_sco2_brayton_safe(f.params[0], f.params[1], f.params[2]); break;
        case 67: if (f.param_count >= 1U) ok = c::tier1::p67_smes_quench_safe(f.params[0]); break;
        case 74: if (f.param_count >= 2U) ok = c::tier4::p74_msr_freeze_valve_safe(f.params[0], f.params[1]); break;
        case 75: if (f.param_count >= 2U) ok = c::tier1::p75_spallation_target_safe(f.params[0], f.params[1]); break;
        case 76: if (f.param_count >= 3U) ok = c::tier1::p76_icf_symmetry_safe(f.params[0], f.params[1], f.params[2]); break;
        case 77: if (f.param_count >= 2U) ok = c::tier1::p77_srf_cavity_safe(f.params[0], f.params[1]); break;
        case 78: if (f.param_count >= 2U) ok = c::tier3::p78_spent_fuel_pool_safe(f.params[0], f.params[1]); break;
        default:
            reject(res, 0xCA02U, 900U, "ENG_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "ENG_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_eng_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.energy_nuclear",
    "Energy, Fusion, SMR & UHV Grid Cartridge (P23,P37,P52,P53,P60,P67,P74-P78)",
    "1.0.0",
    "CENTURY_ENERGY",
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