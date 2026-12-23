#include "cartridge_wire.hpp"
#include <century/century.hpp>

namespace {

using namespace sentinel::cartridges;
namespace c = sentinel::century;

const SentinelHostInterface* g_host = nullptr;

int plugin_init(const SentinelHostInterface* host_iface) {
    g_host = host_iface;
    if (g_host && g_host->log_message) {
        g_host->log_message(1, "AerospaceOrbitalCartridge",
                            "Loaded P13,P19,P20,P24,P28,P30,P32,P35,P40,P44,P49,P54,P56,P59,P62,P63,P79-P83.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA03U, 950U, "AERO_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 13: {
            uint32_t n = 0, faults = 0, acks = 0;
            if (f.param_count >= 3U && to_u32(f.params[0], n) &&
                to_u32(f.params[1], faults) && to_u32(f.params[2], acks)) {
                ok = c::tier4::p13_abft_quorum_safe(n, faults, acks);
            }
            break;
        }
        case 19: if (f.param_count >= 1U) ok = c::tier4::p19_lasercom_pointing_safe(f.params[0]); break;
        case 20: if (f.param_count >= 2U) ok = c::tier4::p20_evtol_envelope_safe(f.params[0], f.params[1]); break;
        case 24: if (f.param_count >= 3U) ok = c::tier1::p24_scramjet_unstart_safe(f.params[0], f.params[1], f.params[2]); break;
        case 28: if (f.param_count >= 2U) ok = c::tier3::p28_cdm_conjunction_safe(f.params[0], f.params[1]); break;
        case 30: if (f.param_count >= 2U) ok = c::tier4::p30_sbsp_beam_safe(f.params[0], f.params[1]); break;
        case 32: if (f.param_count >= 2U) ok = c::tier4::p32_ntp_core_safe(f.params[0], f.params[1]); break;
        case 35: if (f.param_count >= 2U) ok = c::tier3::p35_planetary_defense_safe(f.params[0], f.params[1]); break;
        case 40: if (f.param_count >= 2U) ok = c::tier4::p40_eclss_atmosphere_safe(f.params[0], f.params[1]); break;
        case 44: if (f.param_count >= 2U) ok = c::tier3::p44_lander_descent_safe(f.params[0], f.params[1]); break;
        case 49: if (f.param_count >= 3U) ok = c::tier4::p49_space_bgp_los_safe(f.params[0], f.params[1], to_bool(f.params[2])); break;
        case 54: if (f.param_count >= 4U) ok = c::tier1::p54_tps_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 56: if (f.param_count >= 5U) ok = c::tier1::p56_cryo_aviation_safe(f.params[0], f.params[1], f.params[2], f.params[3], f.params[4]); break;
        case 59: if (f.param_count >= 2U) ok = c::tier3::p59_haps_flight_safe(f.params[0], f.params[1]); break;
        case 62: if (f.param_count >= 2U) ok = c::tier3::p62_isru_reactor_safe(f.params[0], f.params[1]); break;
        case 63: if (f.param_count >= 1U) ok = c::tier3::p63_mirror_cophasing_safe(f.params[0]); break;
        case 79: if (f.param_count >= 2U) ok = c::tier4::p79_halo_orbit_safe(f.params[0], f.params[1]); break;
        case 80: if (f.param_count >= 2U) ok = c::tier4::p80_space_tether_safe(f.params[0], f.params[1]); break;
        case 81: if (f.param_count >= 4U) ok = c::tier4::p81_aerocapture_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 82: if (f.param_count >= 2U) ok = c::tier4::p82_idss_docking_safe(f.params[0], f.params[1]); break;
        case 83: if (f.param_count >= 2U) ok = c::tier4::p83_hall_thruster_safe(f.params[0], f.params[1]); break;
        default:
            reject(res, 0xCA03U, 900U, "AERO_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "AERO_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_aero_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.aerospace_orbital",
    "Aerospace, Hypersonic, Space & Orbital Cartridge (21 Pillars)",
    "1.0.0",
    "CENTURY_AERO",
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