#include "cartridge_wire.hpp"
#include <century/century.hpp>

#include <array>
#include <span>

namespace {

using namespace sentinel::cartridges;
namespace c = sentinel::century;

const SentinelHostInterface* g_host = nullptr;

int plugin_init(const SentinelHostInterface* host_iface) {
    g_host = host_iface;
    if (g_host && g_host->log_message) {
        g_host->log_message(1, "BioWaterFabCartridge",
                            "Loaded P14,P17,P18,P21,P26,P29,P33,P34,P36,P48,P55,P64,P90-P96,P98.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA06U, 950U, "BIO_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 14: if (f.param_count >= 1U) ok = c::tier4::p14_subsea_cable_safe(f.params[0]); break;
        case 17: if (f.param_count >= 1U) ok = c::tier4::p17_euv_lithography_safe(f.params[0]); break;
        case 18: {
            uint64_t cand = 0, ref = 0;
            uint32_t k_len = 0;
            if (f.param_count >= 3U && to_u64(f.params[0], cand) &&
                to_u64(f.params[1], ref) && to_u32(f.params[2], k_len)) {
                const std::array<uint64_t, 1> restricted = {ref};
                ok = c::tier0::p18_dna_synthesis_allowed(cand, std::span<const uint64_t>(restricted), k_len);
            }
            break;
        }
        case 21: if (f.param_count >= 2U) ok = c::tier3::p21_mrna_cryo_safe(f.params[0], f.params[1]); break;
        case 26: if (f.param_count >= 5U) ok = c::tier3::p26_egs_seismicity_safe(f.params[0], f.params[1], f.params[2], f.params[3], f.params[4]); break;
        case 29: if (f.param_count >= 1U) ok = c::tier4::p29_swro_safe(f.params[0]); break;
        case 33: if (f.param_count >= 2U) ok = c::tier3::p33_abyssal_riser_safe(f.params[0], f.params[1]); break;
        case 34: if (f.param_count >= 4U) ok = c::tier0::p34_biometric_egate_pass(to_bool(f.params[0]), to_bool(f.params[1]), f.params[2], f.params[3]); break;
        case 36: if (f.param_count >= 2U) ok = c::tier0::p36_bci_shannon_safe(f.params[0], f.params[1]); break;
        case 48: if (f.param_count >= 4U) ok = c::tier3::p48_bioreactor_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 55: if (f.param_count >= 4U) ok = c::tier3::p55_saf_biorefinery_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 64: if (f.param_count >= 2U) ok = c::tier3::p64_lyophilization_safe(f.params[0], f.params[1]); break;
        case 90: if (f.param_count >= 1U) ok = c::tier4::p90_nanofiltration_safe(f.params[0]); break;
        case 91: if (f.param_count >= 2U) ok = c::tier4::p91_dac_calciner_safe(f.params[0], f.params[1]); break;
        case 92: if (f.param_count >= 1U) ok = c::tier4::p92_bsl4_pressure_safe(f.params[0]); break;
        case 93: if (f.param_count >= 2U) ok = c::tier4::p93_uv_aop_safe(f.params[0], f.params[1]); break;
        case 94: if (f.param_count >= 2U) ok = c::tier3::p94_incubator_safe(f.params[0], f.params[1]); break;
        case 95: if (f.param_count >= 6U) ok = c::tier2::p95_cmp_safe(f.params[0], f.params[1], f.params[2], f.params[3], f.params[4], f.params[5]); break;
        case 96: if (f.param_count >= 1U) ok = c::tier2::p96_ald_nonoverlap_safe(f.params[0]); break;
        case 98: if (f.param_count >= 3U) ok = c::tier1::p98_exascale_cooling_safe(f.params[0], f.params[1], f.params[2]); break;
        default:
            reject(res, 0xCA06U, 900U, "BIO_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "BIO_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_bio_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.bio_water_fab",
    "Biotech, Water, BSL-4, Semiconductor Fab & Exascale Cooling Cartridge (20 Pillars)",
    "1.0.0",
    "CENTURY_BIOWATERFAB",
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