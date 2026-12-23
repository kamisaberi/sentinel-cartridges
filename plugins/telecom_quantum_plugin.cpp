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
        g_host->log_message(1, "TelecomQuantumCartridge",
                            "Loaded P05,P08,P10,P12,P22,P27,P39,P42,P43,P51,P57,P61,P66,P68-P73,P97,P99.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA05U, 950U, "QNT_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 5: {
            uint32_t nics = 0, relays = 0, ram = 0;
            if (f.param_count >= 5U && to_u32(f.params[1], nics) &&
                to_u32(f.params[2], relays) && to_u32(f.params[4], ram)) {
                ok = c::tier0::p05_ipc1000_compliant({to_bool(f.params[0]), nics, relays, f.params[3], ram});
            }
            break;
        }
        case 8:  if (f.param_count >= 2U) ok = c::tier0::p08_tempest_emsec_safe(f.params[0], f.params[1]); break;
        case 10: {
            uint32_t pool = 0;
            if (f.param_count >= 3U && to_u32(f.params[2], pool)) {
                ok = c::tier0::p10_qkd014_link_safe(f.params[0], f.params[1], pool);
            }
            break;
        }
        case 12: if (f.param_count >= 6U) ok = c::tier0::p12_lif_snn_step(f.params[0], f.params[1], f.params[2], f.params[3], f.params[4], f.params[5]).valid; break;
        case 22: if (f.param_count >= 3U) ok = c::tier1::p22_dew_optic_safe(f.params[0], f.params[1], f.params[2]); break;
        case 27: if (f.param_count >= 4U) ok = c::tier0::p27_qubit_pulse_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 39: if (f.param_count >= 2U) ok = c::tier0::p39_optical_clock_safe(f.params[0], f.params[1]); break;
        case 42: if (f.param_count >= 2U) ok = c::tier0::p42_quantum_nav_safe(f.params[0], f.params[1]); break;
        case 43: if (f.param_count >= 2U) ok = c::tier1::p43_synchrotron_beam_safe(f.params[0], f.params[1]); break;
        case 51: if (f.param_count >= 2U) ok = c::tier0::p51_noble_tpc_safe(f.params[0], f.params[1]); break;
        case 57: if (f.param_count >= 2U) ok = c::tier0::p57_gravwave_lock_safe(f.params[0], f.params[1]); break;
        case 61: if (f.param_count >= 4U) ok = c::tier0::p61_bell_entanglement_valid(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 66: if (f.param_count >= 4U) ok = c::tier0::p66_cold_atom_gravimeter_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 68:
            if (f.param_count >= 7U) {
                ok = c::tier1::p68_dircm_nfz_safe(
                    {f.params[0], f.params[1], f.params[2]},
                    {f.params[3], f.params[4], f.params[5]},
                    f.params[6]);
            }
            break;
        case 69: if (f.param_count >= 4U) ok = c::tier0::p69_pic_waveguide_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 70: {
            uint32_t ones = 0, total = 0;
            if (f.param_count >= 2U && to_u32(f.params[0], ones) && to_u32(f.params[1], total) &&
                total >= 1U && total <= 64U && ones <= total) {
                std::array<uint8_t, 64> bits{};
                for (uint32_t i = 0; i < ones; ++i) bits[i] = 1U;
                ok = c::tier0::p70_qrng_entropy_healthy(std::span<const uint8_t>(bits.data(), total));
            }
            break;
        }
        case 71: if (f.param_count >= 3U) ok = c::tier0::p71_rydberg_rf_safe(f.params[0], f.params[1], f.params[2]); break;
        case 72: if (f.param_count >= 4U) ok = c::tier0::p72_thz_ndt_safe(f.params[0], f.params[1], f.params[2], f.params[3]); break;
        case 73: if (f.param_count >= 2U) ok = c::tier0::p73_fso_turbulence_safe(f.params[0], f.params[1]); break;
        case 97: if (f.param_count >= 3U) ok = c::tier0::p97_dilution_fridge_safe(f.params[0], f.params[1], f.params[2]); break;
        case 99: if (f.param_count >= 1U) ok = c::tier1::p99_wakefield_safe(f.params[0]); break;
        default:
            reject(res, 0xCA05U, 900U, "QNT_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "QNT_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_qnt_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.telecom_quantum",
    "Telecom, Optical, Cryo, Hardware & Quantum Metrology Cartridge (21 Pillars)",
    "1.0.0",
    "CENTURY_QUANTUM",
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