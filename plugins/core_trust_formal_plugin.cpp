#include "cartridge_wire.hpp"
#include <century/century.hpp>

#include <array>

namespace {

using namespace sentinel::cartridges;
namespace c = sentinel::century;

const SentinelHostInterface* g_host = nullptr;

int plugin_init(const SentinelHostInterface* host_iface) {
    g_host = host_iface;
    if (g_host && g_host->log_message) {
        g_host->log_message(1, "CoreTrustFormalCartridge",
                            "Loaded P06,P07,P09,P11,P15,P16,P50,P100 ABI Cartridge.");
    }
    return 0;
}

void plugin_shutdown() { g_host = nullptr; }

SentinelDissectorResult plugin_dissect(const SentinelRawPacket* packet) {
    SentinelDissectorResult res{};
    res.verdict = SENTINEL_VERDICT_PASS;

    DecodedCartridgeFrame f{};
    if (!decode_frame(packet, f)) {
        reject(res, 0xCA01U, 950U, "CTF_MALFORMED_FRAME");
        return res;
    }

    bool ok = false;
    switch (f.pillar_id) {
        case 6: // P06: TDX / SEV-SNP Enclave attestation
            if (f.param_count >= 3U) {
                ok = c::tier2::p06_enclave_attested(to_bool(f.params[0]), to_bool(f.params[1]), to_bool(f.params[2]));
            }
            break;
        case 7: // P07: Zero-heap zk-SLA hot-path predicate (h >= 0 && lat < 120 ns)
            if (f.param_count >= 2U) {
                ok = std::isfinite(f.params[0]) && std::isfinite(f.params[1]) &&
                     f.params[0] >= 0.0 && f.params[1] >= 0.0 && f.params[1] < 120.0;
            }
            break;
        case 9: { // P09: RL resonance fuzz campaign boundedness
            uint32_t crashes = 0;
            if (f.param_count >= 3U && to_u32(f.params[1], crashes)) {
                ok = c::tier3::p09_fuzz_campaign_bounded(f.params[0], crashes, to_bool(f.params[2]));
            }
            break;
        }
        case 11: { // P11: Zero-reboot eBPF freplace live-patching (< 2 ms, 0 drops)
            uint32_t old_g = 0, new_g = 0;
            uint64_t drops = 0;
            if (f.param_count >= 4U && to_u32(f.params[0], old_g) &&
                to_u32(f.params[1], new_g) && to_u64(f.params[3], drops)) {
                ok = c::tier1::p11_ebpf_livepatch_safe(old_g, new_g, f.params[2], drops);
            }
            break;
        }
        case 15: // P15: Generative physics-compliant deception twin residual
            if (f.param_count >= 2U) {
                ok = c::tier3::p15_deception_twin_consistent(f.params[0], f.params[1]);
            }
            break;
        case 16: // P16: Actuarial PML/OpVaR risk envelope
            if (f.param_count >= 4U && std::isfinite(f.params[3])) {
                const auto q = c::tier4::p16_compute_actuarial_risk(f.params[0], f.params[1], f.params[2]);
                ok = q.valid && q.pml_usd <= f.params[3];
            }
            break;
        case 50: { // P50: Foundation AI weight spectral norm (2x2 matrix + max_sigma)
            if (f.param_count >= 5U) {
                const std::array<float, 4> w = {
                    static_cast<float>(f.params[0]), static_cast<float>(f.params[1]),
                    static_cast<float>(f.params[2]), static_cast<float>(f.params[3])
                };
                ok = c::tier3::p50_model_weight_safe(w, 2U, 2U, f.params[4]);
            }
            break;
        }
        case 100: // P100: Neuro-symbolic constitutional guard
            if (f.param_count >= 3U) {
                ok = c::tier2::p100_constitutional_guard_pass(
                    to_bool(f.params[0]), to_bool(f.params[1]), to_bool(f.params[2]));
            }
            break;
        default:
            reject(res, 0xCA01U, 900U, "CTF_UNKNOWN_PILLAR_ID");
            return res;
    }

    if (!ok) {
        reject(res, f.pillar_id, 990U, "CTF_PILLAR_INVARIANT_BREACH");
        if (g_host && g_host->emit_metric_counter) {
            g_host->emit_metric_counter("cartridge_ctf_trips", 1ULL);
        }
    }
    return res;
}

const SentinelPluginDescriptor g_descriptor = {
    SENTINEL_SDK_MAGIC,
    SENTINEL_SDK_VERSION_MAJOR,
    SENTINEL_SDK_VERSION_MINOR,
    SENTINEL_TIER_NATIVE_CPP,
    "org.aryorithm.cartridge.core_trust_formal",
    "Core Trust, Formal, Actuarial & AI Safety Cartridge (P06,P07,P09,P11,P15,P16,P50,P100)",
    "1.0.0",
    "CENTURY_CTF",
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