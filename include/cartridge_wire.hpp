#pragma once

#include "sentinel/sdk/abi.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sentinel::cartridges {

inline constexpr uint32_t kCartridgeMagic = 0x54524143U; // "CART" LE
inline constexpr size_t   kHeaderBytes    = 12U;
inline constexpr size_t   kMaxParams      = 8U;

enum class DecodeStatus : uint8_t {
    NOT_MY_PROTOCOL = 0,
    VALID           = 1,
    MALFORMED       = 2
};

struct DecodedCartridgeFrame {
    uint16_t pillar_id{0};
    uint16_t flags{0};
    uint32_t param_count{0};
    double   params[kMaxParams]{};
};

[[nodiscard]] inline uint16_t read_u16_le(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8U));
}

[[nodiscard]] inline uint32_t read_u32_le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] inline double read_f64_le(const uint8_t* p) noexcept {
    double v = 0.0;
    std::memcpy(&v, p, sizeof(double));
    return v;
}

[[nodiscard]] inline DecodeStatus decode_frame_scoped(
    const SentinelRawPacket* pkt,
    DecodedCartridgeFrame& out) noexcept
{
    if (!pkt || !pkt->data || pkt->length < 4U) {
        return DecodeStatus::NOT_MY_PROTOCOL;
    }
    if (read_u32_le(pkt->data) != kCartridgeMagic) {
        return DecodeStatus::NOT_MY_PROTOCOL;
    }
    if (pkt->length < kHeaderBytes) {
        return DecodeStatus::MALFORMED;
    }

    out.pillar_id = read_u16_le(pkt->data + 4U);
    out.flags = read_u16_le(pkt->data + 6U);
    out.param_count = read_u32_le(pkt->data + 8U);

    if (out.pillar_id == 0U || out.pillar_id > 100U || out.param_count > kMaxParams) {
        return DecodeStatus::MALFORMED;
    }
    const size_t needed = kHeaderBytes + static_cast<size_t>(out.param_count) * sizeof(double);
    if (pkt->length < needed) {
        return DecodeStatus::MALFORMED;
    }
    for (uint32_t i = 0; i < out.param_count; ++i) {
        out.params[i] = read_f64_le(pkt->data + kHeaderBytes + static_cast<size_t>(i) * sizeof(double));
    }
    return DecodeStatus::VALID;
}

[[nodiscard]] inline bool to_bool(double d) noexcept {
    return std::isfinite(d) && d >= 0.5;
}

[[nodiscard]] inline bool to_u32(double d, uint32_t& out) noexcept {
    if (!std::isfinite(d) || d < 0.0 || d > 4294967295.0) return false;
    out = static_cast<uint32_t>(d);
    return true;
}

[[nodiscard]] inline bool to_u64(double d, uint64_t& out) noexcept {
    if (!std::isfinite(d) || d < 0.0 || d > 9.0e15) return false;
    out = static_cast<uint64_t>(d);
    return true;
}

inline void reject(SentinelDissectorResult& res, uint32_t rule_id, uint32_t score, const char* name) noexcept {
    res.verdict = SENTINEL_VERDICT_KERNEL_DROP;
    res.rule_id = rule_id;
    res.threat_score = score;
    std::strncpy(res.threat_name, name, sizeof(res.threat_name) - 1U);
    res.threat_name[sizeof(res.threat_name) - 1U] = '\0';
}

} // namespace sentinel::cartridges