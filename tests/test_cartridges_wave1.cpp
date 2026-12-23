#include "cartridge_wire.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

namespace {
std::vector<uint8_t> make_frame(uint16_t pillar_id, std::initializer_list<double> params) {
    std::vector<uint8_t> buf(12U + params.size() * sizeof(double), 0U);
    const uint32_t magic = sentinel::cartridges::kCartridgeMagic;
    const uint32_t count = static_cast<uint32_t>(params.size());
    std::memcpy(buf.data(), &magic, 4);
    std::memcpy(buf.data() + 4, &pillar_id, 2);
    std::memcpy(buf.data() + 8, &count, 4);
    size_t off = 12;
    for (double v : params) {
        std::memcpy(buf.data() + off, &v, sizeof(double));
        off += sizeof(double);
    }
    return buf;
}

const SentinelPluginDescriptor* open_plugin(const char* path, void*& handle) {
    handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        std::cerr << "[FAIL] dlopen failed for " << path << ": " << dlerror() << "\n";
        return nullptr;
    }
    using Fn = const SentinelPluginDescriptor* (*)(void);
    auto fn = reinterpret_cast<Fn>(dlsym(handle, "sentinel_plugin_get_descriptor"));
    return fn ? fn() : nullptr;
}

bool check_case(const SentinelPluginDescriptor* d, uint16_t pid,
                std::initializer_list<double> safe_p,
                std::initializer_list<double> bad_p) {
    auto f_ok = make_frame(pid, safe_p);
    SentinelRawPacket p_ok{f_ok.data(), f_ok.size(), 0, 0, 0, 0, 0};
    if (d->dissect_fn(&p_ok).verdict != SENTINEL_VERDICT_PASS) {
        std::cerr << "[FAIL] Expected PASS for P" << pid << "\n";
        return false;
    }
    auto f_bad = make_frame(pid, bad_p);
    SentinelRawPacket p_bad{f_bad.data(), f_bad.size(), 0, 0, 0, 0, 0};
    if (d->dissect_fn(&p_bad).verdict != SENTINEL_VERDICT_KERNEL_DROP) {
        std::cerr << "[FAIL] Expected DROP for P" << pid << "\n";
        return false;
    }
    // NaN check on first param
    if (safe_p.size() > 0) {
        std::vector<double> nan_v(safe_p);
        nan_v[0] = std::numeric_limits<double>::quiet_NaN();
        std::vector<uint8_t> f_nan(12U + nan_v.size() * sizeof(double), 0U);
        const uint32_t magic = sentinel::cartridges::kCartridgeMagic;
        const uint32_t count = static_cast<uint32_t>(nan_v.size());
        std::memcpy(f_nan.data(), &magic, 4);
        std::memcpy(f_nan.data() + 4, &pid, 2);
        std::memcpy(f_nan.data() + 8, &count, 4);
        std::memcpy(f_nan.data() + 12, nan_v.data(), nan_v.size() * sizeof(double));
        SentinelRawPacket p_nan{f_nan.data(), f_nan.size(), 0, 0, 0, 0, 0};
        if (d->dissect_fn(&p_nan).verdict != SENTINEL_VERDICT_KERNEL_DROP) {
            std::cerr << "[FAIL] Expected NaN DROP for P" << pid << "\n";
            return false;
        }
    }
    return true;
}

double bench_plugin(const SentinelPluginDescriptor* d, const std::vector<uint8_t>& frame) {
    SentinelRawPacket p{frame.data(), frame.size(), 0, 0, 0, 0, 0};
    constexpr int kN = 100000;
    const auto t0 = std::chrono::steady_clock::now();
    volatile uint32_t sink = 0;
    for (int i = 0; i < kN; ++i) sink += static_cast<uint32_t>(d->dissect_fn(&p).verdict);
    const auto t1 = std::chrono::steady_clock::now();
    return (sink == 0U) ? (std::chrono::duration<double, std::nano>(t1 - t0).count() / kN) : 1e9;
}
} // namespace

int main() {
    void* h_ctf = nullptr; void* h_eng = nullptr; void* h_aero = nullptr;
    auto* d_ctf  = open_plugin(CARTRIDGE_CTF_PATH, h_ctf);
    auto* d_eng  = open_plugin(CARTRIDGE_ENG_PATH, h_eng);
    auto* d_aero = open_plugin(CARTRIDGE_AERO_PATH, h_aero);
    REQUIRE(d_ctf && d_eng && d_aero);
    REQUIRE(d_ctf->init_fn(nullptr) == 0);
    REQUIRE(d_eng->init_fn(nullptr) == 0);
    REQUIRE(d_aero->init_fn(nullptr) == 0);

    // Core Trust Formal (8 Pillars)
    REQUIRE(check_case(d_ctf, 6,   {1, 1, 1}, {1, 0, 1}));
    REQUIRE(check_case(d_ctf, 7,   {1.5, 42.0}, {-0.2, 42.0}));
    REQUIRE(check_case(d_ctf, 9,   {1.2, 0, 0}, {1.2, 1, 0}));
    REQUIRE(check_case(d_ctf, 11,  {1, 2, 0.8, 0}, {2, 2, 0.8, 0}));
    REQUIRE(check_case(d_ctf, 15,  {64.8, 65.0}, {72.0, 65.0}));
    REQUIRE(check_case(d_ctf, 16,  {1e6, 2.0, 1.0, 5e5}, {1e6, -2.0, 1.0, 1e5}));
    REQUIRE(check_case(d_ctf, 50,  {2.0, 0.0, 0.0, 1.0, 5.0}, {12.0, 0.0, 0.0, 1.0, 5.0}));
    REQUIRE(check_case(d_ctf, 100, {1, 1, 1}, {1, 0, 1}));

    // Energy & Nuclear (11 Pillars)
    REQUIRE(check_case(d_eng, 23, {3.2, 0.002}, {1.5, 0.002}));
    REQUIRE(check_case(d_eng, 37, {1e7, 650.0}, {1e3, 650.0}));
    REQUIRE(check_case(d_eng, 52, {850.0, 20.0}, {1300.0, 20.0}));
    REQUIRE(check_case(d_eng, 53, {1.5, 4.0, 8.9}, {1.5, 9.5, 8.9}));
    REQUIRE(check_case(d_eng, 60, {2.5, 3.2, 28000.0}, {3.0, 3.2, 28000.0}));
    REQUIRE(check_case(d_eng, 67, {12.0}, {150.0}));
    REQUIRE(check_case(d_eng, 74, {650.0, 420.0}, {650.0, 560.0}));
    REQUIRE(check_case(d_eng, 75, {4.5, 0.5}, {5.5, 0.5}));
    REQUIRE(check_case(d_eng, 76, {1.996, 2.004, 2.000}, {1.90, 2.10, 2.00}));
    REQUIRE(check_case(d_eng, 77, {30.0, 1.0}, {30.0, 2.5}));
    REQUIRE(check_case(d_eng, 78, {8.5, 0.01}, {5.0, 0.01}));

    // Aerospace & Orbital (21 Pillars)
    REQUIRE(check_case(d_aero, 13, {4, 1, 3}, {4, 1, 2}));
    REQUIRE(check_case(d_aero, 19, {2.1}, {12.0}));
    REQUIRE(check_case(d_aero, 20, {8.0, 20.0}, {22.0, 20.0}));
    REQUIRE(check_case(d_aero, 24, {5.0, 0.80, 0.9}, {5.0, 0.40, 0.9}));
    REQUIRE(check_case(d_aero, 28, {5.0, 1e-6}, {0.2, 1e-2}));
    REQUIRE(check_case(d_aero, 30, {0.3, 180.0}, {3.0, 180.0}));
    REQUIRE(check_case(d_aero, 32, {2500.0, 0.4}, {2500.0, 1.1}));
    REQUIRE(check_case(d_aero, 35, {1e-8, 5.0}, {1e-3, 1.0}));
    REQUIRE(check_case(d_aero, 40, {21.0, 0.3}, {15.0, 0.3}));
    REQUIRE(check_case(d_aero, 44, {4.0, 1.0}, {14.0, 1.0}));
    REQUIRE(check_case(d_aero, 49, {1500.0, 12.0, 1}, {1500.0, 1.0, 1}));
    REQUIRE(check_case(d_aero, 54, {1e-4, 0.5, 5000.0, 2100.0}, {1e-2, 0.1, 7000.0, 2900.0}));
    REQUIRE(check_case(d_aero, 56, {1.5, 3.0, 10.0, 10.5, 5.0}, {1.5, 3.0, 25.0, 10.0, 5.0}));
    REQUIRE(check_case(d_aero, 59, {70000.0, 0.12}, {70000.0, 0.01}));
    REQUIRE(check_case(d_aero, 62, {800.0, 1.23}, {950.0, 1.23}));
    REQUIRE(check_case(d_aero, 63, {1.2}, {4.5}));
    REQUIRE(check_case(d_aero, 79, {0.002, 3.0}, {0.05, 3.0}));
    REQUIRE(check_case(d_aero, 80, {0.01, 5.0}, {0.05, 5.0}));
    REQUIRE(check_case(d_aero, 81, {4.2, 6.0, 300.0, 500.0}, {8.5, 6.0, 300.0, 500.0}));
    REQUIRE(check_case(d_aero, 82, {0.03, 2.0}, {0.15, 2.0}));
    REQUIRE(check_case(d_aero, 83, {25.0, 5.0}, {65.0, 5.0}));

    // Unknown pillar ID fails closed
    auto unk = make_frame(99, {1.0});
    SentinelRawPacket p_unk{unk.data(), unk.size(), 0, 0, 0, 0, 0};
    REQUIRE(d_ctf->dissect_fn(&p_unk).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    // 100k-frame latency SLAs (< 120 ns)
    const double lat_ctf  = bench_plugin(d_ctf,  make_frame(7,  {1.5, 42.0}));
    const double lat_eng  = bench_plugin(d_eng,  make_frame(67, {12.0}));
    const double lat_aero = bench_plugin(d_aero, make_frame(19, {2.1}));
    REQUIRE(lat_ctf < 120.0 && lat_eng < 120.0 && lat_aero < 120.0);

    d_ctf->shutdown_fn();  dlclose(h_ctf);
    d_eng->shutdown_fn();  dlclose(h_eng);
    d_aero->shutdown_fn(); dlclose(h_aero);

    std::cout << "[PASS] Wave 1 Cartridges (40/40 Pillars): ctf=" << lat_ctf
              << " ns | energy=" << lat_eng << " ns | aero=" << lat_aero << " ns (<120 ns SLA)\n";
    return 0;
}