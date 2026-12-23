#include "cartridge_wire.hpp"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <iostream>
#include <limits>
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
    void* h_rob = nullptr; void* h_qnt = nullptr; void* h_bio = nullptr;
    auto* d_rob = open_plugin(CARTRIDGE_ROB_PATH, h_rob);
    auto* d_qnt = open_plugin(CARTRIDGE_QNT_PATH, h_qnt);
    auto* d_bio = open_plugin(CARTRIDGE_BIO_PATH, h_bio);
    REQUIRE(d_rob && d_qnt && d_bio);
    REQUIRE(d_rob->init_fn(nullptr) == 0);
    REQUIRE(d_qnt->init_fn(nullptr) == 0);
    REQUIRE(d_bio->init_fn(nullptr) == 0);

    // Robotics & Transit (12 Pillars)
    REQUIRE(check_case(d_rob, 25, {500.0, 20.0}, {100.0, 20.0}));
    REQUIRE(check_case(d_rob, 38, {1.1, 25.0}, {2.8, 25.0}));
    REQUIRE(check_case(d_rob, 46, {0.5, 2.0}, {-0.2, 2.0}));
    REQUIRE(check_case(d_rob, 47, {100.0, 0.55}, {100.0, 0.85}));
    REQUIRE(check_case(d_rob, 58, {1.8, 450.0}, {0.2, 450.0}));
    REQUIRE(check_case(d_rob, 65, {500000.0, 2300.0, 1025.0, 10.0, 1.5}, {100000.0, 2300.0, 1025.0, 25.0, 1.5}));
    REQUIRE(check_case(d_rob, 84, {1.1}, {2.5}));
    REQUIRE(check_case(d_rob, 85, {200.0, 18.0, 12.0, 30.0}, {10.0, 18.0, 12.0, 30.0}));
    REQUIRE(check_case(d_rob, 86, {2.5}, {0.3}));
    REQUIRE(check_case(d_rob, 87, {88.0, 84.0}, {90.0, 70.0}));
    REQUIRE(check_case(d_rob, 88, {85.0}, {380.0}));
    REQUIRE(check_case(d_rob, 89, {0.02, 1.0}, {0.20, 1.0}));

    // Telecom & Quantum (21 Pillars)
    const double inv_s2 = 1.0 / std::sqrt(2.0);
    const double k_eff = 1.61e7, g = 9.81, t_int = 0.01;
    REQUIRE(check_case(d_qnt, 5,  {1, 2, 2, 25.0, 32}, {0, 2, 2, 25.0, 32}));
    REQUIRE(check_case(d_qnt, 8,  {7.9, 0.04}, {7.9, 0.42}));
    REQUIRE(check_case(d_qnt, 10, {0.03, 5.0, 64}, {0.15, 5.0, 64}));
    REQUIRE(check_case(d_qnt, 12, {0.5, 0.8, 1.0, 10.0, 1.0, 4.2}, {0.5, 0.8, 1.0, 10.0, 1.0, 18.0}));
    REQUIRE(check_case(d_qnt, 22, {100.0, 5.0, 0.04}, {300.0, 2.0, 0.04}));
    REQUIRE(check_case(d_qnt, 27, {10.0, 0.6, 0.6, 1.57}, {40.0, 0.6, 0.6, 1.57}));
    REQUIRE(check_case(d_qnt, 39, {1e-18, 2e-17}, {1e-12, 2e-17}));
    REQUIRE(check_case(d_qnt, 42, {0.01, 22.0}, {0.01, 80.0}));
    REQUIRE(check_case(d_qnt, 43, {0.2, 64.28}, {0.2, 64.01}));
    REQUIRE(check_case(d_qnt, 51, {0.5, 5.0}, {1.5, 5.0}));
    REQUIRE(check_case(d_qnt, 57, {1.5, 1e-21}, {50.0, 1e-21}));
    REQUIRE(check_case(d_qnt, 61, {inv_s2, -inv_s2, inv_s2, inv_s2}, {0.5, 0.5, 0.5, 0.5}));
    REQUIRE(check_case(d_qnt, 66, {k_eff, g, t_int, k_eff * g * t_int * t_int}, {k_eff, g, t_int, 0.0}));
    REQUIRE(check_case(d_qnt, 68, {1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 15.0}, {1.0, 0.0, 0.0, 0.99, 0.05, 0.0, 15.0}));
    REQUIRE(check_case(d_qnt, 69, {1.55e-6, 1.86e-4, 50e-6, 0.5}, {1.55e-6, 1.86e-4, 50e-6, 50.0}));
    REQUIRE(check_case(d_qnt, 70, {32.0, 64.0}, {64.0, 64.0}));
    REQUIRE(check_case(d_qnt, 71, {1e6, 1e-27, 1.0}, {1e10, 1e-27, 1.0}));
    REQUIRE(check_case(d_qnt, 72, {1.0, 2.0, 1.0 / 3.0, 0.002}, {1.0, 2.0, 0.80, 0.002}));
    REQUIRE(check_case(d_qnt, 73, {12.0, 0.2}, {2.0, 0.9}));
    REQUIRE(check_case(d_qnt, 97, {10.0, 100.0, 98.0}, {10.0, 100.0, 50.0}));
    REQUIRE(check_case(d_qnt, 99, {3.2}, {0.5}));

    // Bio, Water, Fab & Exascale Cooling (20 Pillars)
    REQUIRE(check_case(d_bio, 14, {0.25}, {0.91}));
    REQUIRE(check_case(d_bio, 17, {0.32}, {0.85}));
    REQUIRE(check_case(d_bio, 18, {27.0, 228.0, 4.0}, {228.0, 228.0, 4.0}));
    REQUIRE(check_case(d_bio, 21, {-80.0, 0.1}, {-20.0, 0.1}));
    REQUIRE(check_case(d_bio, 26, {0.05, 0.6, 1.0, 0.9, 2.1}, {0.50, 0.6, 1.0, 0.9, 4.0}));
    REQUIRE(check_case(d_bio, 29, {70.0}, {95.0}));
    REQUIRE(check_case(d_bio, 33, {0.3, 1250.0}, {1.5, 1250.0}));
    REQUIRE(check_case(d_bio, 34, {1, 1, 0.94, 110.0}, {1, 0, 0.94, 110.0}));
    REQUIRE(check_case(d_bio, 36, {30.0, 1.5}, {100.0, 2.0}));
    REQUIRE(check_case(d_bio, 48, {40.0, 0.8, 2.0, 1.0}, {5.0, 0.8, 2.0, 1.0}));
    REQUIRE(check_case(d_bio, 55, {2.0, 0.5, 5.0, 10.0}, {10.0, 5.0, 10.0, 10.0}));
    REQUIRE(check_case(d_bio, 64, {-38.0, -32.0}, {-30.0, -32.0}));
    REQUIRE(check_case(d_bio, 90, {1.4}, {2.4}));
    REQUIRE(check_case(d_bio, 91, {890.0, 2.0}, {980.0, 2.0}));
    REQUIRE(check_case(d_bio, 92, {-40.0}, {-5.0}));
    REQUIRE(check_case(d_bio, 93, {450.0, 1.0}, {250.0, 1.0}));
    REQUIRE(check_case(d_bio, 94, {37.05, 5.05}, {37.5, 5.05}));
    REQUIRE(check_case(d_bio, 95, {12.0, 5.0, 1e-13, 2e4, 1.5, 1e-8}, {2.0, 5.0, 1e-13, 2e4, 1.5, 1e-8}));
    REQUIRE(check_case(d_bio, 96, {65.0}, {20.0}));
    REQUIRE(check_case(d_bio, 98, {1.8, 1.2, 95.0}, {0.8, 1.2, 95.0}));

    // 100k-frame latency SLAs (< 120 ns)
    const double lat_rob = bench_plugin(d_rob, make_frame(84, {1.1}));
    const double lat_qnt = bench_plugin(d_qnt, make_frame(39, {1e-18, 2e-17}));
    const double lat_bio = bench_plugin(d_bio, make_frame(92, {-40.0}));
    REQUIRE(lat_rob < 120.0 && lat_qnt < 120.0 && lat_bio < 120.0);

    d_rob->shutdown_fn(); dlclose(h_rob);
    d_qnt->shutdown_fn(); dlclose(h_qnt);
    d_bio->shutdown_fn(); dlclose(h_bio);

    std::cout << "[PASS] Wave 2 Cartridges (53/53 Pillars): rob=" << lat_rob
              << " ns | qnt=" << lat_qnt << " ns | bio=" << lat_bio << " ns (<120 ns SLA)\n";
    return 0;
}