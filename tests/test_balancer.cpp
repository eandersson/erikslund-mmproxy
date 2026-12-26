#include <doctest/doctest.h>

#include <atomic>
#include <latch>
#include <thread>
#include <utility>
#include <vector>

#include <sys/eventfd.h>

#include "mmproxy/balancer.hpp"

namespace erikslund::mmproxy {
namespace {

constexpr std::size_t kWorkers = 3;
constexpr std::size_t kMaxClients = 1'000;

void open_client(Balancer& balancer, std::size_t worker) {
    REQUIRE(balancer.admit());
    balancer.opened(worker);
}

TEST_CASE("The accepting worker keeps a client unless another worker holds fewer") {
    Balancer balancer(kWorkers, kMaxClients);
    CHECK(balancer.choose(0) == 0);
    CHECK(balancer.choose(2) == 2);

    open_client(balancer, 0);
    open_client(balancer, 0);
    open_client(balancer, 1);
    CHECK(balancer.choose(0) == 2);
    CHECK(balancer.choose(2) == 2);

    open_client(balancer, 2);
    open_client(balancer, 2);
    CHECK(balancer.choose(0) == 1);
    balancer.closed(0);
    balancer.closed(0);
    CHECK(balancer.choose(1) == 0);
}

TEST_CASE("A handed-off client counts at once and reaches the target's inbox") {
    Balancer balancer(kWorkers, kMaxClients);
    open_client(balancer, 0);
    const int marker = ::eventfd(0, EFD_CLOEXEC);
    REQUIRE(marker >= 0);
    REQUIRE(balancer.admit());
    balancer.hand_off(1, Handoff{.client = FileDescriptor(marker), .relay = {}});

    // Worker 1 now counts the client, so a second accept on worker 0 picks worker 2.
    CHECK(balancer.choose(0) == 2);
    auto handoffs = balancer.take_handoffs(1);
    REQUIRE(handoffs.size() == 1);
    CHECK(handoffs.front().client.get() == marker);
    CHECK(balancer.take_handoffs(1).empty());
    CHECK(balancer.take_handoffs(2).empty());
}

TEST_CASE("The clients of all workers count towards one limit") {
    Balancer balancer(kWorkers, 2);
    open_client(balancer, 0);
    open_client(balancer, 1);
    CHECK_FALSE(balancer.admit());

    balancer.closed(1);
    CHECK(balancer.admit());
    CHECK_FALSE(balancer.admit());
}

TEST_CASE("Workers that admit clients at the same time stop exactly at the limit") {
    constexpr int kRounds = 100;
    for (int round = 0; round < kRounds; ++round) {
        Balancer balancer(kWorkers, kMaxClients);
        std::atomic_size_t admitted{0};
        std::latch started(kWorkers);
        {
            std::vector<std::jthread> workers;
            for (std::size_t worker = 0; worker < kWorkers; ++worker) {
                workers.emplace_back([&balancer, &admitted, &started] {
                    started.arrive_and_wait();
                    while (balancer.admit())
                        ++admitted;
                });
            }
        }
        REQUIRE(admitted.load() == kMaxClients);
    }
}

} // namespace
} // namespace erikslund::mmproxy
