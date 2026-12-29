#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stop_token>
#include <thread>
#include <utility>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include "mmproxy/address.hpp"
#include "mmproxy/config.hpp"
#include "mmproxy/file_descriptor.hpp"
#include "mmproxy/metrics.hpp"
#include "mmproxy/socket.hpp"
#include "mmproxy/udp.hpp"
#include "test_sockets.hpp"

namespace {

constexpr std::uint8_t kBroadcastHost = 255;
constexpr std::uint8_t kOrdinaryHost = 254;
constexpr std::uint8_t kProhibitedHost = 253;
constexpr std::uint8_t kOutOfMemoryHost = 252;

in_addr client_address(std::uint8_t host) {
    const std::array<std::uint8_t, 4> bytes{127, 255, 255, host};
    in_addr address{};
    std::memcpy(&address, bytes.data(), sizeof(address));
    return address;
}

int simulated_connect_error(const sockaddr* address, socklen_t length) {
    sockaddr_in target{};
    std::memcpy(&target, address, std::min<std::size_t>(length, sizeof(target)));
    if (target.sin_family != AF_INET)
        return 0;
    if (target.sin_addr.s_addr == client_address(kProhibitedHost).s_addr)
        return EACCES;
    if (target.sin_addr.s_addr == client_address(kOutOfMemoryHost).s_addr)
        return ENOBUFS;
    return 0;
}

} // namespace

extern "C" int setsockopt(int descriptor, int level, int option, const void* value,
                          socklen_t length) noexcept {
    if (level == IPPROTO_IP && option == IP_TRANSPARENT)
        return 0;
    return static_cast<int>(::syscall(SYS_setsockopt, descriptor, level, option, value, length));
}

extern "C" int connect(int descriptor, const sockaddr* address, socklen_t length) {
    if (const int error = simulated_connect_error(address, length)) {
        errno = error;
        return -1;
    }
    const auto result = static_cast<int>(::syscall(SYS_connect, descriptor, address, length));
    const int error = errno;
    erikslund::mmproxy::hold_connects.wait(true);
    errno = error;
    return result;
}

namespace erikslund::mmproxy {
namespace {

constexpr std::size_t kFlows = 4;
constexpr auto kUdpTimeout = std::chrono::milliseconds(200);

FileDescriptor loopback_socket() {
    FileDescriptor socket(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    REQUIRE(socket);
    const timeval timeout{.tv_sec = 5, .tv_usec = 0};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    const auto any_port = to_socket_address(*parse_endpoint("127.0.0.1:0"));
    REQUIRE(::bind(socket.get(), any_port.data(), any_port.length) == 0);
    return socket;
}

Config udp_config(const FileDescriptor& backend) {
    Config config;
    config.transport = Transport::Udp;
    config.listen = *parse_endpoint("127.0.0.1:0");
    config.backend_ipv4 = local_endpoint(backend);
    REQUIRE(config.trusted.add("127.0.0.1/32"));
    return config;
}

struct LoopbackWorker {
    explicit LoopbackWorker(std::chrono::milliseconds timeout = Config().udp_timeout) {
        config.udp_timeout = timeout;
        worker = std::jthread([this](const std::stop_token& stop) {
            run_udp(stop, config, std::move(listener), kFlows, metrics);
        });
    }

    Metrics metrics;
    FileDescriptor relay = loopback_socket();
    std::uint16_t client_port = local_endpoint(relay).port;
    FileDescriptor backend = loopback_socket();
    Config config = udp_config(backend);
    FileDescriptor listener = make_listener(config);
    SocketAddress address = to_socket_address(local_endpoint(listener));
    std::jthread worker;

    void relay_datagram_from(std::uint8_t host) const {
        relay_datagram(relay, host, client_port, host);
    }

    void relay_datagram(const FileDescriptor& from, std::uint8_t host, std::uint16_t port,
                        std::uint8_t payload) const {
        const std::array<std::uint8_t, 29> datagram{
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
            0x21, 0x12, 0x00, 0x0c,
            127, 255, 255, host, 127, 0, 0, 1,
            static_cast<std::uint8_t>(port >> 8), static_cast<std::uint8_t>(port),
            0x01, 0xbb,
            payload,
        };
        REQUIRE(::sendto(from.get(), datagram.data(), datagram.size(), 0, address.data(),
                         address.length) == static_cast<ssize_t>(datagram.size()));
    }
};

struct Received {
    std::uint8_t payload{};
    sockaddr_in client{};
};

Received receive_datagram(const FileDescriptor& socket) {
    Received received;
    socklen_t length = sizeof(received.client);
    REQUIRE(::recvfrom(socket.get(), &received.payload, sizeof(received.payload), MSG_TRUNC,
                       reinterpret_cast<sockaddr*>(&received.client), &length) == 1);
    return received;
}

void answer(const FileDescriptor& backend, const Received& received) {
    REQUIRE(::sendto(backend.get(), &received.payload, sizeof(received.payload), 0,
                     reinterpret_cast<const sockaddr*>(&received.client),
                     sizeof(received.client)) == 1);
}

void check_refused(std::uint8_t host) {
    LoopbackWorker proxy;
    proxy.relay_datagram_from(host);
    proxy.relay_datagram_from(kOrdinaryHost);

    const auto received = receive_datagram(proxy.backend);
    CHECK(received.payload == kOrdinaryHost);
    CHECK(received.client.sin_addr.s_addr == client_address(kOrdinaryHost).s_addr);
    CHECK(ntohs(received.client.sin_port) == proxy.client_port);
    const auto& failures = proxy.metrics.backend_failures;
    CHECK(failures[static_cast<std::size_t>(BackendFailure::Bind)].load() == 1);
}

void check_evictions_after_a_pause(std::chrono::milliseconds timeout, std::size_t expected) {
    LoopbackWorker proxy(timeout);
    for (std::uint8_t host = 1; host <= 2 * kFlows; ++host) {
        if (host == kFlows + 1)
            std::this_thread::sleep_for(2 * kUdpTimeout);
        proxy.relay_datagram_from(host);
        CHECK(receive_datagram(proxy.backend).payload == host);
    }
    CHECK(proxy.metrics.flows_evicted.load() == expected);
}

TEST_CASE("A datagram that claims a broadcast address is dropped") {
    check_refused(kBroadcastHost);
}

TEST_CASE("A datagram is dropped if memory is too short to check its client") {
    check_refused(kOutOfMemoryHost);
}

TEST_CASE("Clients that are active at the same time each get their own answer") {
    LoopbackWorker proxy;
    std::vector<FileDescriptor> relays;
    for (std::uint8_t host = 1; host <= kFlows; ++host) {
        relays.push_back(loopback_socket());
        proxy.relay_datagram(relays.back(), host, proxy.client_port, host);
    }
    for (std::size_t flow = 0; flow < kFlows; ++flow) {
        const auto received = receive_datagram(proxy.backend);
        CHECK(received.client.sin_addr.s_addr == client_address(received.payload).s_addr);
        answer(proxy.backend, received);
    }
    for (std::uint8_t host = 1; host <= kFlows; ++host)
        CHECK(receive_datagram(relays[host - 1U]).payload == host);
}

TEST_CASE("A new client takes the place of the one that was quiet the longest") {
    LoopbackWorker proxy;
    std::vector<Received> clients;
    for (std::uint8_t host = 1; host <= kFlows; ++host) {
        proxy.relay_datagram_from(host);
        clients.push_back(receive_datagram(proxy.backend));
    }
    proxy.relay_datagram_from(1);
    static_cast<void>(receive_datagram(proxy.backend));
    proxy.relay_datagram_from(kFlows + 1);
    static_cast<void>(receive_datagram(proxy.backend));

    CHECK(proxy.metrics.flows_evicted.load() == 1);
    answer(proxy.backend, clients[1]);
    answer(proxy.backend, clients[0]);
    CHECK(receive_datagram(proxy.relay).payload == 1);
}

TEST_CASE("The address with the most clients gives up its own quietest one") {
    constexpr std::uint8_t kQuiet = 1;
    constexpr std::uint8_t kBusy = 2;
    constexpr std::uint8_t kNewcomer = 3;
    LoopbackWorker proxy;
    std::vector<Received> clients;
    const auto open = [&](std::uint8_t host, std::uint16_t port, std::uint8_t payload) {
        proxy.relay_datagram(proxy.relay, host, port, payload);
        clients.push_back(receive_datagram(proxy.backend));
    };
    const auto port = proxy.client_port;
    open(kQuiet, port, 0);
    for (std::uint8_t client = 1; client < kFlows; ++client)
        open(kBusy, static_cast<std::uint16_t>(port ^ client), client);
    open(kBusy, static_cast<std::uint16_t>(port ^ 1), 1);
    open(kNewcomer, port, kFlows);

    CHECK(proxy.metrics.flows_evicted.load() == 1);
    answer(proxy.backend, clients[2]);
    answer(proxy.backend, clients[1]);
    CHECK(receive_datagram(proxy.relay).payload == 1);
    answer(proxy.backend, clients[0]);
    CHECK(receive_datagram(proxy.relay).payload == 0);
}

TEST_CASE("A client that stays quiet past the timeout frees its place") {
    check_evictions_after_a_pause(kUdpTimeout, 0);
}

TEST_CASE("A client quiet for less than the timeout gives up its place only to a new one") {
    check_evictions_after_a_pause(Config().udp_timeout, kFlows);
}

TEST_CASE("A client behind a prohibit route is still served") {
    LoopbackWorker proxy;
    proxy.relay_datagram_from(kProhibitedHost);

    const auto received = receive_datagram(proxy.backend);
    CHECK(received.payload == kProhibitedHost);
    CHECK(received.client.sin_addr.s_addr == client_address(kProhibitedHost).s_addr);
}

} // namespace
} // namespace erikslund::mmproxy
