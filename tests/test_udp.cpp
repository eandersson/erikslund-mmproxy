#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stop_token>
#include <thread>
#include <utility>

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
    return static_cast<int>(::syscall(SYS_connect, descriptor, address, length));
}

namespace erikslund::mmproxy {
namespace {

constexpr std::size_t kFlows = 4;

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
    Metrics metrics;
    FileDescriptor relay = loopback_socket();
    std::uint16_t client_port = local_endpoint(relay).port;
    FileDescriptor backend = loopback_socket();
    Config config = udp_config(backend);
    FileDescriptor listener = make_listener(config);
    SocketAddress address = to_socket_address(local_endpoint(listener));
    std::jthread worker{[this](const std::stop_token& stop) {
        run_udp(stop, config, std::move(listener), kFlows, metrics);
    }};

    void relay_datagram_from(std::uint8_t host) const {
        const std::array<std::uint8_t, 29> datagram{
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
            0x21, 0x12, 0x00, 0x0c,
            127, 255, 255, host, 127, 0, 0, 1,
            static_cast<std::uint8_t>(client_port >> 8), static_cast<std::uint8_t>(client_port),
            0x01, 0xbb,
            host,
        };
        REQUIRE(::sendto(relay.get(), datagram.data(), datagram.size(), 0, address.data(),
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
    REQUIRE(::recvfrom(socket.get(), &received.payload, sizeof(received.payload), 0,
                       reinterpret_cast<sockaddr*>(&received.client), &length) == 1);
    return received;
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

TEST_CASE("A datagram that claims a broadcast address is dropped") {
    check_refused(kBroadcastHost);
}

TEST_CASE("A datagram is dropped if memory is too short to check its client") {
    check_refused(kOutOfMemoryHost);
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
