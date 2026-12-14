#include <doctest/doctest.h>

#include <array>
#include <cstddef>
#include <random>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <sys/socket.h>
#include <sys/time.h>

#include "mmproxy/address.hpp"
#include "mmproxy/balancer.hpp"
#include "mmproxy/config.hpp"
#include "mmproxy/fair_share.hpp"
#include "mmproxy/file_descriptor.hpp"
#include "mmproxy/memory_guard.hpp"
#include "mmproxy/metrics.hpp"
#include "mmproxy/socket.hpp"
#include "mmproxy/tcp.hpp"

namespace erikslund::mmproxy {
namespace {

constexpr std::string_view kUnknownHeader = "PROXY UNKNOWN\r\n";
constexpr int kSmallReceiveBuffer = 4096;
constexpr std::size_t kConnections = 4;
constexpr std::size_t kStreamBytes = 2 << 20;

FileDescriptor small_window_socket() {
    FileDescriptor socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    REQUIRE(socket);
    const timeval timeout{.tv_sec = 5, .tv_usec = 0};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    const int buffer = kSmallReceiveBuffer;
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) == 0);
    return socket;
}

Endpoint local_endpoint(const FileDescriptor& socket) {
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    REQUIRE(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto endpoint = from_socket_address(address);
    if (!endpoint)
        throw std::runtime_error("getsockname returned an unsupported address family");
    return *endpoint;
}

FileDescriptor backend_listener() {
    auto socket = small_window_socket();
    const auto any_port = to_socket_address(*parse_endpoint("127.0.0.1:0"));
    REQUIRE(::bind(socket.get(), any_port.data(), any_port.length) == 0);
    REQUIRE(::listen(socket.get(), static_cast<int>(kConnections)) == 0);
    return socket;
}

Config one_grown_pipe_config(const FileDescriptor& backend) {
    Config config;
    config.listen = *parse_endpoint("127.0.0.1:0");
    config.backend_ipv4 = local_endpoint(backend);
    config.streaming_pipe_budget = 1;
    REQUIRE(config.trusted.add("127.0.0.1/32"));
    return config;
}

struct LoopbackWorker {
    Metrics metrics;
    FileDescriptor backend = backend_listener();
    Config config = one_grown_pipe_config(backend);
    FileDescriptor listener = make_listener(config);
    SocketAddress address = to_socket_address(local_endpoint(listener));
    MemoryGuard guard;
    Balancer balancer{1};
    FairShare fair_share{config.max_connections};
    TcpShared shared{.balancer = balancer, .fair_share = fair_share, .memory_guard = guard};
    std::jthread worker{[this](const std::stop_token& stop) {
        run_tcp(stop, config, std::move(listener), config.max_connections, metrics, shared, 0);
    }};
};

std::vector<char> stream_bytes(std::size_t stream) {
    std::vector<char> bytes(kStreamBytes);
    std::minstd_rand generator(static_cast<std::minstd_rand::result_type>(stream + 1));
    for (auto& byte : bytes)
        byte = static_cast<char>(generator());
    return bytes;
}

bool send_bytes(const FileDescriptor& socket, std::span<const char> bytes) {
    while (!bytes.empty()) {
        const auto sent = ::send(socket.get(), bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (sent <= 0)
            return false;
        bytes = bytes.subspan(static_cast<std::size_t>(sent));
    }
    return true;
}

bool receive_exactly(const FileDescriptor& socket, std::span<char> bytes) {
    while (!bytes.empty()) {
        const auto count = ::recv(socket.get(), bytes.data(), bytes.size(), 0);
        if (count <= 0)
            return false;
        bytes = bytes.subspan(static_cast<std::size_t>(count));
    }
    // A duplicated tail would pass a check of the first kStreamBytes alone.
    char extra{};
    return ::recv(socket.get(), &extra, sizeof(extra), 0) == 0;
}

struct Stream {
    std::vector<char> sent;
    std::vector<char> received = std::vector<char>(kStreamBytes);
    bool sent_all = false;
    bool received_exactly = false;
};

TEST_CASE("Streams sharing a worker's pipes each arrive whole and in order") {
    LoopbackWorker proxy;
    std::vector<FileDescriptor> clients;
    std::vector<FileDescriptor> backends;
    for (std::size_t index = 0; index < kConnections; ++index) {
        clients.push_back(small_window_socket());
        REQUIRE(::connect(clients.back().get(), proxy.address.data(), proxy.address.length) == 0);
        REQUIRE(send_bytes(clients.back(), kUnknownHeader));
        backends.emplace_back(::accept4(proxy.backend.get(), nullptr, nullptr, SOCK_CLOEXEC));
        REQUIRE(backends.back());
    }
    std::array<Stream, 2 * kConnections> streams;
    for (std::size_t index = 0; index < streams.size(); ++index)
        streams[index].sent = stream_bytes(index);
    {
        std::vector<std::jthread> threads;
        for (std::size_t index = 0; index < streams.size(); ++index) {
            auto& stream = streams[index];
            const auto connection = index % kConnections;
            const bool upload = index < kConnections;
            const auto& from = upload ? clients[connection] : backends[connection];
            const auto& to = upload ? backends[connection] : clients[connection];
            threads.emplace_back([&from, &stream] {
                stream.sent_all =
                    send_bytes(from, stream.sent) && ::shutdown(from.get(), SHUT_WR) == 0;
            });
            threads.emplace_back([&to, &stream] {
                stream.received_exactly = receive_exactly(to, stream.received);
            });
        }
    }
    for (std::size_t index = 0; index < streams.size(); ++index) {
        CAPTURE(index);
        const auto& stream = streams[index];
        CHECK(stream.sent_all);
        CHECK(stream.received_exactly);
        CHECK(stream.received == stream.sent);
    }
}

} // namespace
} // namespace erikslund::mmproxy
