#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <poll.h>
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

constexpr std::uint64_t kLimitBytes = 1000;

// Stand in for a cgroup file such as memory.current, and delete it when the test ends.
class CgroupFile {
public:
    explicit CgroupFile(std::string_view name, std::string_view content)
        : path_(std::filesystem::temp_directory_path() / ("mmproxy-test-" + std::string(name))) {
        write(content);
    }
    ~CgroupFile() { std::filesystem::remove(path_); }
    CgroupFile(const CgroupFile&) = delete;
    CgroupFile& operator=(const CgroupFile&) = delete;

    void write(std::string_view content) const { std::ofstream(path_, std::ios::trunc) << content; }
    [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

TEST_CASE("A cgroup memory.max reads as bytes, and max means no limit") {
    CHECK(parse_memory_max("536870912") == 536870912);
    CHECK_FALSE(parse_memory_max("max").has_value());
    CHECK_FALSE(parse_memory_max("").has_value());
    CHECK_FALSE(parse_memory_max("0").has_value());
    CHECK_FALSE(parse_memory_max("512M").has_value());
}

TEST_CASE("memory.stat yields its page-cache line") {
    CHECK(parse_file_cache_bytes("anon 4096\nfile 8192\nkernel 1\n") == 8192);
    CHECK(parse_file_cache_bytes("file 5\n") == 5);
    CHECK_FALSE(parse_file_cache_bytes("anon 1\nfile_mapped 2\n").has_value());
    CHECK_FALSE(parse_file_cache_bytes("").has_value());
}

TEST_CASE("The memory guard reports pressure from 80% of the limit") {
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    const MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    REQUIRE(guard.enabled());
    CHECK(guard.threshold_bytes() == 800);
    CHECK_FALSE(guard.under_pressure());
    usage.write("799\n");
    CHECK_FALSE(guard.under_pressure());
    usage.write("800\n");
    CHECK(guard.under_pressure());
}

TEST_CASE("Page cache the kernel can reclaim does not count as pressure") {
    const CgroupFile usage("memory.current", "900\n");
    const CgroupFile stat("memory.stat", "anon 100\nfile 200\n");
    const MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    CHECK_FALSE(guard.under_pressure());
    stat.write("anon 800\nfile 50\n");
    CHECK(guard.under_pressure());
}

TEST_CASE("A heap release starts at most once a second after the last one finished") {
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    const auto start = std::chrono::steady_clock::now();
    CHECK(guard.start_heap_release(start));
    guard.finish_heap_release(start + std::chrono::milliseconds(100));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::milliseconds(100)));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::seconds(1)));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::milliseconds(1099)));
    CHECK(guard.start_heap_release(start + std::chrono::milliseconds(1100)));
    MemoryGuard off;
    CHECK_FALSE(off.start_heap_release(start));
}

TEST_CASE("Workers sharing a memory guard start one heap release a second between them") {
    constexpr int kWorkers = 4;
    constexpr int kChecks = 1000;
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    const auto start = std::chrono::steady_clock::now();
    std::atomic_int started{0};
    {
        std::vector<std::jthread> workers;
        for (int worker = 0; worker < kWorkers; ++worker)
            workers.emplace_back([&guard, &started, start] {
                for (int check = 0; check < kChecks; ++check) {
                    const auto now = start + std::chrono::milliseconds(check);
                    if (guard.start_heap_release(now)) {
                        started.fetch_add(1);
                        guard.finish_heap_release(now);
                    }
                }
            });
    }
    CHECK(started.load() == 1);
}

TEST_CASE("A heap release counts as running until it finishes, for at most 250 ms") {
    using Release = MemoryGuard::HeapRelease;
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    const auto start = std::chrono::steady_clock::now();
    CHECK(guard.heap_release_since(start) == Release::None);
    REQUIRE(guard.start_heap_release(start));
    CHECK(guard.heap_release_since(start - std::chrono::milliseconds(1)) == Release::Running);
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(249)) == Release::Running);
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(250)) == Release::None);
    guard.finish_heap_release(start + std::chrono::milliseconds(100));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(100)) == Release::None);
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(101)) == Release::None);
}

TEST_CASE("Pressure read before a heap release finished is stale") {
    using Release = MemoryGuard::HeapRelease;
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(guard.start_heap_release(start));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(50)) == Release::Running);
    guard.finish_heap_release(start + std::chrono::milliseconds(100));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(50)) == Release::Finished);
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(99)) == Release::Finished);
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(100)) == Release::None);
}

TEST_CASE("A heap release waits for the previous one to finish") {
    using Release = MemoryGuard::HeapRelease;
    const CgroupFile usage("memory.current", "0\n");
    const CgroupFile stat("memory.stat", "anon 0\nfile 0\n");
    MemoryGuard guard(
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()});
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(guard.start_heap_release(start));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::seconds(1)));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::milliseconds(1500)));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(1500)) == Release::None);
    guard.finish_heap_release(start + std::chrono::milliseconds(1600));
    CHECK_FALSE(guard.start_heap_release(start + std::chrono::milliseconds(2599)));
    CHECK(guard.start_heap_release(start + std::chrono::milliseconds(2600)));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(2600)) == Release::Running);
    guard.finish_heap_release(start + std::chrono::milliseconds(2700));
    CHECK(guard.heap_release_since(start + std::chrono::milliseconds(2650)) == Release::Finished);
}

TEST_CASE("Without a usable cgroup limit the memory guard stays off") {
    const MemoryGuard off;
    CHECK_FALSE(off.enabled());
    CHECK_FALSE(off.under_pressure());
    const MemoryGuard missing(MemoryLimit{.bytes = kLimitBytes,
                                          .usage_path = "/nonexistent/memory.current",
                                          .stat_path = "/nonexistent/memory.stat",
                                          .from_parent_cgroup = false});
    CHECK_FALSE(missing.enabled());
    CHECK_FALSE(missing.under_pressure());
}

constexpr std::string_view kUnknownHeader = "PROXY UNKNOWN\r\n";
constexpr int kClientReceiveBuffer = 4096;
constexpr int kProxySendBuffer = 64 * 1024;

template <typename Condition>
[[nodiscard]] bool eventually(Condition condition) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!condition()) {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

std::size_t open_sockets() {
    std::size_t sockets = 0;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) {
        std::error_code error;
        if (std::filesystem::read_symlink(entry.path(), error).native().starts_with("socket:"))
            ++sockets;
    }
    return sockets;
}

void set_buffer(const FileDescriptor& socket, int option, int bytes) {
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, option, &bytes, sizeof(bytes)) == 0);
}

FileDescriptor loopback_socket() {
    FileDescriptor socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    REQUIRE(socket);
    const timeval timeout{.tv_sec = 5, .tv_usec = 0};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    return socket;
}

Endpoint local_endpoint(const FileDescriptor& socket) {
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    REQUIRE(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto endpoint = from_socket_address(address);
    REQUIRE(endpoint.has_value());
    return *endpoint;
}

FileDescriptor listen_on_loopback() {
    auto socket = loopback_socket();
    const auto any_port = to_socket_address(*parse_endpoint("127.0.0.1:0"));
    REQUIRE(::bind(socket.get(), any_port.data(), any_port.length) == 0);
    REQUIRE(::listen(socket.get(), 1) == 0);
    return socket;
}

Config loopback_config(const FileDescriptor& backend_listener) {
    Config config;
    config.listen = *parse_endpoint("127.0.0.1:0");
    config.backend_ipv4 = local_endpoint(backend_listener);
    REQUIRE(config.trusted.add("127.0.0.1/32"));
    return config;
}

FileDescriptor proxy_listener(const Config& config) {
    auto listener = make_listener(config);
    set_buffer(listener, SO_SNDBUF, kProxySendBuffer);
    return listener;
}

FileDescriptor connect_client(const SocketAddress& proxy) {
    auto client = loopback_socket();
    set_buffer(client, SO_RCVBUF, kClientReceiveBuffer);
    REQUIRE(::connect(client.get(), proxy.data(), proxy.length) == 0);
    return client;
}

void send_all(const FileDescriptor& socket, std::span<const char> bytes) {
    while (!bytes.empty()) {
        const auto sent = ::send(socket.get(), bytes.data(), bytes.size(), MSG_NOSIGNAL);
        REQUIRE(sent > 0);
        bytes = bytes.subspan(static_cast<std::size_t>(sent));
    }
}

struct Received {
    std::size_t bytes = 0;
    bool ended_cleanly = false;
};

Received receive_until_end(const FileDescriptor& socket) {
    Received received;
    std::vector<char> buffer(65'536);
    auto count = ::recv(socket.get(), buffer.data(), buffer.size(), 0);
    for (; count > 0; count = ::recv(socket.get(), buffer.data(), buffer.size(), 0))
        received.bytes += static_cast<std::size_t>(count);
    received.ended_cleanly = count == 0;
    return received;
}

struct LoopbackProxy {
    CgroupFile usage{"memory.current", "0\n"};
    CgroupFile stat{"memory.stat", "anon 0\nfile 0\n"};
    MemoryGuard guard{
        MemoryLimit{.bytes = kLimitBytes, .usage_path = usage.path(), .stat_path = stat.path()}};
    FileDescriptor backend_listener = listen_on_loopback();
    Config config = loopback_config(backend_listener);
    FileDescriptor listener = proxy_listener(config);
    SocketAddress address = to_socket_address(local_endpoint(listener));
    Metrics metrics;
    Balancer balancer{1};
    FairShare fair_share{config.max_connections};
    TcpShared shared{.balancer = balancer, .fair_share = fair_share, .memory_guard = guard};
    std::jthread worker{[this](const std::stop_token& stop) {
        run_tcp(stop, config, std::move(listener), config.max_connections, metrics, shared, 0);
    }};

    [[nodiscard]] bool paused() const { return metrics.memory_paused_us.load() != 0; }
};

TEST_CASE("A worker keeps unsent data on close while a heap release may relieve the pressure") {
    constexpr std::size_t kResponseBytes = 32 * 1024;
    LoopbackProxy proxy;
    const auto client = connect_client(proxy.address);
    send_all(client, kUnknownHeader);
    REQUIRE(::shutdown(client.get(), SHUT_WR) == 0);
    FileDescriptor backend(::accept4(proxy.backend_listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    REQUIRE(backend);
    REQUIRE(receive_until_end(backend).ended_cleanly);

    const auto release_start = std::chrono::steady_clock::now() + std::chrono::minutes(1);
    REQUIRE(proxy.guard.start_heap_release(release_start));
    proxy.usage.write("900\n");
    REQUIRE(eventually([&proxy] { return proxy.paused(); }));
    SUBCASE("The release is still running") {}
    SUBCASE("The release finished after the reading") {
        proxy.guard.finish_heap_release(release_start);
    }

    const auto sockets_before = open_sockets();
    const std::vector<char> response(kResponseBytes, 'x');
    send_all(backend, response);
    backend.reset();
    REQUIRE(eventually([sockets_before] { return open_sockets() + 3 <= sockets_before; }));
    const auto received = receive_until_end(client);
    CHECK(received.bytes == kResponseBytes);
    CHECK(received.ended_cleanly);
}

TEST_CASE("A worker stops accepting when pressure outlasts another worker's heap release") {
    LoopbackProxy proxy;
    const auto release_start = std::chrono::steady_clock::now();
    REQUIRE(proxy.guard.start_heap_release(release_start));
    proxy.guard.finish_heap_release(release_start + std::chrono::minutes(1));
    proxy.usage.write("900\n");
    REQUIRE(eventually([&proxy] { return proxy.paused(); }));
    const auto client = connect_client(proxy.address);
    send_all(client, kUnknownHeader);
    pollfd backend{.fd = proxy.backend_listener.get(), .events = POLLIN, .revents = 0};
    CHECK(::poll(&backend, 1, 100) == 0);
}

} // namespace
} // namespace erikslund::mmproxy
