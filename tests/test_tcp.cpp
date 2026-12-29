#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <random>
#include <span>
#include <stop_token>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include "mmproxy/address.hpp"
#include "mmproxy/balancer.hpp"
#include "mmproxy/config.hpp"
#include "mmproxy/fair_share.hpp"
#include "mmproxy/file_descriptor.hpp"
#include "mmproxy/memory_guard.hpp"
#include "mmproxy/metrics.hpp"
#include "mmproxy/socket.hpp"
#include "mmproxy/tcp.hpp"
#include "test_sockets.hpp"

namespace {

std::atomic<bool> refuse_registrations = false;
std::atomic<bool> refuse_splicing = false;
std::atomic<bool> fail_next_splice = false;

} // namespace

extern "C" int epoll_ctl(int epoll, int operation, int descriptor, epoll_event* event) noexcept {
    if (operation == EPOLL_CTL_ADD && refuse_registrations) {
        errno = ENOSPC;
        return -1;
    }
    return static_cast<int>(::syscall(SYS_epoll_ctl, epoll, operation, descriptor, event));
}

extern "C" ssize_t splice(int source, off64_t* source_offset, int destination,
                          off64_t* destination_offset, std::size_t size, unsigned int flags) {
    if (refuse_splicing) {
        errno = EINVAL;
        return -1;
    }
    if (fail_next_splice.exchange(false)) {
        errno = EIO;
        return -1;
    }
    return ::syscall(SYS_splice, source, source_offset, destination, destination_offset, size,
                     flags);
}

namespace erikslund::mmproxy {
namespace {

constexpr std::string_view kUnknownHeader = "PROXY UNKNOWN\r\n";
constexpr int kSmallReceiveBuffer = 4096;
constexpr std::size_t kConnections = 4;
constexpr std::size_t kStreamBytes = 2 << 20;
constexpr std::size_t kAfterUrgentByte = 20'000;
constexpr std::size_t kAnswerBytes = 32 << 10;
constexpr std::size_t kMaxKeptBytes = 2 * kStreamBytes;
constexpr auto kReceiveDeadline = std::chrono::seconds(10);
constexpr auto kPauseBeforeReading = std::chrono::milliseconds(100);
constexpr auto kIdleTimeout = std::chrono::milliseconds(400);
constexpr auto kHeaderTimeout = std::chrono::milliseconds(200);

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

FileDescriptor backend_listener() {
    auto socket = small_window_socket();
    const auto any_port = to_socket_address(*parse_endpoint("127.0.0.1:0"));
    REQUIRE(::bind(socket.get(), any_port.data(), any_port.length) == 0);
    REQUIRE(::listen(socket.get(), static_cast<int>(kConnections)) == 0);
    return socket;
}

using ConfigChange = void (*)(Config&);

Config one_grown_pipe_config(const FileDescriptor& backend, ConfigChange change) {
    Config config;
    config.listen = *parse_endpoint("127.0.0.1:0");
    config.backend_ipv4 = local_endpoint(backend);
    config.streaming_pipe_budget = 1;
    REQUIRE(config.trusted.add("127.0.0.1/32"));
    change(config);
    return config;
}

struct LoopbackWorker {
    explicit LoopbackWorker(ConfigChange change = [](Config&) {})
        : config(one_grown_pipe_config(backend, change)) {}

    Metrics metrics;
    FileDescriptor backend = backend_listener();
    Config config;
    FileDescriptor listener = make_listener(config);
    SocketAddress address = to_socket_address(local_endpoint(listener));
    MemoryGuard guard;
    Balancer balancer{config.workers, config.max_connections};
    FairShare fair_share{config.max_connections};
    TcpShared shared{.balancer = balancer, .fair_share = fair_share, .memory_guard = guard};
    std::jthread worker{[this](const std::stop_token& stop) {
        run_tcp(stop, config, std::move(listener), metrics, shared, 0);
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

enum class End { StillOpen, Normal, Reset };

struct Received {
    std::vector<char> bytes;
    End end = End::StillOpen;
};

Received receive_all(const FileDescriptor& socket) {
    const auto deadline = std::chrono::steady_clock::now() + kReceiveDeadline;
    Received received;
    std::vector<char> chunk(64 << 10);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto count = ::recv(socket.get(), chunk.data(), chunk.size(), 0);
        if (count <= 0) {
            if (count == 0)
                received.end = End::Normal;
            else if (errno == ECONNRESET)
                received.end = End::Reset;
            return received;
        }
        const auto kept = std::min(static_cast<std::size_t>(count),
                                   kMaxKeptBytes - received.bytes.size());
        received.bytes.insert(received.bytes.end(), chunk.data(), chunk.data() + kept);
    }
    return received;
}

std::jthread send_endlessly(const FileDescriptor& socket, const std::vector<char>& bytes) {
    return std::jthread([&socket, &bytes](const std::stop_token& stop) {
        while (!stop.stop_requested() && send_bytes(socket, bytes))
            continue;
    });
}

void close_with_reset(FileDescriptor& socket) {
    const linger reset{.l_onoff = 1, .l_linger = 0};
    REQUIRE(::setsockopt(socket.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0);
    socket = FileDescriptor();
}

bool wait_until_acknowledged(const FileDescriptor& socket) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    int unacknowledged = 0;
    while (::ioctl(socket.get(), TIOCOUTQ, &unacknowledged) == 0) {
        if (unacknowledged == 0)
            return true;
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}

struct Pair {
    explicit Pair(const LoopbackWorker& proxy) : Pair(proxy, proxy.address) {}

    Pair(const LoopbackWorker& proxy, const SocketAddress& address) {
        REQUIRE(::connect(client.get(), address.data(), address.length) == 0);
        REQUIRE(send_bytes(client, kUnknownHeader));
        backend = FileDescriptor(::accept4(proxy.backend.get(), nullptr, nullptr, SOCK_CLOEXEC));
        REQUIRE(backend);
    }

    FileDescriptor client = small_window_socket();
    FileDescriptor backend;
};

struct HeldConnects {
    HeldConnects() { hold_connects = true; }
    HeldConnects(const HeldConnects&) = delete;
    HeldConnects& operator=(const HeldConnects&) = delete;
    ~HeldConnects() {
        hold_connects = false;
        hold_connects.notify_all();
    }
};

void stop_forwarding(LoopbackWorker& proxy) {
    const Pair opened_later(proxy);
    const timeval timeout{.tv_sec = 0, .tv_usec = 500'000};
    REQUIRE(::setsockopt(opened_later.backend.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout)) == 0);
    proxy.worker.request_stop();
    char last_byte = 'x';
    REQUIRE(send_bytes(opened_later.client, std::span(&last_byte, 1)));
    static_cast<void>(::recv(opened_later.backend.get(), &last_byte, sizeof(last_byte), 0));
    std::this_thread::sleep_for(kPauseBeforeReading);
}

struct Stream {
    std::vector<char> sent;
    std::vector<char> received = std::vector<char>(kStreamBytes);
    bool sent_all = false;
    bool received_exactly = false;
};

void check_that_streams_arrive_whole() {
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

TEST_CASE("Streams sharing a worker's pipes each arrive whole and in order") {
    check_that_streams_arrive_whole();
}

TEST_CASE("Streams arrive whole and in order where the kernel refuses to splice") {
    refuse_splicing = true;
    check_that_streams_arrive_whole();
    refuse_splicing = false;
}

TEST_CASE("A worker at its connection limit turns only the next client away") {
    LoopbackWorker proxy([](Config& config) { config.max_connections = 1; });
    const Pair admitted(proxy);
    const auto refused = small_window_socket();
    REQUIRE(::connect(refused.get(), proxy.address.data(), proxy.address.length) == 0);

    CHECK(receive_all(refused).end == End::Normal);
    CHECK(proxy.metrics.limit_reached.load() == 1);
    char byte = 'x';
    REQUIRE(send_bytes(admitted.client, std::span(&byte, 1)));
    CHECK(::recv(admitted.backend.get(), &byte, sizeof(byte), 0) == 1);
}

TEST_CASE("Clients that leave make room for the next ones") {
    constexpr std::size_t kSlots = 8;
    LoopbackWorker proxy([](Config& config) { config.max_connections = kSlots; });
    for (std::size_t visit = 0; visit < 2 * kSlots; ++visit)
        static_cast<void>(Pair(proxy));
    CHECK(proxy.metrics.limit_reached.load() == 0);
    CHECK(proxy.metrics.share_refused.load() == 0);
}

TEST_CASE("A client that sends no header is dropped after the header timeout") {
    LoopbackWorker proxy([](Config& config) { config.header_timeout = kHeaderTimeout; });
    const auto silent = small_window_socket();
    const auto started = std::chrono::steady_clock::now();
    REQUIRE(::connect(silent.get(), proxy.address.data(), proxy.address.length) == 0);
    CHECK(receive_all(silent).end == End::Normal);
    const auto waited = std::chrono::steady_clock::now() - started;
    CHECK(waited >= kHeaderTimeout);
    CHECK(waited < Config().header_timeout);
    CHECK(proxy.metrics.header_timeouts.load() == 1);
}

TEST_CASE("Every slot is filled before a client is turned away, whichever worker accepts") {
    LoopbackWorker proxy([](Config& config) {
        config.workers = 2;
        config.max_connections = 3;
    });
    auto listener = make_listener(proxy.config);
    const auto address = to_socket_address(local_endpoint(listener));
    Metrics metrics;
    const std::jthread second_worker{[&](const std::stop_token& stop) {
        run_tcp(stop, proxy.config, std::move(listener), metrics, proxy.shared, 1);
    }};
    std::vector<Pair> admitted;
    while (admitted.size() < proxy.config.max_connections)
        admitted.emplace_back(proxy, address);
    CHECK(metrics.limit_reached.load() == 0);

    const auto refused = small_window_socket();
    REQUIRE(::connect(refused.get(), address.data(), address.length) == 0);
    CHECK(receive_all(refused).end == End::Normal);
    CHECK(metrics.limit_reached.load() == 1);
}

TEST_CASE("A client refused after sending data gets a reset") {
    constexpr std::string_view kUpload = "PROXY UNKNOWN\r\nupload";
    constexpr int kHeldByOthers = 7;
    ConfigChange change = [](Config& config) { config.max_connections = kHeldByOthers + 1; };
    SUBCASE("It is over its share") {}
    SUBCASE("Its backend refuses the connection") {
        change = [](Config& config) { config.backend_ipv4 = *parse_endpoint("127.0.0.1:1"); };
    }
    SUBCASE("Its address family has no backend") {
        change = [](Config& config) { config.backend_ipv4.reset(); };
    }
    LoopbackWorker proxy(change);
    const auto relay = parse_endpoint("127.0.0.1:0")->address;
    for (int held = 0; held < kHeldByOthers; ++held)
        REQUIRE(proxy.fair_share.admit(relay));
    const auto client = small_window_socket();
    REQUIRE(::connect(client.get(), proxy.address.data(), proxy.address.length) == 0);
    REQUIRE(send_bytes(client, kUpload));
    const auto received = receive_all(client);
    CHECK(received.bytes.empty());
    CHECK(received.end == End::Reset);
}

TEST_CASE("A stream outlives the idle timeout as long as bytes keep coming") {
    constexpr auto kPause = std::chrono::milliseconds(50);
    LoopbackWorker proxy([](Config& config) { config.idle_timeout = kIdleTimeout; });
    const Pair pair(proxy);
    char byte = 'x';
    for (auto waited = kPause; waited < 2 * kIdleTimeout; waited += kPause) {
        std::this_thread::sleep_for(kPause);
        REQUIRE(send_bytes(pair.client, std::span(&byte, 1)));
        REQUIRE(::recv(pair.backend.get(), &byte, sizeof(byte), 0) == 1);
    }
    CHECK(::recv(pair.backend.get(), &byte, sizeof(byte), 0) == 0);
}

TEST_CASE("A new listener can use the address right after the old one closed") {
    Config config;
    config.listen = *parse_endpoint("127.0.0.1:0");
    auto listener = make_listener(config);
    config.listen = local_endpoint(listener);
    const auto address = to_socket_address(config.listen);
    auto client = small_window_socket();
    REQUIRE(::connect(client.get(), address.data(), address.length) == 0);
    {
        pollfd waiting{.fd = listener.get(), .events = POLLIN, .revents = 0};
        REQUIRE(::poll(&waiting, 1, 5'000) == 1);
        const FileDescriptor accepted(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
        REQUIRE(accepted);
    }
    client = FileDescriptor();
    listener = FileDescriptor();
    CHECK_NOTHROW(static_cast<void>(make_listener(config)));
}

TEST_CASE("Everything received before a reset is delivered, also past an urgent byte") {
    LoopbackWorker proxy;
    Pair pair(proxy);
    const int enabled = 1;
    REQUIRE(::setsockopt(pair.backend.get(), SOL_SOCKET, SO_OOBINLINE, &enabled,
                         sizeof(enabled)) == 0);
    auto sent = stream_bytes(0);
    sent.resize(kStreamBytes * 3 / 4);
    const auto before = std::span(sent).first(sent.size() - kAfterUrgentByte - 1);
    const auto after = std::span(sent).last(kAfterUrgentByte);
    REQUIRE(send_bytes(pair.client, before));
    REQUIRE(::send(pair.client.get(), &sent[before.size()], 1, MSG_OOB) == 1);
    REQUIRE(send_bytes(pair.client, after));
    REQUIRE(wait_until_acknowledged(pair.client));
    close_with_reset(pair.client);

    const auto received = receive_all(pair.backend);
    CHECK(received.bytes.size() == sent.size());
    CHECK(received.bytes == sent);
    CHECK(received.end == End::Reset);
}

TEST_CASE("An answer arrives although the backend resets the connection at once") {
    bool finished = false;
    SUBCASE("The answer was cut off") {}
    SUBCASE("The answer was finished") { finished = true; }
    LoopbackWorker proxy;
    const auto client = small_window_socket();
    REQUIRE(::connect(client.get(), proxy.address.data(), proxy.address.length) == 0);
    {
        const HeldConnects held;
        REQUIRE(send_bytes(client, kUnknownHeader));
        FileDescriptor backend(::accept4(proxy.backend.get(), nullptr, nullptr, SOCK_CLOEXEC));
        REQUIRE(send_bytes(backend, kUnknownHeader));
        if (finished)
            REQUIRE(::shutdown(backend.get(), SHUT_WR) == 0);
        close_with_reset(backend);
    }
    const auto received = receive_all(client);
    CHECK(std::ranges::equal(received.bytes, kUnknownHeader));
    CHECK(received.end == (finished ? End::Normal : End::Reset));
}

TEST_CASE("A stream cut short because its socket can't be watched ends with a reset") {
    LoopbackWorker proxy;
    Pair pair(proxy);
    const auto sent = stream_bytes(0);
    REQUIRE(send_bytes(pair.client, std::span(sent).first(sent.size() / 2)));
    std::jthread upload{[&] {
        static_cast<void>(send_bytes(pair.client, std::span(sent).last(sent.size() / 2)));
        static_cast<void>(send_bytes(pair.client, sent));
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    refuse_registrations = true;
    const auto received = receive_all(pair.backend);
    refuse_registrations = false;
    CHECK(received.bytes.size() < 2 * sent.size());
    CHECK(received.end == End::Reset);
}

TEST_CASE("A download given up because a system call failed ends with a reset") {
    LoopbackWorker proxy;
    const Pair pair(proxy);
    const auto sent = stream_bytes(0);
    fail_next_splice = true;
    std::jthread upload{[&] {
        static_cast<void>(send_bytes(pair.client, sent));
        static_cast<void>(::shutdown(pair.client.get(), SHUT_WR));
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const auto uploaded = receive_all(pair.backend);
    CHECK(uploaded.bytes == sent);
    REQUIRE_FALSE(fail_next_splice.exchange(false));
    CHECK(receive_all(pair.client).end == End::Reset);
}

TEST_CASE("A stream cut off because the proxy stops ends with a reset") {
    LoopbackWorker proxy;
    const Pair pair(proxy);
    bool upload = false;
    SUBCASE("An upload") { upload = true; }
    SUBCASE("A download") {}
    const auto& sender = upload ? pair.client : pair.backend;
    const auto& receiver = upload ? pair.backend : pair.client;
    const auto sent = stream_bytes(0);
    const auto endless = send_endlessly(sender, sent);
    char byte{};
    REQUIRE(::recv(receiver.get(), &byte, sizeof(byte), 0) == 1);
    proxy.worker.request_stop();
    CHECK(receive_all(receiver).end == End::Reset);
}

TEST_CASE("Data sent before the proxy stops still arrives ahead of the reset") {
    LoopbackWorker proxy;
    Pair pair(proxy);
    auto answer = stream_bytes(0);
    answer.resize(kAnswerBytes);
    REQUIRE(send_bytes(pair.backend, answer));
    REQUIRE(wait_until_acknowledged(pair.backend));
    SUBCASE("The stream was still open") {}
    SUBCASE("The sender had just reset it") { close_with_reset(pair.backend); }
    stop_forwarding(proxy);
    const auto received = receive_all(pair.client);
    CHECK(received.bytes == answer);
    CHECK(received.end == End::Reset);
}

TEST_CASE("A finished stream is read only after the proxy gave up waiting") {
    bool upload = false;
    bool still_sending = false;
    SUBCASE("A download arrives whole") {}
    SUBCASE("A download is reset if its client was still sending") { still_sending = true; }
    SUBCASE("An upload arrives whole") { upload = true; }
    SUBCASE("An upload is reset if its backend was still sending") {
        upload = true;
        still_sending = true;
    }
    LoopbackWorker proxy;
    const Pair pair(proxy);
    const auto& sender = upload ? pair.client : pair.backend;
    const auto& receiver = upload ? pair.backend : pair.client;
    auto sent = stream_bytes(0);
    sent.resize(kAnswerBytes);
    REQUIRE(send_bytes(sender, sent));
    REQUIRE(::shutdown(sender.get(), SHUT_WR) == 0);
    REQUIRE(wait_until_acknowledged(sender));
    stop_forwarding(proxy);
    if (still_sending)
        REQUIRE(send_bytes(receiver, kUnknownHeader));
    proxy.worker.join();
    const auto received = receive_all(receiver);
    CHECK((received.bytes == sent) != still_sending);
    CHECK(received.end == (still_sending ? End::Reset : End::Normal));
}

TEST_CASE("A stopping proxy takes no new clients while it waits for the last bytes") {
    LoopbackWorker proxy;
    const Pair pair(proxy);
    auto answer = stream_bytes(0);
    answer.resize(kAnswerBytes);
    REQUIRE(send_bytes(pair.backend, answer));
    REQUIRE(wait_until_acknowledged(pair.backend));
    stop_forwarding(proxy);
    const auto late = small_window_socket();
    CHECK(::connect(late.get(), proxy.address.data(), proxy.address.length) != 0);
    CHECK(receive_all(pair.client).bytes == answer);
}

TEST_CASE("A finished stream arrives whole although its receiver sends while the proxy stops") {
    LoopbackWorker proxy;
    const Pair pair(proxy);
    bool upload = false;
    SUBCASE("An upload") { upload = true; }
    SUBCASE("A download") {}
    const auto& sender = upload ? pair.client : pair.backend;
    const auto& receiver = upload ? pair.backend : pair.client;
    auto sent = stream_bytes(0);
    sent.resize(kAnswerBytes);
    REQUIRE(send_bytes(sender, sent));
    REQUIRE(::shutdown(sender.get(), SHUT_WR) == 0);
    REQUIRE(wait_until_acknowledged(sender));
    const auto endless = send_endlessly(receiver, sent);
    Received cut_off;
    std::jthread reader{[&cut_off, &sender] { cut_off = receive_all(sender); }};
    stop_forwarding(proxy);
    const auto received = receive_all(receiver);
    CHECK(received.bytes == sent);
    CHECK(received.end == End::Normal);
    reader.join();
    CHECK(cut_off.end == End::Reset);
}

} // namespace
} // namespace erikslund::mmproxy
