#include "mmproxy/tcp.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <list>
#include <optional>
#include <ranges>
#include <span>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <linux/sockios.h>
#include <malloc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "mmproxy/proxy_protocol.hpp"

namespace erikslund::mmproxy {
namespace {

using Clock = std::chrono::steady_clock;
using ConnectionId = std::uint64_t;
using DeadlineQueue = std::list<ConnectionId>;

constexpr std::size_t kInitialHeaderBytes = 512;
constexpr std::size_t kScratchBytes = 64 << 10;
constexpr std::size_t kMinimumSpliceBytes = 16 << 10;
constexpr std::size_t kSpliceRequestBytes = kStreamingPipeBytes;
constexpr std::size_t kSpliceRoundsPerEvent = 16;
constexpr unsigned int kSpliceFlags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
constexpr std::size_t kEventBatch = 64;
constexpr std::size_t kAcceptBatch = 32;
constexpr auto kPollInterval = std::chrono::milliseconds(250);
constexpr auto kPipeGrowthRetryInterval = std::chrono::seconds(1);
constexpr auto kMemoryPollInterval = std::chrono::milliseconds(25);
constexpr auto kMemoryCheckInterval = std::chrono::milliseconds(5);
constexpr std::size_t kShedDivisor = 8;
constexpr auto kOrphanTimeout = std::chrono::milliseconds(60'000);
constexpr auto kBlockedPeerTimeout = std::chrono::milliseconds(5'000);
constexpr auto kAcknowledgementCheckInterval = std::chrono::milliseconds(20);
constexpr auto kStopDeliveryTimeout = std::chrono::milliseconds(1'000);
constexpr std::uint64_t kListenerToken = 0;
constexpr std::uint64_t kInboxToken = 1;
constexpr unsigned int kSideBits = 1;
constexpr std::uint64_t kSideMask = (std::uint64_t{1} << kSideBits) - 1;
constexpr std::uint32_t kReadEvents = EPOLLIN | EPOLLRDHUP;
constexpr std::uint32_t kReadReady = kReadEvents | EPOLLHUP;
constexpr std::uint32_t kWriteReady = EPOLLOUT | EPOLLHUP;
constexpr std::uint32_t kSocketChanges = EPOLLOUT | EPOLLET;

enum class Phase : std::uint8_t { Header, Connecting, Forwarding, Salvaging, Closing };
constexpr std::size_t kPhaseCount = 5;
static_assert(static_cast<std::size_t>(Phase::Closing) + 1 == kPhaseCount);

bool is_draining(Phase phase) {
    return phase == Phase::Salvaging || phase == Phase::Closing;
}

enum class Side : std::uint8_t { Client, Backend };

enum class Result {
    Keep,
    Done,
    ClientClosed,
    InvalidHeader,
    BackendFailed,
    ResourceLimit,
    OverShare,
    Salvaged,
};

enum class PumpStatus {
    Ok,
    SourceEnded,
    SourceFailed,
    DestinationFailed,
    CopyInstead,
};

struct Readiness {
    bool source_readable = false;
    bool destination_writable = false;
};

constexpr Readiness kFullyReady{.source_readable = true, .destination_writable = true};

std::uint64_t event_token(ConnectionId id, Side side) {
    return (id << kSideBits) | static_cast<std::uint64_t>(side);
}

ConnectionId token_connection(std::uint64_t token) {
    return token >> kSideBits;
}

Side token_side(std::uint64_t token) {
    return static_cast<Side>(token & kSideMask);
}

Side opposite(Side side) {
    return side == Side::Client ? Side::Backend : Side::Client;
}

Side side_that_failed(PumpStatus status, Side source) {
    return status == PumpStatus::SourceFailed ? source : opposite(source);
}

PumpStatus write_failure(int error) {
    return is_retryable(error) ? PumpStatus::Ok : PumpStatus::DestinationFailed;
}

Readiness event_readiness(Side source, Side event_side, std::uint32_t events) {
    return {.source_readable = event_side == source && (events & kReadReady) != 0,
            .destination_writable = event_side != source && (events & kWriteReady) != 0};
}

struct Pipe {
    FileDescriptor read_end;
    FileDescriptor write_end;
    bool grown = false; // holds one of the worker's streaming pipe slots
};

class PipePool {
public:
    explicit PipePool(std::size_t streaming_limit) : streaming_limit_(streaming_limit) {}

    [[nodiscard]] std::optional<Pipe> acquire() {
        if (!idle_.empty()) {
            auto chosen = std::ranges::find(idle_, true, &Pipe::grown);
            if (chosen == idle_.end())
                chosen = std::prev(idle_.end());
            std::optional<Pipe> pipe = std::move(*chosen);
            idle_.erase(chosen);
            return pipe;
        }
        std::array<int, 2> ends{};
        if (::pipe2(ends.data(), O_NONBLOCK | O_CLOEXEC) != 0)
            return std::nullopt;
        return Pipe{.read_end = FileDescriptor(ends[0]), .write_end = FileDescriptor(ends[1])};
    }

    void grow(Pipe& pipe) {
        if (pipe.grown || grown_ == streaming_limit_)
            return;
        const auto now = Clock::now();
        if (now < retry_growth_at_)
            return;
        const auto size = static_cast<int>(kStreamingPipeBytes);
        if (::fcntl(pipe.write_end.get(), F_SETPIPE_SZ, size) < 0) {
            retry_growth_at_ = now + kPipeGrowthRetryInterval;
            return;
        }
        pipe.grown = true;
        ++grown_;
    }

    void release(std::optional<Pipe>& pipe) {
        if (pipe && pipe->grown && idle_.size() == kCachedPipesPerWorker) {
            const auto plain = std::ranges::find(idle_, false, &Pipe::grown);
            if (plain != idle_.end())
                std::swap(*plain, *pipe);
        }
        if (pipe && idle_.size() < kCachedPipesPerWorker) {
            idle_.push_back(std::move(*pipe));
            pipe.reset();
            return;
        }
        discard(pipe);
    }

    void discard(std::optional<Pipe>& pipe) {
        if (pipe && pipe->grown)
            --grown_;
        pipe.reset();
    }

private:
    std::vector<Pipe> idle_;
    std::size_t streaming_limit_;
    std::size_t grown_ = 0;
    Clock::time_point retry_growth_at_{};
};

struct Direction {
    std::vector<std::uint8_t> staged;
    std::size_t staged_sent = 0;
    std::optional<Pipe> pipe;
    std::size_t piped_bytes = 0;
    bool use_splice = false;
    bool eof = false;

    [[nodiscard]] bool has_staged() const { return staged_sent != staged.size(); }
    [[nodiscard]] bool pending() const { return has_staged() || piped_bytes != 0; }
    [[nodiscard]] bool can_read() const { return !pending() && !eof; }

    void release_staged_if_sent() {
        if (has_staged())
            return;
        std::vector<std::uint8_t>().swap(staged);
        staged_sent = 0;
    }
};

struct Connection {
    FileDescriptor client;
    FileDescriptor backend;
    Endpoint relay;
    std::vector<std::uint8_t> header;
    std::size_t header_received = 0;
    Direction to_backend;
    Direction to_client;
    Phase phase = Phase::Header;
    Side failed_side = Side::Client;
    Clock::time_point expires_at{};
    Clock::time_point last_progress{};
    std::optional<DeadlineQueue::iterator> deadline_position;
    std::optional<IpAddress> counted_client;
    std::uint32_t client_events = 0;
    std::uint32_t backend_events = 0;
    std::size_t outstanding = 0;
    bool reset_survivor = false;
    bool awaiting_flush = false;

    [[nodiscard]] Direction& direction_from(Side side) {
        return side == Side::Client ? to_backend : to_client;
    }

    [[nodiscard]] int socket(Side side) const {
        return side == Side::Client ? client.get() : backend.get();
    }

    [[nodiscard]] bool unfinished(Side receiver) const {
        const auto& incoming = receiver == Side::Client ? to_client : to_backend;
        return !incoming.eof || (reset_survivor && receiver != failed_side);
    }
};

void grow_header_buffer(std::vector<std::uint8_t>& header, std::size_t limit) {
    const auto grown = std::min(header.size() * 2, limit);
    header.reserve(grown);
    header.resize(grown);
}

void stage_payload_after_header(Connection& connection, std::size_t header_size) {
    auto& header = connection.header;
    header.resize(connection.header_received);
    connection.to_backend.staged = std::exchange(header, {});
    connection.to_backend.staged_sent = header_size;
    connection.to_backend.release_staged_if_sent();
    connection.header_received = 0;
}

std::size_t socket_queued_bytes(const FileDescriptor& socket) {
    if (!socket)
        return 0;
    int unread = 0;
    int unsent = 0;
    if (::ioctl(socket.get(), FIONREAD, &unread) != 0 || unread < 0)
        unread = 0;
    if (::ioctl(socket.get(), TIOCOUTQ, &unsent) != 0 || unsent < 0)
        unsent = 0;
    return static_cast<std::size_t>(unread) + static_cast<std::size_t>(unsent);
}

std::size_t direction_held_bytes(const Direction& direction) {
    return direction.staged.capacity() + direction.piped_bytes;
}

std::size_t held_bytes(const Connection& connection) {
    return socket_queued_bytes(connection.client) + socket_queued_bytes(connection.backend) +
           direction_held_bytes(connection.to_backend) +
           direction_held_bytes(connection.to_client) + connection.header.capacity();
}

bool is_bound_to(const FileDescriptor& socket, const Endpoint& endpoint) {
    sockaddr_storage local{};
    socklen_t length = sizeof(local);
    if (::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&local), &length) != 0)
        return false;
    const auto bound = from_socket_address(local);
    return bound && bound->address == endpoint.address && bound->port == endpoint.port;
}

void reset_on_close(const FileDescriptor& socket) {
    if (!socket)
        return;
    const linger reset{.l_onoff = 1, .l_linger = 0};
    static_cast<void>(::setsockopt(socket.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)));
}

std::chrono::milliseconds orphan_timeout(const Config& config) {
    if (config.user_timeout.count() == 0)
        return kOrphanTimeout;
    return std::min(config.user_timeout, kOrphanTimeout);
}

std::chrono::milliseconds capped_by_idle(const Config& config, std::chrono::milliseconds limit) {
    if (config.idle_timeout.count() == 0)
        return limit;
    return std::min(config.idle_timeout, limit);
}

std::chrono::milliseconds salvage_check_interval(const Config& config) {
    return std::max(capped_by_idle(config, kBlockedPeerTimeout) / 2,
                    std::chrono::milliseconds(1));
}

[[nodiscard]] bool fin_received(int socket) {
    const int enabled = 1;
    if (::setsockopt(socket, IPPROTO_TCP, TCP_INQ, &enabled, sizeof(enabled)) != 0)
        return true;
    std::uint8_t byte = 0;
    iovec buffer{.iov_base = &byte, .iov_len = sizeof(byte)};
    alignas(cmsghdr) std::array<std::uint8_t, CMSG_SPACE(sizeof(int))> control{};
    msghdr message{};
    message.msg_iov = &buffer;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    if (::recvmsg(socket, &message, MSG_PEEK | MSG_DONTWAIT) != 0)
        return false;
    for (auto* header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != IPPROTO_TCP || header->cmsg_type != TCP_CM_INQ ||
            header->cmsg_len < CMSG_LEN(sizeof(int)))
            continue;
        int unread = 0;
        std::memcpy(&unread, CMSG_DATA(header), sizeof(unread));
        return unread != 0;
    }
    return (message.msg_flags & MSG_CTRUNC) != 0;
}

std::size_t queue_bytes(int socket, unsigned long request) {
    int bytes = 0;
    if (::ioctl(socket, request, &bytes) != 0 || bytes < 0)
        return 0;
    return static_cast<std::size_t>(bytes);
}

std::size_t unsent_bytes(int socket) {
    return queue_bytes(socket, SIOCOUTQNSD);
}

std::size_t unacknowledged_bytes(int socket) {
    return queue_bytes(socket, TIOCOUTQ);
}

std::size_t unread_bytes(int socket) {
    return queue_bytes(socket, FIONREAD);
}

[[nodiscard]] bool stopped_sending(int socket) {
    std::uint8_t byte = 0;
    const auto received = ::recv(socket, &byte, sizeof(byte), MSG_PEEK | MSG_DONTWAIT);
    return received == 0 || (received < 0 && !is_retryable(errno));
}

[[nodiscard]] bool report_writable_only_when_sent(int socket) {
    const int low_water = 1;
    return ::setsockopt(socket, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &low_water, sizeof(low_water)) ==
           0;
}

void limit_orphan_lifetime(const FileDescriptor& socket, bool memory_pressure,
                           std::chrono::milliseconds max_lifetime) {
    int unsent = 0;
    if (!socket || ::ioctl(socket.get(), TIOCOUTQ, &unsent) != 0 || unsent <= 0)
        return;
    if (memory_pressure) {
        reset_on_close(socket);
        return;
    }
    const auto timeout = static_cast<unsigned int>(max_lifetime.count());
    static_cast<void>(
        ::setsockopt(socket.get(), IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof(timeout)));
}

[[nodiscard]] bool update_events(int epoll, int descriptor, std::uint64_t token,
                                 std::uint32_t& current, std::uint32_t wanted) {
    if (current == wanted)
        return true;
    int operation = EPOLL_CTL_MOD;
    if (wanted == 0)
        operation = EPOLL_CTL_DEL;
    else if (current == 0)
        operation = EPOLL_CTL_ADD;
    epoll_event event{.events = wanted, .data = {.u64 = token}};
    if (::epoll_ctl(epoll, operation, descriptor, &event) != 0)
        return false;
    current = wanted;
    return true;
}

std::uint32_t forwarding_events(const Direction& outgoing, const Direction& incoming) {
    std::uint32_t events = 0;
    if (outgoing.can_read())
        events |= kReadEvents;
    if (incoming.pending())
        events |= EPOLLOUT;
    return events;
}

PumpStatus finish_direction(Direction& direction, int destination) {
    direction.eof = true;
    if (::shutdown(destination, SHUT_WR) == 0 || errno == ENOTCONN)
        return PumpStatus::Ok;
    return PumpStatus::DestinationFailed;
}

PumpStatus send_staged(Direction& direction, int destination, bool& moved) {
    const auto unsent = std::span(direction.staged).subspan(direction.staged_sent);
    const auto sent = ::send(destination, unsent.data(), unsent.size(), MSG_NOSIGNAL);
    if (sent <= 0)
        return sent < 0 ? write_failure(errno) : PumpStatus::DestinationFailed;
    direction.staged_sent += static_cast<std::size_t>(sent);
    moved = true;
    direction.release_staged_if_sent();
    return PumpStatus::Ok;
}

PumpStatus drain_pipe(Direction& direction, int destination, bool& moved) {
    if (!direction.pipe)
        return PumpStatus::DestinationFailed;
    const auto sent = ::splice(direction.pipe->read_end.get(), nullptr, destination, nullptr,
                               direction.piped_bytes, kSpliceFlags);
    if (sent <= 0)
        return sent < 0 ? write_failure(errno) : PumpStatus::DestinationFailed;
    direction.piped_bytes -= static_cast<std::size_t>(sent);
    moved = true;
    return PumpStatus::Ok;
}

bool splice_is_refused(int error) {
    return error == EINVAL || error == ENOSYS || error == EPERM;
}

PumpStatus splice_through(Direction& direction, int source, int destination, PipePool& pipes,
                          bool& moved) {
    direction.pipe = pipes.acquire();
    if (!direction.pipe)
        return PumpStatus::CopyInstead;
    pipes.grow(*direction.pipe);
    for (std::size_t round = 0; round < kSpliceRoundsPerEvent; ++round) {
        const auto received = ::splice(source, nullptr, direction.pipe->write_end.get(), nullptr,
                                       kSpliceRequestBytes, kSpliceFlags);
        if (received <= 0) {
            if (received == 0)
                return PumpStatus::CopyInstead;
            if (!is_retryable(errno) && !splice_is_refused(errno))
                return PumpStatus::SourceFailed;
            return round == 0 ? PumpStatus::CopyInstead : PumpStatus::Ok;
        }
        direction.piped_bytes = static_cast<std::size_t>(received);
        direction.use_splice = direction.piped_bytes >= kMinimumSpliceBytes;
        const auto status = drain_pipe(direction, destination, moved);
        if (status != PumpStatus::Ok || direction.piped_bytes != 0 || !direction.use_splice)
            return status;
    }
    return PumpStatus::Ok;
}

PumpStatus copy_through(Direction& direction, int source, int destination,
                        std::span<std::uint8_t> scratch, bool& moved) {
    const auto received = ::recv(source, scratch.data(), scratch.size(), 0);
    if (received < 0)
        return is_retryable(errno) ? PumpStatus::Ok : PumpStatus::SourceFailed;
    if (received == 0)
        return PumpStatus::SourceEnded;
    const auto chunk = scratch.first(static_cast<std::size_t>(received));
    const auto sent = ::send(destination, chunk.data(), chunk.size(), MSG_NOSIGNAL);
    if (sent < 0 && !is_retryable(errno))
        return write_failure(errno);
    const auto delivered = sent > 0 ? static_cast<std::size_t>(sent) : std::size_t{0};
    if (delivered > 0)
        moved = true;
    if (delivered < chunk.size()) {
        const auto unsent = chunk.subspan(delivered);
        direction.staged.assign(unsent.begin(), unsent.end());
    }
    direction.use_splice = chunk.size() == scratch.size();
    return PumpStatus::Ok;
}

PumpStatus pump(Direction& direction, int source, int destination, Readiness ready,
                PipePool& pipes, std::span<std::uint8_t> scratch, bool& moved) {
    if (direction.has_staged()) {
        if (!ready.destination_writable)
            return PumpStatus::Ok;
        const auto status = send_staged(direction, destination, moved);
        if (status != PumpStatus::Ok || direction.has_staged())
            return status;
    }
    if (direction.piped_bytes != 0) {
        if (!ready.destination_writable)
            return PumpStatus::Ok;
        return drain_pipe(direction, destination, moved);
    }
    if (direction.eof || !ready.source_readable)
        return PumpStatus::Ok;
    if (direction.use_splice) {
        const auto status = splice_through(direction, source, destination, pipes, moved);
        if (status != PumpStatus::CopyInstead)
            return status;
        direction.use_splice = false;
    }
    return copy_through(direction, source, destination, scratch, moved);
}

class TcpWorker {
public:
    TcpWorker(const Config& config, FileDescriptor listener, Metrics& metrics,
              const TcpShared& shared, std::size_t worker_index)
        : config_(config), metrics_(metrics), balancer_(shared.balancer),
          fair_share_(shared.fair_share), memory_guard_(shared.memory_guard),
          worker_index_(worker_index), listener_(std::move(listener)),
          epoll_(::epoll_create1(EPOLL_CLOEXEC)),
          pipes_(worker_share(config.streaming_pipe_budget, config.workers, worker_index)) {
        if (!epoll_)
            throw_system_error("create TCP epoll");
        if (!watch_listener(EPOLLIN))
            throw_system_error("watch the TCP listener");
        std::uint32_t inbox_events = 0;
        if (!update_events(epoll_.get(), balancer_.inbox_descriptor(worker_index_), kInboxToken,
                           inbox_events, EPOLLIN))
            throw_system_error("watch the worker inbox");
    }

    ~TcpWorker() { reset_unfinished_streams(); }

    TcpWorker(const TcpWorker&) = delete;
    TcpWorker& operator=(const TcpWorker&) = delete;

    void run(const std::stop_token& stop) {
        std::array<epoll_event, kEventBatch> events{};
        while (!stop.stop_requested()) {
            const int count = ::epoll_wait(epoll_.get(), events.data(),
                                           static_cast<int>(events.size()), poll_timeout());
            if (count < 0) {
                if (errno == EINTR)
                    continue;
                throw_system_error("wait for TCP events");
            }
            const auto now = Clock::now();
            expire(now);
            guard_memory(now);
            if (listener_events_ == 0 && !memory_pressure_ && now >= resume_accept_at_)
                resume_accepting(now);
            for (int index = 0; index < count; ++index) {
                handle_event(events[static_cast<std::size_t>(index)], now);
                if (memory_guard_.enabled())
                    guard_memory(Clock::now());
            }
        }
        listener_.reset();
        wait_for_delivery();
    }

private:
    using Connections = std::unordered_map<ConnectionId, Connection>;

    void wait_for_delivery() const {
        const auto deadline = Clock::now() + kStopDeliveryTimeout;
        for (const auto& connection : connections_ | std::views::values) {
            for (const auto receiver : {Side::Client, Side::Backend}) {
                if (is_draining(connection.phase) && receiver == connection.failed_side)
                    continue;
                while (unacknowledged_bytes(connection.socket(receiver)) != 0 &&
                       Clock::now() < deadline)
                    std::this_thread::sleep_for(kAcknowledgementCheckInterval);
            }
        }
    }

    void reset_unfinished_streams() const {
        for (const auto& connection : connections_ | std::views::values) {
            if (connection.unfinished(Side::Client))
                reset_on_close(connection.client);
            if (connection.unfinished(Side::Backend))
                reset_on_close(connection.backend);
        }
    }

    int poll_timeout() const {
        const auto now = Clock::now();
        auto wake_at = now + kPollInterval;
        if (memory_pressure_)
            wake_at = std::min(wake_at, next_memory_check_);
        else if (memory_guard_.enabled())
            wake_at = now + kMemoryPollInterval;
        if (listener_events_ == 0 && !memory_pressure_)
            wake_at = std::min(wake_at, resume_accept_at_);
        for (const auto& queue : deadlines_) {
            if (!queue.empty())
                wake_at = std::min(wake_at, connections_.find(queue.front())->second.expires_at);
        }
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(wake_at - now);
        return static_cast<int>(std::max(remaining, std::chrono::milliseconds::zero()).count());
    }

    [[nodiscard]] bool watch_listener(std::uint32_t wanted) {
        return update_events(epoll_.get(), listener_.get(), kListenerToken, listener_events_,
                             wanted);
    }

    void pause_accepting(Clock::time_point now) {
        resume_accept_at_ = now + kPollInterval;
        static_cast<void>(watch_listener(0));
    }

    void resume_accepting(Clock::time_point now) {
        if (!watch_listener(EPOLLIN)) {
            resume_accept_at_ = now + kPollInterval;
            return;
        }
        count_memory_pause(now);
        memory_pause_counted_to_.reset();
    }

    void pause_for_memory(Clock::time_point now) {
        if (memory_pause_counted_to_)
            count_memory_pause(now);
        else
            memory_pause_counted_to_ = now;
        pause_accepting(now);
    }

    void count_memory_pause(Clock::time_point now) {
        if (!memory_pause_counted_to_ || now <= *memory_pause_counted_to_)
            return;
        const auto paused =
            std::chrono::duration_cast<std::chrono::microseconds>(now - *memory_pause_counted_to_);
        metrics_.memory_paused_us.fetch_add(static_cast<std::uint64_t>(paused.count()),
                                            std::memory_order_relaxed);
        *memory_pause_counted_to_ += paused;
    }

    void enter_phase(ConnectionId id, Connection& connection, Phase phase, Clock::time_point now,
                     std::chrono::milliseconds timeout) {
        auto& old_queue = deadlines_[static_cast<std::size_t>(connection.phase)];
        auto& new_queue = deadlines_[static_cast<std::size_t>(phase)];
        connection.phase = phase;
        if (timeout.count() == 0) {
            if (connection.deadline_position) {
                old_queue.erase(*connection.deadline_position);
                connection.deadline_position.reset();
            }
            return;
        }
        connection.expires_at = now + timeout;
        if (connection.deadline_position)
            new_queue.splice(new_queue.end(), old_queue, *connection.deadline_position);
        else
            connection.deadline_position = new_queue.insert(new_queue.end(), id);
    }

    void remove(Connections::iterator entry) {
        auto& connection = entry->second;
        if (connection.deadline_position) {
            auto& queue = deadlines_[static_cast<std::size_t>(connection.phase)];
            queue.erase(*connection.deadline_position);
        }
        pipes_.discard(connection.to_backend.pipe);
        pipes_.discard(connection.to_client.pipe);
        if (connection.counted_client)
            fair_share_.release(*connection.counted_client);
        const bool shedding = shedding_for_memory();
        limit_orphan_lifetime(connection.client, shedding, orphan_timeout(config_));
        limit_orphan_lifetime(connection.backend, shedding, kOrphanTimeout);
        balancer_.closed(worker_index_);
        connections_.erase(entry);
    }

    void remove_with_reset(Connections::iterator entry) {
        reset_on_close(entry->second.client);
        reset_on_close(entry->second.backend);
        remove(entry);
    }

    void count_expiry(Phase phase) {
        switch (phase) {
        case Phase::Header:
            increment(metrics_.header_timeouts);
            return;
        case Phase::Connecting:
            metrics_.count_backend_failure(BackendFailure::ConnectTimeout);
            return;
        case Phase::Forwarding:
        case Phase::Salvaging:
        case Phase::Closing:
            return;
        }
    }

    void expire(Clock::time_point now) {
        for (auto& queue : deadlines_) {
            while (!queue.empty()) {
                const auto entry = connections_.find(queue.front());
                auto& connection = entry->second;
                if (connection.expires_at > now)
                    break;
                if (is_draining(connection.phase)) {
                    if (const auto result = recheck_drain(entry->first, connection, now);
                        result != Result::Keep)
                        close_connection(entry, result);
                    continue;
                }
                count_expiry(connection.phase);
                if (held_bytes(connection) != 0)
                    remove_with_reset(entry);
                else
                    remove(entry);
            }
        }
    }

    Result recheck_drain(ConnectionId id, Connection& connection, Clock::time_point now) {
        const int survivor = connection.socket(opposite(connection.failed_side));
        const auto outstanding = unacknowledged_bytes(survivor);
        if (connection.awaiting_flush && outstanding == 0)
            return close_survivor(connection);
        if (outstanding < std::exchange(connection.outstanding, outstanding))
            connection.last_progress = now;
        if (stalled(connection, survivor, now))
            return Result::Salvaged;
        const auto interval = connection.phase == Phase::Closing ? kAcknowledgementCheckInterval :
                                                                   salvage_check_interval(config_);
        enter_phase(id, connection, connection.phase, now, interval);
        return Result::Keep;
    }

    [[nodiscard]] bool stalled(const Connection& connection, int survivor,
                               Clock::time_point now) const {
        const auto quiet = now - connection.last_progress;
        if (quiet >= capped_by_idle(config_, kOrphanTimeout))
            return true;
        return quiet >= capped_by_idle(config_, kBlockedPeerTimeout) && unread_bytes(survivor) != 0;
    }

    void guard_memory(Clock::time_point now) {
        if (!memory_guard_.enabled() || now < next_memory_check_)
            return;
        next_memory_check_ = now + kMemoryCheckInterval;
        read_memory(now);
        if (!memory_pressure_)
            return;
        if (memory_guard_.start_heap_release(now)) {
            static_cast<void>(::malloc_trim(0));
            const auto trimmed = Clock::now();
            memory_guard_.finish_heap_release(trimmed);
            read_memory(trimmed);
            if (!memory_pressure_) {
                next_memory_check_ = trimmed + kMemoryCheckInterval;
                return;
            }
        }
        auto release = memory_guard_.heap_release_since(memory_read_at_);
        if (release == MemoryGuard::HeapRelease::Finished) {
            read_memory(Clock::now());
            if (!memory_pressure_)
                return;
            release = memory_guard_.heap_release_since(memory_read_at_);
        }
        pause_for_memory(memory_read_at_);
        if (release != MemoryGuard::HeapRelease::None)
            return;
        shed_largest_connections();
        const auto finished = Clock::now();
        next_memory_check_ = finished + std::max<Clock::duration>(kMemoryCheckInterval,
                                                                  (finished - memory_read_at_) * 2);
    }

    void read_memory(Clock::time_point now) {
        memory_read_at_ = now;
        memory_pressure_ = memory_guard_.under_pressure();
    }

    [[nodiscard]] bool shedding_for_memory() const {
        return memory_pressure_ &&
               memory_guard_.heap_release_since(memory_read_at_) == MemoryGuard::HeapRelease::None;
    }

    void shed_largest_connections() {
        std::vector<std::pair<std::size_t, ConnectionId>> holders;
        for (const auto& [id, connection] : connections_) {
            if (const auto bytes = held_bytes(connection); bytes != 0)
                holders.emplace_back(bytes, id);
        }
        if (holders.empty())
            return;
        const auto count = std::max<std::size_t>(1, holders.size() / kShedDivisor);
        const auto largest = holders.begin() + static_cast<std::ptrdiff_t>(count);
        std::ranges::partial_sort(holders, largest, std::ranges::greater{});
        for (const auto& holder : std::ranges::subrange(holders.begin(), largest)) {
            increment(metrics_.memory_shed);
            remove_with_reset(connections_.find(holder.second));
        }
    }

    void accept_clients(Clock::time_point now) {
        for (std::size_t attempt = 0; attempt < kAcceptBatch; ++attempt) {
            sockaddr_storage relay_address{};
            socklen_t length = sizeof(relay_address);
            FileDescriptor client(::accept4(listener_.get(),
                                            reinterpret_cast<sockaddr*>(&relay_address), &length,
                                            SOCK_NONBLOCK | SOCK_CLOEXEC));
            if (!client) {
                if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO)
                    continue;
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                    pause_accepting(now);
                    increment(metrics_.limit_reached);
                }
                return;
            }

            const auto relay = from_socket_address(relay_address);
            if (!relay || !config_.trusted.contains(relay->address)) {
                increment(metrics_.untrusted);
                continue;
            }
            if (!balancer_.admit()) {
                increment(metrics_.limit_reached);
                continue;
            }
            const auto owner = balancer_.choose(worker_index_);
            if (owner != worker_index_) {
                balancer_.hand_off(owner, Handoff{.client = std::move(client), .relay = *relay});
                continue;
            }
            balancer_.opened(worker_index_);
            adopt(std::move(client), *relay, now);
        }
    }

    void adopt(FileDescriptor client, const Endpoint& relay, Clock::time_point now) {
        const auto id = next_id_++;
        const auto entry = connections_.try_emplace(id).first;
        auto& connection = entry->second;
        connection.client = std::move(client);
        connection.relay = relay;
        enter_phase(id, connection, Phase::Header, now, config_.header_timeout);
        if (!watch(id, connection)) {
            increment(metrics_.limit_reached);
            remove(entry);
        }
    }

    void adopt_handoffs(Clock::time_point now) {
        for (auto& handoff : balancer_.take_handoffs(worker_index_))
            adopt(std::move(handoff.client), handoff.relay, now);
    }

    [[nodiscard]] bool watch(ConnectionId id, Connection& connection) {
        std::uint32_t client_events = 0;
        std::uint32_t backend_events = 0;
        switch (connection.phase) {
        case Phase::Header:
            client_events = kReadEvents;
            break;
        case Phase::Connecting:
            backend_events = EPOLLOUT;
            break;
        case Phase::Forwarding:
            client_events = forwarding_events(connection.to_backend, connection.to_client);
            backend_events = forwarding_events(connection.to_client, connection.to_backend);
            break;
        case Phase::Salvaging: {
            const Side failed = connection.failed_side;
            const auto& rescued = connection.direction_from(failed);
            const std::uint32_t failed_events = rescued.can_read() ? kReadEvents : 0;
            std::uint32_t survivor_events = 0;
            if (rescued.pending() || connection.awaiting_flush)
                survivor_events = EPOLLOUT;
            if (connection.awaiting_flush && !connection.reset_survivor)
                survivor_events = kSocketChanges;
            client_events = failed == Side::Client ? failed_events : survivor_events;
            backend_events = failed == Side::Backend ? failed_events : survivor_events;
            break;
        }
        case Phase::Closing:
            if (connection.failed_side == Side::Client)
                backend_events = kSocketChanges;
            else
                client_events = kSocketChanges;
            break;
        }
        return update_events(epoll_.get(), connection.client.get(), event_token(id, Side::Client),
                             connection.client_events, client_events) &&
               update_events(epoll_.get(), connection.backend.get(),
                             event_token(id, Side::Backend), connection.backend_events,
                             backend_events);
    }

    Result backend_failed(BackendFailure failure) {
        metrics_.count_backend_failure(failure);
        return Result::BackendFailed;
    }

    PumpStatus pump_from(Connection& connection, Side source, Readiness ready, bool& moved) {
        auto& direction = connection.direction_from(source);
        const int from = connection.socket(source);
        const int to = connection.socket(opposite(source));
        const auto status = pump(direction, from, to, ready, pipes_, scratch_, moved);
        if (direction.pipe && direction.piped_bytes == 0)
            pipes_.release(direction.pipe);
        if (status != PumpStatus::SourceEnded)
            return status;
        const bool error_may_be_hidden =
            connection.phase == Phase::Salvaging ||
            connection.direction_from(opposite(source)).piped_bytes != 0;
        if (error_may_be_hidden && !fin_received(from))
            return PumpStatus::SourceFailed;
        return finish_direction(direction, to);
    }

    void abandon(Direction& direction) {
        pipes_.discard(direction.pipe);
        direction.piped_bytes = 0;
        std::vector<std::uint8_t>().swap(direction.staged);
        direction.staged_sent = 0;
        direction.eof = true;
    }

    Result salvage(ConnectionId id, Connection& connection, Readiness ready,
                   Clock::time_point now) {
        const Side failed = connection.failed_side;
        auto& rescued = connection.direction_from(failed);
        bool moved = false;
        const auto status = pump_from(connection, failed, ready, moved);
        if (status == PumpStatus::DestinationFailed)
            return Result::Salvaged;
        if (moved)
            connection.last_progress = now;
        if (status == PumpStatus::SourceFailed && unread_bytes(connection.socket(failed)) != 0) {
            rescued.use_splice = false;
            return Result::Keep;
        }
        const bool source_is_empty =
            ready.source_readable && !moved && !rescued.pending() && !rescued.eof;
        if (status == PumpStatus::SourceFailed || source_is_empty) {
            rescued.eof = true;
            connection.reset_survivor = true;
        }
        if (!rescued.eof || rescued.pending() || connection.awaiting_flush)
            return Result::Keep;
        return await_flush(id, connection, now);
    }

    static Result close_survivor(const Connection& connection) {
        return connection.reset_survivor ? Result::Salvaged : Result::Done;
    }

    Result await_flush(ConnectionId id, Connection& connection, Clock::time_point now) {
        const int survivor = connection.socket(opposite(connection.failed_side));
        connection.awaiting_flush = true;
        if (!connection.reset_survivor && stopped_sending(survivor))
            return Result::Done;
        if (unacknowledged_bytes(survivor) == 0)
            return close_survivor(connection);
        if (!connection.reset_survivor)
            return Result::Keep;
        if (report_writable_only_when_sent(survivor) && unsent_bytes(survivor) != 0)
            return Result::Keep;
        return enter_closing(id, connection, now);
    }

    Result enter_closing(ConnectionId id, Connection& connection, Clock::time_point now) {
        connection.last_progress = now;
        connection.outstanding =
            unacknowledged_bytes(connection.socket(opposite(connection.failed_side)));
        enter_phase(id, connection, Phase::Closing, now, kAcknowledgementCheckInterval);
        return Result::Keep;
    }

    Result recheck_flush(ConnectionId id, Connection& connection, Clock::time_point now) {
        const int survivor = connection.socket(opposite(connection.failed_side));
        if (unacknowledged_bytes(survivor) == 0)
            return close_survivor(connection);
        if (connection.phase == Phase::Salvaging && connection.reset_survivor &&
            unsent_bytes(survivor) == 0)
            return enter_closing(id, connection, now);
        return Result::Keep;
    }

    Result start_salvage(ConnectionId id, Connection& connection, Side failed,
                         Clock::time_point now) {
        if (failed == Side::Backend)
            metrics_.count_backend_failure(BackendFailure::Forwarding);
        abandon(connection.direction_from(opposite(failed)));
        reset_on_close(failed == Side::Client ? connection.client : connection.backend);
        connection.failed_side = failed;
        connection.last_progress = now;
        connection.outstanding = unacknowledged_bytes(connection.socket(opposite(failed)));
        enter_phase(id, connection, Phase::Salvaging, now, salvage_check_interval(config_));
        return salvage(id, connection, kFullyReady, now);
    }

    Result resume_salvage(ConnectionId id, Connection& connection, Side side,
                          std::uint32_t events, Clock::time_point now) {
        if (side == connection.failed_side)
            return salvage(id, connection, Readiness{.source_readable = true}, now);
        if ((events & EPOLLERR) != 0 || (connection.reset_survivor && (events & EPOLLHUP) != 0))
            return Result::Salvaged;
        if (connection.awaiting_flush)
            return recheck_flush(id, connection, now);
        const bool writable = (events & kWriteReady) != 0;
        return salvage(id, connection, Readiness{.destination_writable = writable}, now);
    }

    Result resume_closing(ConnectionId id, Connection& connection, Side side,
                          std::uint32_t events, Clock::time_point now) {
        if (side == connection.failed_side)
            return Result::Keep;
        if ((events & (EPOLLERR | EPOLLHUP)) != 0)
            return Result::Salvaged;
        return recheck_flush(id, connection, now);
    }

    Result begin_forwarding(ConnectionId id, Connection& connection, Clock::time_point now) {
        enter_phase(id, connection, Phase::Forwarding, now, config_.idle_timeout);
        if (!connection.to_backend.has_staged())
            return Result::Keep;
        bool moved = false;
        const auto sent = send_staged(connection.to_backend, connection.backend.get(), moved);
        if (sent != PumpStatus::Ok)
            return start_salvage(id, connection, side_that_failed(sent, Side::Client), now);
        return Result::Keep;
    }

    Result connect_backend(ConnectionId id, Connection& connection, const ProxyHeader& header,
                           Clock::time_point now) {
        const int family = header.source ? header.source->address.family :
                                           connection.relay.address.family;
        const auto& endpoint = backend_for(config_, family);
        if (!endpoint)
            return backend_failed(BackendFailure::NoBackend);
        auto backend = open_backend_socket(config_, *endpoint, header.source, SOCK_STREAM);
        if (!backend)
            return backend_failed(backend.error());
        connection.backend = std::move(*backend);
        const auto address = to_socket_address(*endpoint);
        const bool connected =
            ::connect(connection.backend.get(), address.data(), address.length) == 0;
        if (!connected && errno != EINPROGRESS)
            return backend_failed(BackendFailure::Connect);
        if (header.source && !is_bound_to(connection.backend, *header.source))
            return backend_failed(BackendFailure::Bind);
        if (connected)
            return begin_forwarding(id, connection, now);
        enter_phase(id, connection, Phase::Connecting, now, config_.connect_timeout);
        return Result::Keep;
    }

    Result read_header(ConnectionId id, Connection& connection, Clock::time_point now) {
        auto& header = connection.header;
        const auto limit = config_.max_header_bytes;
        if (header.empty())
            header.resize(std::min(kInitialHeaderBytes, limit));
        const auto received = ::recv(connection.client.get(),
                                     header.data() + connection.header_received,
                                     header.size() - connection.header_received, 0);
        if (received < 0 && is_retryable(errno))
            return Result::Keep;
        if (received <= 0)
            return connection.header_received == 0 ? Result::ClientClosed : Result::InvalidHeader;

        connection.header_received += static_cast<std::size_t>(received);
        const auto parsed = parse_proxy_header(
            std::span(header).first(connection.header_received), ProxyTransport::Stream);
        if (!parsed) {
            if (parsed.error() != ProxyError::NeedMore || connection.header_received >= limit)
                return Result::InvalidHeader;
            if (connection.header_received == header.size())
                grow_header_buffer(header, limit);
            return Result::Keep;
        }

        const auto& claimed = parsed->source;
        if (!relay_may_claim(connection.relay, claimed))
            return Result::InvalidHeader;
        const auto client = claimed ? claimed->address : connection.relay.address;
        if (!fair_share_.admit(client))
            return Result::OverShare;
        connection.counted_client = client;
        stage_payload_after_header(connection, parsed->size);
        return connect_backend(id, connection, *parsed, now);
    }

    Result finish_connect(ConnectionId id, Connection& connection, Side side,
                          Clock::time_point now) {
        if (side == Side::Client)
            return Result::Keep;
        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(connection.backend.get(), SOL_SOCKET, SO_ERROR, &error, &length) != 0)
            return backend_failed(BackendFailure::Connect);
        if (error == ECONNRESET || error == EPIPE)
            return start_salvage(id, connection, Side::Backend, now);
        if (error != 0)
            return backend_failed(BackendFailure::Connect);
        return begin_forwarding(id, connection, now);
    }

    Result forward(ConnectionId id, Connection& connection, Side side, std::uint32_t events,
                   Clock::time_point now) {
        if ((events & EPOLLERR) != 0)
            return start_salvage(id, connection, side, now);
        bool moved = false;
        const auto upload_ready = event_readiness(Side::Client, side, events);
        const auto upload = pump_from(connection, Side::Client, upload_ready, moved);
        if (upload != PumpStatus::Ok)
            return start_salvage(id, connection, side_that_failed(upload, Side::Client), now);
        const auto download_ready = event_readiness(Side::Backend, side, events);
        const auto download = pump_from(connection, Side::Backend, download_ready, moved);
        if (download != PumpStatus::Ok)
            return start_salvage(id, connection, side_that_failed(download, Side::Backend), now);

        if (connection.to_backend.eof && connection.to_client.eof)
            return Result::Done;
        if (moved)
            enter_phase(id, connection, Phase::Forwarding, now, config_.idle_timeout);
        return Result::Keep;
    }

    Result process(ConnectionId id, Connection& connection, Side side, std::uint32_t events,
                   Clock::time_point now) {
        switch (connection.phase) {
        case Phase::Header:
            return read_header(id, connection, now);
        case Phase::Connecting:
            return finish_connect(id, connection, side, now);
        case Phase::Forwarding:
            return forward(id, connection, side, events, now);
        case Phase::Salvaging:
            return resume_salvage(id, connection, side, events, now);
        case Phase::Closing:
            return resume_closing(id, connection, side, events, now);
        }
        std::unreachable();
    }

    void count_close(Result result) {
        switch (result) {
        case Result::InvalidHeader:
            increment(metrics_.invalid_header);
            return;
        case Result::ResourceLimit:
            increment(metrics_.limit_reached);
            return;
        case Result::OverShare:
            increment(metrics_.share_refused);
            return;
        case Result::Keep:
        case Result::Done:
        case Result::ClientClosed:
        case Result::BackendFailed:
        case Result::Salvaged:
            return;
        }
    }

    void handle_event(const epoll_event& event, Clock::time_point now) {
        const std::uint64_t token = event.data.u64;
        if (token == kListenerToken) {
            if (listener_events_ == 0)
                return;
            if ((event.events & EPOLLERR) != 0)
                throw SystemError("TCP listener reported an error");
            accept_clients(now);
            return;
        }
        if (token == kInboxToken) {
            adopt_handoffs(now);
            return;
        }
        const auto entry = connections_.find(token_connection(token));
        if (entry == connections_.end())
            return;
        auto& connection = entry->second;
        auto result = process(entry->first, connection, token_side(token), event.events, now);
        if (result == Result::Keep) {
            if (watch(entry->first, connection))
                return;
            result = Result::ResourceLimit;
        }
        close_connection(entry, result);
    }

    void close_connection(Connections::iterator entry, Result result) {
        count_close(result);
        const bool cut_off =
            result == Result::Salvaged || result == Result::BackendFailed ||
            result == Result::OverShare ||
            (result == Result::ResourceLimit && entry->second.phase != Phase::Header);
        if (cut_off)
            remove_with_reset(entry);
        else
            remove(entry);
    }

    const Config& config_;
    Metrics& metrics_;
    Balancer& balancer_;
    FairShare& fair_share_;
    MemoryGuard& memory_guard_;
    std::size_t worker_index_;
    FileDescriptor listener_;
    FileDescriptor epoll_;
    PipePool pipes_;
    std::vector<std::uint8_t> scratch_ = std::vector<std::uint8_t>(kScratchBytes);
    Connections connections_;
    std::array<DeadlineQueue, kPhaseCount> deadlines_;
    ConnectionId next_id_ = 1;
    std::uint32_t listener_events_ = 0;
    Clock::time_point resume_accept_at_{};
    Clock::time_point next_memory_check_{};
    Clock::time_point memory_read_at_{};
    std::optional<Clock::time_point> memory_pause_counted_to_;
    bool memory_pressure_ = false;
};

} // namespace

void run_tcp(const std::stop_token& stop, const Config& config, FileDescriptor listener,
             Metrics& metrics, const TcpShared& shared, std::size_t worker_index) {
    TcpWorker worker(config, std::move(listener), metrics, shared, worker_index);
    worker.run(stop);
}

} // namespace erikslund::mmproxy
