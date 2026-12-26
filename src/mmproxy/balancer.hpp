#pragma once
// Pass newly accepted TCP clients to the worker holding the fewest connections.

#include <atomic>
#include <cstddef>
#include <mutex>
#include <vector>

#include "mmproxy/address.hpp"
#include "mmproxy/file_descriptor.hpp"

namespace erikslund::mmproxy {

struct Handoff {
    FileDescriptor client;
    Endpoint relay;
};

class Balancer {
public:
    Balancer(std::size_t workers, std::size_t max_clients);

    [[nodiscard]] bool admit() noexcept;
    [[nodiscard]] std::size_t choose(std::size_t accepting_worker) const noexcept;
    void hand_off(std::size_t worker, Handoff handoff);
    [[nodiscard]] std::vector<Handoff> take_handoffs(std::size_t worker);
    void opened(std::size_t worker) noexcept;
    void closed(std::size_t worker) noexcept;
    [[nodiscard]] int inbox_descriptor(std::size_t worker) const noexcept;

private:
    struct alignas(64) Slot {
        std::atomic_size_t assigned_clients{0};
        std::mutex lock;
        std::vector<Handoff> inbox;
        FileDescriptor wakeup;
    };

    std::vector<Slot> slots_;
    std::size_t max_clients_;
    std::atomic_size_t clients_{0};
};

} // namespace erikslund::mmproxy
