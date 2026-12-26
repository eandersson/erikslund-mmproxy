#include "mmproxy/balancer.hpp"

#include <cstdint>
#include <utility>

#include <sys/eventfd.h>
#include <unistd.h>

#include "mmproxy/socket.hpp"

namespace erikslund::mmproxy {

Balancer::Balancer(std::size_t workers, std::size_t max_clients)
    : slots_(workers), max_clients_(max_clients) {
    for (auto& slot : slots_) {
        slot.wakeup = FileDescriptor(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
        if (!slot.wakeup)
            throw_system_error("open worker handoff descriptor");
    }
}

bool Balancer::admit() noexcept {
    auto clients = clients_.load(std::memory_order_relaxed);
    while (clients < max_clients_) {
        if (clients_.compare_exchange_weak(clients, clients + 1, std::memory_order_relaxed))
            return true;
    }
    return false;
}

std::size_t Balancer::choose(std::size_t accepting_worker) const noexcept {
    std::size_t chosen = accepting_worker;
    auto fewest = slots_[accepting_worker].assigned_clients.load(std::memory_order_relaxed);
    for (std::size_t worker = 0; worker < slots_.size(); ++worker) {
        const auto assigned = slots_[worker].assigned_clients.load(std::memory_order_relaxed);
        if (assigned < fewest) {
            chosen = worker;
            fewest = assigned;
        }
    }
    return chosen;
}

void Balancer::hand_off(std::size_t worker, Handoff handoff) {
    auto& slot = slots_[worker];
    slot.assigned_clients.fetch_add(1, std::memory_order_relaxed);
    {
        const std::lock_guard guard(slot.lock);
        slot.inbox.push_back(std::move(handoff));
    }
    constexpr std::uint64_t kOneClient = 1;
    [[maybe_unused]] const auto written =
        ::write(slot.wakeup.get(), &kOneClient, sizeof(kOneClient));
}

std::vector<Handoff> Balancer::take_handoffs(std::size_t worker) {
    auto& slot = slots_[worker];
    std::uint64_t queued = 0;
    [[maybe_unused]] const auto drained = ::read(slot.wakeup.get(), &queued, sizeof(queued));
    std::vector<Handoff> handoffs;
    const std::lock_guard guard(slot.lock);
    handoffs.swap(slot.inbox);
    return handoffs;
}

void Balancer::opened(std::size_t worker) noexcept {
    slots_[worker].assigned_clients.fetch_add(1, std::memory_order_relaxed);
}

void Balancer::closed(std::size_t worker) noexcept {
    slots_[worker].assigned_clients.fetch_sub(1, std::memory_order_relaxed);
    clients_.fetch_sub(1, std::memory_order_relaxed);
}

int Balancer::inbox_descriptor(std::size_t worker) const noexcept {
    return slots_[worker].wakeup.get();
}

} // namespace erikslund::mmproxy
