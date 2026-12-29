#pragma once

#include <doctest/doctest.h>

#include <atomic>
#include <stdexcept>

#include <sys/socket.h>

#include "mmproxy/address.hpp"
#include "mmproxy/file_descriptor.hpp"

namespace erikslund::mmproxy {

inline std::atomic<bool> hold_connects = false;

inline Endpoint local_endpoint(const FileDescriptor& socket) {
    sockaddr_storage address{};
    socklen_t length = sizeof(address);
    REQUIRE(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0);
    const auto endpoint = from_socket_address(address);
    if (!endpoint)
        throw std::runtime_error("getsockname returned an unsupported address family");
    return *endpoint;
}

} // namespace erikslund::mmproxy
