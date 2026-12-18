#pragma once

// Client side of the control socket (see ControlWorker.h): connect, send
// one request line, read the one-line reply. Used by linuxauditmgr-ctl.

#include <chrono>
#include <string>
#include <string_view>

namespace control {

struct ClientResult {
    enum class Status {
        Ok,         // the service answered "OK ..."
        Refused,    // the service answered "ERR ..."
        NotRunning, // no socket, or nothing listening on it
        Timeout,    // no complete reply in time
        Failed,     // any other error (permissions, I/O, a malformed reply)
    };
    Status status = Status::Failed;
    // The reply without "OK "/"ERR " and the newline, or what went wrong.
    std::string text;
};

// Send `request` (one line, without the newline) to the socket at `path` and
// wait up to `timeout` for the reply. A path starting with '@' names a socket
// in the abstract namespace (used by the tests).
ClientResult request(const std::string& path, std::string_view request,
                     std::chrono::milliseconds timeout);

} // namespace control
