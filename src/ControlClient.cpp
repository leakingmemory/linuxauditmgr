#include "ControlClient.h"
#include "ControlProtocol.h"

#include <cerrno>
#include <cstddef>
#include <cstring>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace control {

namespace {

ClientResult fail(ClientResult::Status s, std::string text) {
    return ClientResult{s, std::move(text)};
}

std::string errnoText(const char* what) {
    return std::string(what) + ": " + std::strerror(errno);
}

} // namespace

ClientResult request(const std::string& path, std::string_view req,
                     std::chrono::milliseconds timeout) {
    using Status = ClientResult::Status;
    if (req.size() > maxLineFor(req) || req.find('\n') != std::string_view::npos)
        return fail(Status::Failed, "the request must be one line of at most " +
                                        std::to_string(maxLineFor(req)) + " bytes");
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    socklen_t len = sizeof addr;
    if (!path.empty() && path[0] == '@') {
        // Abstract namespace: a leading NUL, then the name (no terminator).
        if (path.size() > sizeof addr.sun_path)
            return fail(Status::Failed, "socket name too long: " + path);
        std::memcpy(addr.sun_path + 1, path.data() + 1, path.size() - 1);
        len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size());
    } else {
        if (path.size() >= sizeof addr.sun_path)
            return fail(Status::Failed, "socket path too long: " + path);
        std::memcpy(addr.sun_path, path.data(), path.size());
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return fail(Status::Failed, errnoText("socket"));
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } closer{fd};

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0) {
        if (errno == ENOENT || errno == ECONNREFUSED)
            return fail(Status::NotRunning,
                        "linuxauditmgr is not running as root (nothing serves " + path + ")");
        return fail(Status::Failed, errnoText(("connecting to " + path).c_str()));
    }

    const std::string line = std::string(req) + "\n";
    if (::send(fd, line.data(), line.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(line.size()))
        return fail(Status::Failed, errnoText("sending the request"));

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string reply;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0)
            return fail(Status::Timeout, "no reply within " +
                                             std::to_string(timeout.count()) + " ms");
        pollfd p{fd, POLLIN, 0};
        const int n = ::poll(&p, 1, static_cast<int>(left.count()));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return fail(Status::Failed, errnoText("waiting for the reply"));
        if (n == 0)
            continue;
        char buf[512];
        const ssize_t got = ::read(fd, buf, sizeof buf);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return fail(Status::Failed, errnoText("reading the reply"));
        if (got == 0)
            return fail(Status::Failed, "the service closed the connection without a reply");
        reply.append(buf, static_cast<std::size_t>(got));
        if (const auto nl = reply.find('\n'); nl != std::string::npos) {
            reply.resize(nl);
            break;
        }
        if (reply.size() > kTextSize + 16)
            return fail(Status::Failed, "the reply is too long");
    }
    if (reply.starts_with("OK "))
        return ClientResult{Status::Ok, reply.substr(3)};
    if (reply.starts_with("ERR "))
        return ClientResult{Status::Refused, reply.substr(4)};
    return fail(Status::Failed, "malformed reply: " + sanitize(reply, 200));
}

} // namespace control
