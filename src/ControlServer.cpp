#include "ControlServer.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <chrono>
#include <csignal>
#include <thread>

#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace control {

ControlServer::~ControlServer() {
    stop();
}

void ControlServer::start(ControlHandle handle, Handler handler) {
    stop();
    m_handle = std::move(handle);
    m_handler = std::move(handler);
    m_thread = std::jthread([this](std::stop_token st) { serve(st); });
}

namespace {

void logWorker(const char* what, int err = 0) {
    if (err)
        std::fprintf(stderr, "linuxauditmgr: control socket: %s: %s\n", what, std::strerror(err));
    else
        std::fprintf(stderr, "linuxauditmgr: control socket: %s\n", what);
}

} // namespace

void ControlServer::reapWorker() {
    if (m_handle.worker <= 0)
        return;
    int status = 0;
    if (::waitpid(m_handle.worker, &status, WNOHANG) != m_handle.worker)
        return;
    m_handle.worker = -1;
    if (WIFSIGNALED(status))
        std::fprintf(stderr,
                     "linuxauditmgr: control socket: the worker was killed by signal %d%s\n",
                     WTERMSIG(status),
                     WTERMSIG(status) == SIGSYS
                         ? " (a system call its seccomp filter does not allow; the audit "
                           "log has a SECCOMP record naming it)"
                         : "");
    else
        std::fprintf(stderr, "linuxauditmgr: control socket: the worker exited with status %d\n",
                     WEXITSTATUS(status));
}

void ControlServer::serve(std::stop_token st) {
    while (!st.stop_requested()) {
        pollfd p{m_handle.channel, POLLIN, 0};
        const int n = ::poll(&p, 1, 200);
        if (n < 0 && errno != EINTR) {
            logWorker("poll on the internal channel failed", errno);
            return;
        }
        if (n <= 0)
            continue;
        if (p.revents & POLLNVAL) {
            // The descriptor was closed under us in this process.
            logWorker("the internal channel's descriptor was closed in the main process");
            return;
        }
        RequestRecord rec;
        const ssize_t got = ::recv(m_handle.channel, &rec, sizeof rec, 0);
        if (got <= 0) {
            if (got < 0)
                logWorker("reading the internal channel failed", errno);
            else
                logWorker("the worker closed the internal channel");
            // Give it a moment to finish exiting, then report how it ended.
            for (int i = 0; i < 20 && m_handle.worker > 0; ++i) {
                reapWorker();
                if (m_handle.worker > 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            return;
        }
        // Anything that is not a well-formed record is dropped unanswered.
        const auto req = decodeRequest(&rec, static_cast<std::size_t>(got));
        if (!req)
            continue;
        Response resp = m_handler ? m_handler(*req) : Response{req->clientId, false, "no handler"};
        resp.clientId = req->clientId;
        const ResponseRecord out = encodeResponse(resp);
        ::send(m_handle.channel, &out, sizeof out, MSG_NOSIGNAL);
    }
}

void ControlServer::stop() {
    if (m_thread.joinable()) {
        m_thread.request_stop();
        m_thread.join();
    }
    if (m_handle.channel >= 0) {
        ::shutdown(m_handle.channel, SHUT_RDWR);
        ::close(m_handle.channel);
        m_handle.channel = -1;
    }
    if (m_handle.worker > 0) {
        ::waitpid(m_handle.worker, nullptr, 0);
        m_handle.worker = -1;
    }
    if (!m_handle.socketPath.empty()) {
        ::unlink(m_handle.socketPath.c_str());
        m_handle.socketPath.clear();
    }
}

Response defaultHandler(const Request& r) {
    switch (r.command) {
    case Command::Ping:
        return {r.clientId, true, "pong linuxauditmgr " LINUXAUDITMGR_VERSION};
    case Command::Whoami:
        break;
    }
    return {r.clientId, false, "unsupported command"};
}

} // namespace control
