#include "ControlServer.h"
#include "ControlPermissions.h"
#include "ProfileIndex.h"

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
    case Command::RequestProfiles:
    case Command::Profiles:
    case Command::RequestLogs:
    case Command::Logs:
        break;
    }
    return {r.clientId, false, "unsupported command"};
}

std::string formatLogsPage(std::size_t total, std::size_t start,
                           const std::vector<std::string>& entries) {
    // "<total> <next> <entry> <entry> ...", each entry (one event's records,
    // newline-separated) base64-encoded on its own; cut to fit one reply, but
    // with at least one entry (truncated if huge) so a read always advances.
    std::string out = std::to_string(total) + " ";
    std::string list;
    std::size_t taken = 0;
    const std::size_t room = kTextSize - 1 - out.size() - 12; // 12: <next> and spaces
    for (const auto& e : entries) {
        const std::string enc = base64Encode(e);
        if (list.size() + 1 + enc.size() > room) {
            if (taken == 0) {
                const std::string marker = "\n[entry truncated]";
                const std::size_t keep = room / 4 * 3 - marker.size() - 3;
                list = " " + base64Encode(e.substr(0, keep) + marker);
                taken = 1;
            }
            break;
        }
        list += " " + enc;
        ++taken;
    }
    return out + std::to_string(start + taken) + list;
}

std::string formatProfiles(const std::vector<std::pair<std::string, std::size_t>>& profiles) {
    std::string out = std::to_string(profiles.size());
    for (const auto& [name, n] : profiles) {
        // '|' separates entries; a name cannot contain one.
        std::string clean = sanitize(name, 255);
        for (char& c : clean)
            if (c == '|')
                c = '?';
        const std::string entry = "|" + std::to_string(n) + " " + clean;
        if (out.size() + entry.size() > kTextSize - 1)
            break;
        out += entry;
    }
    return out;
}

ControlServer::Handler makeHandler(Permissions& perms, const apparmor::ProfileIndex& index) {
    return [&perms, &index](const Request& r) -> Response {
        switch (r.command) {
        case Command::RequestProfiles:
            switch (perms.request(r.peer, "profiles")) {
            case Permissions::State::Granted:
                return {r.clientId, true, "granted"};
            case Permissions::State::Pending:
                return {r.clientId, true, "pending"};
            case Permissions::State::Denied:
                return {r.clientId, false, "denied"};
            case Permissions::State::TooMany:
                return {r.clientId, false, "too many pending requests"};
            }
            break;
        case Command::Profiles:
            if (!perms.use(r.peer, "profiles"))
                return {r.clientId, false, "permission required"};
            return {r.clientId, true, formatProfiles(index.snapshot())};
        case Command::RequestLogs:
            // Only profiles from the loaded log: the name ends up in the
            // dialog, so callers must not choose arbitrary text.
            if (!index.has(r.arg))
                return {r.clientId, false, "no messages for that profile in the loaded log"};
            switch (perms.request(r.peer, "logs:" + r.arg)) {
            case Permissions::State::Granted:
                return {r.clientId, true, "granted"};
            case Permissions::State::Pending:
                return {r.clientId, true, "pending"};
            case Permissions::State::Denied:
                return {r.clientId, false, "denied"};
            case Permissions::State::TooMany:
                return {r.clientId, false, "too many pending requests"};
            }
            break;
        case Command::Logs: {
            if (!index.has(r.arg))
                return {r.clientId, false, "no messages for that profile in the loaded log"};
            if (!perms.useForRead(r.peer, "logs:" + r.arg, r.start == 0))
                return {r.clientId, false, "permission required"};
            // Ask for more than a page holds; formatLogsPage cuts to fit.
            auto page = index.entries(r.arg, r.start, 512);
            if (!page)
                return {r.clientId, false, "no messages for that profile in the loaded log"};
            return {r.clientId, true, formatLogsPage(page->total, r.start, page->entries)};
        }
        default:
            return defaultHandler(r);
        }
        return {r.clientId, false, "unsupported command"};
    };
}

} // namespace control
