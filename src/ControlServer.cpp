#include "ControlServer.h"
#include "AppArmorEditor.h"
#include "AppArmorParser.h"
#include "ControlPermissions.h"
#include "ControlSuggestions.h"
#include "ProfileIndex.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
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
    case Command::RequestLoaded:
    case Command::Loaded:
    case Command::RequestProfile:
    case Command::Profile:
    case Command::Suggest:
    case Command::Suggestion:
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

std::optional<std::string> readLoadedProfiles() {
    std::ifstream in(kLoadedProfilesPath);
    if (!in)
        return std::nullopt;
    std::ostringstream text;
    text << in.rdbuf();
    if (in.bad())
        return std::nullopt;
    return text.str();
}

std::vector<std::pair<std::string, std::string>> parseLoadedProfiles(const std::string& text) {
    std::vector<std::pair<std::string, std::string>> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        // "<name> (<mode>)"; the name may contain spaces and parentheses, the
        // mode does not.
        if (line.size() < 4 || line.back() != ')')
            continue;
        const auto open = line.rfind(" (");
        if (open == std::string::npos || open == 0)
            continue;
        out.emplace_back(line.substr(0, open), line.substr(open + 2, line.size() - open - 3));
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::string formatLoadedPage(const std::vector<std::pair<std::string, std::string>>& profiles,
                             std::size_t start) {
    // "<total> <next>|<mode> <name>|..."; '|' separates entries, so neither
    // part may contain one, and the mode no space either.
    std::string list;
    std::size_t next = std::min(start, profiles.size());
    const std::size_t room = kTextSize - 1 - 24; // <total> <next>
    for (; next < profiles.size(); ++next) {
        std::string mode = sanitize(profiles[next].second, 32);
        std::string name = sanitize(profiles[next].first, 255);
        for (char& c : mode)
            if (c == '|' || c == ' ')
                c = '?';
        for (char& c : name)
            if (c == '|')
                c = '?';
        const std::string entry = "|" + mode + " " + name;
        if (list.size() + entry.size() > room)
            break;
        list += entry;
    }
    return std::to_string(profiles.size()) + " " + std::to_string(next) + list;
}

std::string profileDirectory() {
    if (const char* dir = std::getenv("LINUXAUDITMGR_APPARMOR_DIR"); dir && *dir)
        return dir;
    return "/etc/apparmor.d";
}

namespace {

// Does `p` (named `prefix` + its name) or one of its children have `name`?
bool defines(const apparmor::Profile& p, const std::string& prefix, const std::string& name) {
    std::string own = p.name;
    if (!prefix.empty() && own.starts_with('^'))
        own.erase(0, 1); // a hat: the kernel names it parent//hat
    const std::string full = prefix + own;
    if (full == name)
        return true;
    for (const auto& c : p.children)
        if (defines(c, full + "//", name))
            return true;
    return false;
}

} // namespace

std::optional<ProfileText> findProfileSource(const std::string& dir, const std::string& name) {
    if (name.empty())
        return std::nullopt;
    const apparmor::ParseResult parsed = apparmor::parseDirectory(dir);
    for (const auto& p : parsed.profiles) {
        if (p.sourceFile.empty() || !defines(p, "", name))
            continue;
        // sourceFile is the file's name within `dir`.
        const std::string file = (std::filesystem::path(dir) / p.sourceFile).string();
        std::ifstream in(file, std::ios::binary);
        if (!in)
            return std::nullopt;
        std::ostringstream text;
        text << in.rdbuf();
        if (in.bad())
            return std::nullopt;
        return ProfileText{file, text.str()};
    }
    return std::nullopt;
}

std::string formatProfilePage(const ProfileText& p, std::size_t start) {
    // "<size> <next> <file> <chunk>", file and chunk base64.
    start = std::min(start, p.text.size());
    const std::string file = base64Encode(p.file);
    const std::size_t room = kTextSize - 1 - 24 - file.size() - 2;
    const std::size_t take = std::min(p.text.size() - start, room / 4 * 3);
    return std::to_string(p.text.size()) + " " + std::to_string(start + take) + " " + file +
           " " + base64Encode(std::string_view(p.text).substr(start, take));
}

namespace {

Response requestState(const Request& r, Permissions::State state) {
    switch (state) {
    case Permissions::State::Granted:
        return {r.clientId, true, "granted"};
    case Permissions::State::Pending:
        return {r.clientId, true, "pending"};
    case Permissions::State::Denied:
        return {r.clientId, false, "denied"};
    case Permissions::State::TooMany:
        return {r.clientId, false, "too many pending requests"};
    }
    return {r.clientId, false, "denied"};
}

} // namespace

ControlServer::Handler makeHandler(Permissions& perms, const apparmor::ProfileIndex& index,
                                   LoadedSource loaded, ProfileSource profiles,
                                   Suggestions* suggestions) {
    if (!loaded)
        loaded = readLoadedProfiles;
    if (!profiles)
        profiles = [](const std::string& name) {
            return findProfileSource(profileDirectory(), name);
        };
    return [&perms, &index, loaded = std::move(loaded), profiles = std::move(profiles),
            suggestions](const Request& r) -> Response {
        switch (r.command) {
        case Command::RequestProfiles:
            return requestState(r, perms.request(r.peer, "profiles"));
        case Command::Profiles:
            if (!perms.use(r.peer, "profiles"))
                return {r.clientId, false, "permission required"};
            return {r.clientId, true, formatProfiles(index.snapshot())};
        case Command::RequestLogs:
            // Only profiles from the loaded log: the name ends up in the
            // dialog, so callers must not choose arbitrary text.
            if (!index.has(r.arg))
                return {r.clientId, false, "no messages for that profile in the loaded log"};
            return requestState(r, perms.request(r.peer, "logs:" + r.arg));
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
        case Command::RequestLoaded:
            return requestState(r, perms.request(r.peer, "loaded"));
        case Command::Loaded: {
            if (!perms.useForRead(r.peer, "loaded", r.start == 0))
                return {r.clientId, false, "permission required"};
            const auto text = loaded();
            if (!text)
                return {r.clientId, false,
                        "cannot read the loaded profiles (is AppArmor enabled, and "
                        "linuxauditmgr running as root?)"};
            return {r.clientId, true, formatLoadedPage(parseLoadedProfiles(*text), r.start)};
        }
        case Command::RequestProfile:
            // Only profiles a file defines: the name ends up in the dialog.
            if (!profiles(r.arg))
                return {r.clientId, false, "no such profile in " + profileDirectory()};
            return requestState(r, perms.request(r.peer, "profile:" + r.arg));
        case Command::Profile: {
            const auto source = profiles(r.arg);
            if (!source)
                return {r.clientId, false, "no such profile in " + profileDirectory()};
            if (!perms.useForRead(r.peer, "profile:" + r.arg, r.start == 0))
                return {r.clientId, false, "permission required"};
            return {r.clientId, true, formatProfilePage(*source, r.start)};
        }
        case Command::Suggest: {
            if (!suggestions)
                return {r.clientId, false, "suggestions are not available"};
            // Everything is checked before the user sees anything: a profile
            // a file defines, rules that are one plain rule each, a short
            // reason (the worker checked its characters and length).
            const auto source = profiles(r.arg);
            if (!source)
                return {r.clientId, false, "no such profile in " + profileDirectory()};
            auto checked = apparmor::checkSuggestedRules(r.text);
            if (!checked.error.empty())
                return {r.clientId, false, checked.error};
            if (r.reason.size() > kMaxReason)
                return {r.clientId, false, "the reason is too long"};
            const auto s = suggestions->submit(r.peer, r.arg, source->file,
                                               std::move(checked.rules), r.reason);
            if (s.id == 0)
                return {r.clientId, false, s.error};
            return {r.clientId, true, "pending " + std::to_string(s.id)};
        }
        case Command::Suggestion: {
            if (!suggestions)
                return {r.clientId, false, "suggestions are not available"};
            const auto state = suggestions->state(r.peer, r.start);
            if (!state)
                return {r.clientId, false, "no such suggestion"};
            return suggestionReply(r.clientId, *state);
        }
        default:
            return defaultHandler(r);
        }
    };
}

} // namespace control
