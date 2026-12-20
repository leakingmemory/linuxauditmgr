#include <catch2/catch_all.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/un.h>
#include <unistd.h>

#include "AuditParser.h"
#include "ControlClient.h"
#include "ControlPermissions.h"
#include "ControlProtocol.h"
#include "ControlServer.h"
#include "ControlSuggestions.h"
#include "ControlWorker.h"
#include "ProfileIndex.h"

using namespace control;
using namespace std::chrono_literals;

TEST_CASE("control: request lines are parsed strictly", "[control]") {
    CHECK(parseLine("PING").command == Command::Ping);
    CHECK(parseLine("ping").command == Command::Ping);
    CHECK(parseLine("  WHOAMI  \r").command == Command::Whoami);
    CHECK(parseLine("PING now").error == "unexpected arguments");
    CHECK(parseLine("PING;rm").error == "invalid characters");
    CHECK(parseLine("P\x01NG").error == "invalid characters");
    CHECK(parseLine(std::string("PI\0NG", 5)).error == "invalid characters");
    CHECK(parseLine("").error == "empty request");
    CHECK(parseLine("   ").error == "empty request");
    CHECK(parseLine("DELETE").error == "unknown command");
    // Fixed phrases: words are upper-cased and spaces collapsed.
    CHECK(parseLine("profiles").command == Command::Profiles);
    CHECK(parseLine("request  profiles").command == Command::RequestProfiles);
    CHECK(parseLine("REQUEST PROFILES now").error == "unexpected arguments");
    CHECK(parseLine("PROFILES all").error == "unexpected arguments");
    CHECK(parseLine("REQUEST").error == "REQUEST needs what to request (PROFILES, LOGS, LOADED, PROFILE)");
    CHECK(parseLine("REQUEST ROOT").error == "unknown permission");
    // Arguments: a hex profile name (decoded, printable only) and a start.
    const std::string claude = hexEncode("/opt/bin/claude");
    auto p = parseLine("REQUEST LOGS " + claude);
    CHECK(p.command == Command::RequestLogs);
    CHECK(p.arg == "/opt/bin/claude");
    p = parseLine("logs " + claude + " 42");
    CHECK(p.command == Command::Logs);
    CHECK(p.arg == "/opt/bin/claude");
    CHECK(p.start == 42);
    CHECK(parseLine("LOGS " + claude).start == 0);
    CHECK(parseLine("LOGS").error == "LOGS needs the profile name, hex-encoded");
    CHECK(parseLine("LOGS " + claude + " 1 2").error == "unexpected arguments");
    CHECK(parseLine("LOGS 0a").error == "the profile name must be printable ASCII");
    CHECK(parseLine("LOGS 4g").error == "the profile name must be hex, at most 255 bytes");
    CHECK(parseLine("LOGS abc").error == "the profile name must be hex, at most 255 bytes");
    CHECK(parseLine("LOGS " + std::string(512, 'a')).error ==
          "the profile name must be hex, at most 255 bytes");
    CHECK(parseLine("LOGS " + claude + " x1").error == "the start must be a number");
    // REQUEST PROFILE <hex>; PROFILE <hex> [start]
    p = parseLine("request profile " + claude);
    CHECK(p.command == Command::RequestProfile);
    CHECK(p.arg == "/opt/bin/claude");
    p = parseLine("PROFILE " + claude + " 300");
    CHECK(p.command == Command::Profile);
    CHECK(p.start == 300);
    CHECK(parseLine("PROFILE").error == "PROFILE needs the profile name, hex-encoded");
    CHECK(parseLine("REQUEST PROFILE " + claude + " 1").error == "unexpected arguments");
    CHECK(parseLine("REQUEST LOGS " + claude + " 1").error == "unexpected arguments");
    CHECK(parseLine("REQUEST PROFILES").command == Command::RequestProfiles);
    // LOADED [start]
    CHECK(parseLine("request loaded").command == Command::RequestLoaded);
    CHECK(parseLine("REQUEST LOADED now").error == "unexpected arguments");
    CHECK(parseLine("LOADED").command == Command::Loaded);
    CHECK(parseLine("LOADED").start == 0);
    p = parseLine("loaded 17");
    CHECK(p.command == Command::Loaded);
    CHECK(p.start == 17);
    CHECK(parseLine("LOADED x").error == "the start must be a number");
    CHECK(parseLine("LOADED 1 2").error == "unexpected arguments");
    CHECK(parseLine(std::string(kMaxLine + 1, 'A')).error == "line too long");
}

TEST_CASE("control: sanitize keeps printable ASCII only", "[control]") {
    CHECK(sanitize("ok\x01\xff\n", 100) == "ok???");
    CHECK(sanitize("abcdef", 3) == "abc");
}

TEST_CASE("control: internal records round-trip and reject tampering", "[control]") {
    Request r{7, Command::Ping, Peer{1000, 1001, 42, "/usr/bin/foo (enforce)"}, {}, 0, {}, {}};
    RequestRecord rec = encodeRequest(r);
    auto back = decodeRequest(&rec, sizeof rec);
    REQUIRE(back);
    CHECK(back->clientId == 7);
    CHECK(back->command == Command::Ping);
    CHECK(back->peer.uid == 1000);
    CHECK(back->peer.pid == 42);
    CHECK(back->peer.label == "/usr/bin/foo (enforce)");

    CHECK_FALSE(decodeRequest(&rec, sizeof rec - 1));       // wrong size
    RequestRecord bad = rec;
    bad.magic ^= 1;
    CHECK_FALSE(decodeRequest(&bad, sizeof bad));           // wrong magic
    bad = rec;
    bad.command = 99;
    CHECK_FALSE(decodeRequest(&bad, sizeof bad));           // unknown command
    bad = rec;
    std::memset(bad.label, 'x', sizeof bad.label);
    CHECK_FALSE(decodeRequest(&bad, sizeof bad));           // no terminating NUL
    bad = rec;
    bad.label[0] = '\x07';
    CHECK_FALSE(decodeRequest(&bad, sizeof bad));           // control character

    // A label with odd bytes is sanitized on the way in.
    Request odd{1, Command::Ping, Peer{0, 0, 0, "a\nb"}, {}, 0, {}, {}};
    RequestRecord oddRec = encodeRequest(odd);
    CHECK(decodeRequest(&oddRec, sizeof oddRec)->peer.label == "a?b");

    ResponseRecord resp = encodeResponse(Response{7, true, "pong"});
    auto rb = decodeResponse(&resp, sizeof resp);
    REQUIRE(rb);
    CHECK(rb->ok);
    CHECK(rb->text == "pong");
    resp.ok = 2;
    CHECK_FALSE(decodeResponse(&resp, sizeof resp));
}

namespace {

// The listening socket in the abstract namespace: a real UNIX stream socket
// (accept, SO_PEERCRED and SO_PEERSEC work as for the installed one) without a
// file, so the temporary directory's path length does not matter.
sockaddr_un testAddress(socklen_t& len) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const std::string name = "linuxauditmgr-test-" + std::to_string(::getpid());
    std::memcpy(addr.sun_path + 1, name.data(), name.size());
    len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name.size());
    return addr;
}

// A worker serving a socket, unprivileged, with a ControlServer answering for
// the privileged side.
struct Harness {
    int listenFd = -1;
    int pair[2] = {-1, -1};
    std::thread worker;
    ControlServer server;

    explicit Harness(ControlServer::Handler handler = defaultHandler) {
        listenFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        socklen_t len;
        sockaddr_un addr = testAddress(len);
        REQUIRE(::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        REQUIRE(::listen(listenFd, 4) == 0);
        REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        WorkerOptions opt;
        opt.idleTimeout = 2s;
        worker = std::thread([this, opt] { runWorker(listenFd, pair[1], opt); });
        // pid -1: no worker process to wait for; no socket file to remove.
        server.start(ControlHandle{pair[0], -1, {}}, std::move(handler));
    }

    ~Harness() {
        server.stop(); // closes the channel: the worker returns
        worker.join();
        ::close(pair[1]);
        ::close(listenFd);
    }

    int connect() const {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        socklen_t len;
        sockaddr_un addr = testAddress(len);
        REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        return fd;
    }
};

// Send `data`, then read until a newline (or the connection closes).
std::string ask(int fd, const std::string& data) {
    if (!data.empty())
        REQUIRE(::send(fd, data.data(), data.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(data.size()));
    std::string got;
    const auto until = std::chrono::steady_clock::now() + 3s;
    while (got.find('\n') == std::string::npos && std::chrono::steady_clock::now() < until) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 100) <= 0)
            continue;
        char buf[256];
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n <= 0)
            break;
        got.append(buf, static_cast<std::size_t>(n));
    }
    return got;
}

bool closedByPeer(int fd) {
    const auto until = std::chrono::steady_clock::now() + 4s;
    while (std::chrono::steady_clock::now() < until) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 100) > 0) {
            char c;
            if (::read(fd, &c, 1) <= 0)
                return true;
        }
    }
    return false;
}

} // namespace

TEST_CASE("control: the worker serves clients end to end", "[control]") {
    Harness h;
    const int fd = h.connect();

    // Forwarded to the privileged side and answered there.
    CHECK(ask(fd, "PING\n").starts_with("OK pong linuxauditmgr "));
    // Answered by the worker from the kernel's view of the client.
    const std::string me = ask(fd, "whoami\n");
    CHECK(me.starts_with("OK uid=" + std::to_string(::getuid()) + " "));
    CHECK(me.find(" pid=" + std::to_string(::getpid()) + " ") != std::string::npos);
    CHECK(me.find(" label=") != std::string::npos);
    // Rejected without reaching the privileged side.
    CHECK(ask(fd, "PING; reboot\n") == "ERR invalid characters\n");
    CHECK(ask(fd, "SHUTDOWN\n") == "ERR unknown command\n");
    // Requests split across writes still work.
    ::send(fd, "PI", 2, MSG_NOSIGNAL);
    CHECK(ask(fd, "NG\n").starts_with("OK pong"));
    ::close(fd);
}

TEST_CASE("control: the client library talks to the worker", "[control]") {
    Harness h;
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());

    const ClientResult pong = request(path, "PING", 3s);
    CHECK(pong.status == ClientResult::Status::Ok);
    CHECK(pong.text.starts_with("pong linuxauditmgr "));

    const ClientResult me = request(path, "WHOAMI", 3s);
    CHECK(me.status == ClientResult::Status::Ok);
    CHECK(me.text.starts_with("uid=" + std::to_string(::getuid()) + " "));

    const ClientResult no = request(path, "SHUTDOWN", 3s);
    CHECK(no.status == ClientResult::Status::Refused);
    CHECK(no.text == "unknown command");

    CHECK(request(path, "PING\nWHOAMI", 3s).status == ClientResult::Status::Failed);
}

TEST_CASE("control: the client reports a missing service", "[control]") {
    const ClientResult r = request("@linuxauditmgr-test-nobody-" + std::to_string(::getpid()), "PING", 1s);
    CHECK(r.status == ClientResult::Status::NotRunning);
}

TEST_CASE("control: oversized and idle clients are disconnected", "[control]") {
    Harness h;
    const int big = h.connect();
    const std::string line(kMaxLine + 100, 'A');
    CHECK(ask(big, line) == "ERR line too long\n");
    CHECK(closedByPeer(big));
    ::close(big);

    const int idle = h.connect();
    CHECK(closedByPeer(idle)); // idle timeout is 2 s in the harness
    ::close(idle);
}

namespace {

int g_sigsysFd = -1;

// Report the refused system call's number on the pipe, then end the child.
void onSigsys(int, siginfo_t* info, void*) {
    char buf[32];
    int n = info->si_syscall;
    char digits[16];
    int len = 0;
    do {
        digits[len++] = static_cast<char>('0' + n % 10);
        n /= 10;
    } while (n > 0);
    int pos = 0;
    for (const char* p = "SIGSYS "; *p; ++p)
        buf[pos++] = *p;
    while (len > 0)
        buf[pos++] = digits[--len];
    buf[pos++] = '\n';
    (void)!::write(g_sigsysFd, buf, static_cast<std::size_t>(pos));
    ::_exit(99);
}

} // namespace

// The worker loop must run under its own seccomp filter: the filter traps
// instead of killing here, and the test names any system call it refused.
TEST_CASE("control: the worker loop runs under its syscall filter", "[control]") {
    socklen_t len;
    sockaddr_un addr = testAddress(len);
    const int listenFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
    REQUIRE(::listen(listenFd, 4) == 0);
    int pair[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
    int report[2];
    REQUIRE(::pipe2(report, O_CLOEXEC) == 0);

    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        ::close(pair[0]);
        ::close(report[0]);
        g_sigsysFd = report[1];
        struct sigaction sa{};
        sa.sa_sigaction = onSigsys;
        sa.sa_flags = SA_SIGINFO;
        ::sigaction(SIGSYS, &sa, nullptr);
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || control::installSyscallFilter(true))
            ::_exit(98);
        WorkerOptions opt;
        opt.idleTimeout = 2s;
        ::_exit(runWorker(listenFd, pair[1], opt));
    }
    ::close(pair[1]);
    ::close(report[1]);
    ::close(listenFd);

    {
        // The privileged side, answering over the channel.
        ControlServer server;
        server.start(ControlHandle{pair[0], -1, {}}, defaultHandler);
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        CHECK(ask(fd, "PING\n").starts_with("OK pong"));
        CHECK(ask(fd, "WHOAMI\n").starts_with("OK uid="));
        CHECK(ask(fd, "bad;input\n") == "ERR invalid characters\n");
        ::close(fd);
        // Let the worker notice the closed client, then close the channel.
        std::this_thread::sleep_for(200ms);
        server.stop();
    }

    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    char msg[64] = {};
    const ssize_t got = ::read(report[0], msg, sizeof msg - 1);
    ::close(report[0]);
    INFO("refused by the filter: " << (got > 0 ? std::string(msg, got) : std::string("nothing")));
    CHECK(got <= 0);
    CHECK(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

namespace {

Peer peer(std::uint32_t uid, std::string label) {
    Peer p;
    p.uid = uid;
    p.pid = 100;
    p.label = std::move(label);
    return p;
}

audit::Event eventFromLine(const std::string& line) {
    audit::Event ev;
    auto rec = audit::parseLine(line);
    REQUIRE(rec.has_value());
    ev.timestamp = rec->timestamp;
    ev.serial = rec->serial;
    ev.records.push_back(std::move(*rec));
    return ev;
}

} // namespace

TEST_CASE("control: permissions are asked once and bound to uid and label", "[control]") {
    std::vector<Permissions::Pending> asked;
    Permissions perms([&](const Permissions::Pending& p) { asked.push_back(p); });
    const Peer claude = peer(1000, "/opt/bin/claude (enforce)");

    CHECK_FALSE(perms.use(claude, "profiles"));
    CHECK(perms.request(claude, "profiles") == Permissions::State::Pending);
    CHECK(perms.request(claude, "profiles") == Permissions::State::Pending);
    REQUIRE(asked.size() == 1); // asking again does not ask the user again
    CHECK(asked[0].peer.label == "/opt/bin/claude (enforce)");
    CHECK_FALSE(perms.use(claude, "profiles"));

    perms.decide(asked[0].id, Grant::Once);
    CHECK(perms.request(claude, "profiles") == Permissions::State::Granted);
    // Not for the same user under another label, nor another user.
    CHECK_FALSE(perms.use(peer(1000, "unconfined"), "profiles"));
    CHECK_FALSE(perms.use(peer(1001, "/opt/bin/claude (enforce)"), "profiles"));
    CHECK(perms.use(claude, "profiles"));
    CHECK_FALSE(perms.use(claude, "profiles")); // once: used up

    CHECK(perms.request(claude, "profiles") == Permissions::State::Pending);
    REQUIRE(asked.size() == 2);
    perms.decide(asked[1].id, Grant::Session);
    CHECK(perms.use(claude, "profiles"));
    CHECK(perms.use(claude, "profiles")); // session: stays
}

TEST_CASE("control: denials cool down and pending requests are capped", "[control]") {
    std::vector<Permissions::Pending> asked;
    Permissions perms([&](const Permissions::Pending& p) { asked.push_back(p); }, 1s, 2);
    const Peer a = peer(1000, "a");
    CHECK(perms.request(a, "profiles") == Permissions::State::Pending);
    perms.decide(asked.back().id, std::nullopt);
    CHECK(perms.request(a, "profiles") == Permissions::State::Denied);
    CHECK_FALSE(perms.use(a, "profiles"));
    perms.decide(asked.back().id, Grant::Session); // a late answer changes nothing
    CHECK(perms.request(a, "profiles") == Permissions::State::Denied);
    std::this_thread::sleep_for(1100ms);
    CHECK(perms.request(a, "profiles") == Permissions::State::Pending); // asks again
    CHECK(asked.size() == 2);

    CHECK(perms.request(peer(1000, "b"), "profiles") == Permissions::State::Pending);
    CHECK(perms.request(peer(1000, "c"), "profiles") == Permissions::State::TooMany);
    CHECK(perms.pendingCount() == 2);
}

TEST_CASE("control: the profile index counts DENIED and ALLOWED messages", "[control]") {
    apparmor::ProfileIndex index;
    std::vector<audit::Event> events{
        eventFromLine(R"(type=AVC msg=audit(1.0:1): apparmor="DENIED" operation="open" )"
                      R"(profile="/opt/bin/claude" name="/etc/x" pid=1 comm="c")"),
        eventFromLine(R"(type=AVC msg=audit(1.0:2): apparmor="DENIED" operation="open" )"
                      R"(profile="/opt/bin/claude" name="/etc/y" pid=1 comm="c")"),
        eventFromLine(R"(type=AVC msg=audit(1.0:3): apparmor="ALLOWED" operation="open" )"
                      R"(profile="/usr/bin/app" name="/etc/z" pid=2 comm="a")"),
        eventFromLine(R"(type=AVC msg=audit(1.0:4): apparmor="STATUS" operation="profile_load" )"
                      R"(profile="unconfined" name="/usr/bin/new" pid=3 comm="apparmor_parser")"),
    };
    index.add(events);
    const auto s = index.snapshot();
    REQUIRE(s.size() == 2);
    CHECK(s[0] == std::pair<std::string, std::size_t>{"/opt/bin/claude", 2});
    CHECK(s[1] == std::pair<std::string, std::size_t>{"/usr/bin/app", 1});
    CHECK(formatProfiles(s) == "2|2 /opt/bin/claude|1 /usr/bin/app");
    index.reset();
    CHECK(index.snapshot().empty());
    CHECK(formatProfiles({}) == "0");
}

TEST_CASE("control: base64 and hex round-trip", "[control]") {
    for (const std::string& s : std::vector<std::string>{"", "a", "ab", "abc", "abcd", std::string("\x00\x1d\xff\n", 4)}) {
        CHECK(base64Decode(base64Encode(s)) == s);
    }
    CHECK(base64Encode("foobar") == "Zm9vYmFy");
    CHECK(base64Encode("fo") == "Zm8=");
    CHECK_FALSE(base64Decode("Zm8").has_value());
    CHECK_FALSE(base64Decode("Zm*=").has_value());
    CHECK_FALSE(base64Decode("Z=8=").has_value());
    CHECK(hexEncode("/a") == "2f61");
}

TEST_CASE("control: a read lease covers the pages of one read", "[control]") {
    std::vector<Permissions::Pending> asked;
    Permissions perms([&](const Permissions::Pending& p) { asked.push_back(p); });
    const Peer a = peer(1000, "a");
    CHECK_FALSE(perms.useForRead(a, "logs:x", true));
    perms.request(a, "logs:x");
    perms.decide(asked.back().id, Grant::Once);
    CHECK_FALSE(perms.useForRead(a, "logs:x", false)); // must start at the first page
    CHECK(perms.useForRead(a, "logs:x", true));
    CHECK(perms.useForRead(a, "logs:x", false));
    CHECK(perms.useForRead(a, "logs:x", false));
    CHECK_FALSE(perms.useForRead(a, "logs:x", true)); // a second read: used up
    CHECK_FALSE(perms.useForRead(a, "logs:x", false));
    // Per profile: a grant for x is not one for y.
    perms.request(a, "logs:x");
    perms.decide(asked.back().id, Grant::Session);
    CHECK(perms.useForRead(a, "logs:x", true));
    CHECK(perms.useForRead(a, "logs:x", true));
    CHECK_FALSE(perms.useForRead(a, "logs:y", true));
}

TEST_CASE("control: log pages fit a reply and always advance", "[control]") {
    std::vector<std::string> entries;
    for (int i = 0; i < 100; ++i)
        entries.push_back("type=AVC msg=audit(1.0:" + std::to_string(i) + "): " +
                          std::string(500, 'x'));
    const std::string page = formatLogsPage(250, 10, entries);
    CHECK(page.size() <= kTextSize - 1);
    CHECK(page.starts_with("250 "));
    const auto next = std::stoul(page.substr(4, page.find(' ', 4) - 4));
    CHECK(next > 10);
    CHECK(next < 110); // cut to fit: not all 100
    const std::vector<std::string> huge{std::string(100000, 'y')};
    const std::string one = formatLogsPage(1, 0, huge);
    CHECK(one.size() <= kTextSize - 1);
    CHECK(one.starts_with("1 1 "));
    CHECK(base64Decode(one.substr(4))->ends_with("[entry truncated]"));
    CHECK(formatLogsPage(0, 0, {}) == "0 0");
}

TEST_CASE("control: a long profile list is cut to fit one reply", "[control]") {
    std::vector<std::pair<std::string, std::size_t>> many;
    for (int i = 0; i < 200; ++i)
        many.emplace_back("/usr/bin/some-long-program-name-" + std::to_string(i), 1);
    many.emplace_back("odd|name", 1);
    const std::string text = formatProfiles(many);
    CHECK(text.size() <= kTextSize - 1);
    CHECK(text.starts_with("201|"));
    CHECK(text.find("odd|name") == std::string::npos);
}

TEST_CASE("control: profiles need the user's permission end to end", "[control]") {
    std::vector<Permissions::Pending> asked;
    std::mutex m;
    Permissions perms([&](const Permissions::Pending& p) {
        std::lock_guard lock(m);
        asked.push_back(p);
    });
    apparmor::ProfileIndex index;
    index.add(std::vector<audit::Event>{
        eventFromLine(R"(type=AVC msg=audit(1.0:1): apparmor="DENIED" operation="open" )"
                      R"(profile="/opt/bin/claude" name="/etc/x" pid=1 comm="c")")});
    Harness h(makeHandler(perms, index));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());

    ClientResult r = request(path, "PROFILES", 3s);
    CHECK(r.status == ClientResult::Status::Refused);
    CHECK(r.text == "permission required");

    r = request(path, "REQUEST PROFILES", 3s);
    CHECK(r.status == ClientResult::Status::Ok);
    CHECK(r.text == "pending");
    std::uint64_t id = 0;
    {
        std::lock_guard lock(m);
        REQUIRE(asked.size() == 1);
        // The request names this test process as the kernel sees it.
        CHECK(asked[0].peer.uid == ::getuid());
        CHECK(asked[0].peer.pid == ::getpid());
        id = asked[0].id;
    }
    perms.decide(id, Grant::Once);
    CHECK(request(path, "REQUEST PROFILES", 3s).text == "granted");

    r = request(path, "PROFILES", 3s);
    CHECK(r.status == ClientResult::Status::Ok);
    CHECK(r.text == "1|1 /opt/bin/claude");
    CHECK(request(path, "PROFILES", 3s).text == "permission required"); // once
}

TEST_CASE("control: a profile's logs need that profile's permission end to end", "[control]") {
    std::vector<Permissions::Pending> asked;
    std::mutex m;
    Permissions perms([&](const Permissions::Pending& p) {
        std::lock_guard lock(m);
        asked.push_back(p);
    });
    apparmor::ProfileIndex index;
    std::vector<audit::Event> events;
    for (int i = 0; i < 120; ++i)
        events.push_back(eventFromLine(
            R"(type=AVC msg=audit(1.0:)" + std::to_string(i) +
            R"(): apparmor="DENIED" operation="open" profile="/opt/bin/claude" name="/etc/)" +
            std::string(400, 'z') + R"(" pid=1 comm="c")"));
    events.push_back(eventFromLine(R"(type=AVC msg=audit(2.0:1): apparmor="DENIED" )"
                                   R"(operation="open" profile="/usr/bin/other" pid=2 comm="o")"));
    index.add(events);
    Harness h(makeHandler(perms, index));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());
    const std::string claude = hexEncode("/opt/bin/claude");

    // Unknown profiles are refused without asking anyone.
    CHECK(request(path, "REQUEST LOGS " + hexEncode("/no/such"), 3s).text ==
          "no messages for that profile in the loaded log");
    CHECK(asked.empty());
    CHECK(request(path, "LOGS " + claude, 3s).text == "permission required");

    CHECK(request(path, "REQUEST LOGS " + claude, 3s).text == "pending");
    std::uint64_t id = 0;
    {
        std::lock_guard lock(m);
        REQUIRE(asked.size() == 1);
        CHECK(asked[0].what == "logs:/opt/bin/claude");
        id = asked[0].id;
    }
    perms.decide(id, Grant::Once);

    // Page through all 120 entries.
    std::vector<std::string> got;
    std::size_t start = 0;
    for (int pages = 0; pages < 50; ++pages) {
        const ClientResult r =
            request(path, "LOGS " + claude + " " + std::to_string(start), 3s);
        REQUIRE(r.status == ClientResult::Status::Ok);
        std::istringstream in(r.text);
        std::size_t total = 0, next = 0;
        in >> total >> next;
        CHECK(total == 120);
        std::string enc;
        while (in >> enc)
            got.push_back(*base64Decode(enc));
        if (next >= total)
            break;
        CHECK(next > start);
        start = next;
    }
    REQUIRE(got.size() == 120);
    CHECK(got.front().starts_with("type=AVC msg=audit(1.0:0):"));
    CHECK(got.back().starts_with("type=AVC msg=audit(1.0:119):"));
    CHECK(start > 0); // it took more than one page
    // Once: the read is over; neither a new read nor another profile works.
    CHECK(request(path, "LOGS " + claude, 3s).text == "permission required");
    CHECK(request(path, "LOGS " + hexEncode("/usr/bin/other"), 3s).text ==
          "permission required");
}

TEST_CASE("control: the kernel's loaded profiles are parsed and paged", "[control]") {
    const std::string text = "/usr/bin/zed (complain)\n"
                             "/opt/bin/claude (enforce)\n"
                             "snap.app.with space (x) (enforce)\n"
                             "garbage line\n"
                             " (enforce)\n"
                             "a|b (kill)\n";
    const auto loaded = parseLoadedProfiles(text);
    REQUIRE(loaded.size() == 4);
    CHECK(loaded[0] == std::pair<std::string, std::string>{"/opt/bin/claude", "enforce"});
    CHECK(loaded[1] == std::pair<std::string, std::string>{"/usr/bin/zed", "complain"});
    CHECK(loaded[2] == std::pair<std::string, std::string>{"a|b", "kill"});
    CHECK(loaded[3] == std::pair<std::string, std::string>{"snap.app.with space (x)", "enforce"});
    CHECK(formatLoadedPage(loaded, 0) == "4 4|enforce /opt/bin/claude|complain /usr/bin/zed"
                                         "|kill a?b|enforce snap.app.with space (x)");
    CHECK(formatLoadedPage(loaded, 3) == "4 4|enforce snap.app.with space (x)");
    CHECK(formatLoadedPage(loaded, 9) == "4 4");
    CHECK(formatLoadedPage({}, 0) == "0 0");

    // A long list is cut into pages that together hold every profile.
    std::vector<std::pair<std::string, std::string>> many;
    for (int i = 0; i < 1000; ++i)
        many.emplace_back("/usr/lib/" + std::string(100, 'p') + std::to_string(i), "enforce");
    std::size_t start = 0, seen = 0;
    for (int pages = 0; pages < 20 && start < many.size(); ++pages) {
        const std::string page = formatLoadedPage(many, start);
        CHECK(page.size() < kTextSize);
        std::istringstream in(page);
        std::size_t total = 0, next = 0;
        in >> total >> next;
        CHECK(total == 1000);
        CHECK(next > start);
        seen += static_cast<std::size_t>(std::count(page.begin(), page.end(), '|'));
        start = next;
    }
    CHECK(start == 1000);
    CHECK(seen == 1000);
}

TEST_CASE("control: loaded profiles need the user's permission end to end", "[control]") {
    std::vector<Permissions::Pending> asked;
    std::mutex m;
    Permissions perms([&](const Permissions::Pending& p) {
        std::lock_guard lock(m);
        asked.push_back(p);
    });
    apparmor::ProfileIndex index;
    std::optional<std::string> kernel = "/usr/bin/b (complain)\n/opt/bin/claude (enforce)\n";
    Harness h(makeHandler(perms, index, [&] { return kernel; }));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());

    CHECK(request(path, "LOADED", 3s).text == "permission required");
    CHECK(request(path, "REQUEST LOADED", 3s).text == "pending");
    std::uint64_t id = 0;
    {
        std::lock_guard lock(m);
        REQUIRE(asked.size() == 1);
        CHECK(asked[0].what == "loaded");
        id = asked[0].id;
    }
    perms.decide(id, Grant::Once);
    CHECK(request(path, "REQUEST LOADED", 3s).text == "granted");
    const ClientResult r = request(path, "LOADED", 3s);
    CHECK(r.status == ClientResult::Status::Ok);
    CHECK(r.text == "2 2|enforce /opt/bin/claude|complain /usr/bin/b");
    CHECK(request(path, "LOADED 1", 3s).text == "2 2|complain /usr/bin/b"); // same read
    CHECK(request(path, "LOADED", 3s).text == "permission required");      // once

    // Session grant; the kernel list cannot be read.
    CHECK(request(path, "REQUEST LOADED", 3s).text == "pending");
    {
        std::lock_guard lock(m);
        REQUIRE(asked.size() == 2);
        id = asked[1].id;
    }
    perms.decide(id, Grant::Session);
    kernel.reset();
    const ClientResult failed = request(path, "LOADED", 3s);
    CHECK(failed.status == ClientResult::Status::Refused);
    CHECK(failed.text.starts_with("cannot read the loaded profiles"));
}

namespace {

std::string scratchDir(const std::string& name) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("lam_" + name + "_" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir.string();
}

void writeFile(const std::string& path, const std::string& content) {
    std::ofstream(path) << content;
}

} // namespace

TEST_CASE("control: a profile's source file is found by name", "[control]") {
    const std::string dir = scratchDir("profile-source");
    writeFile(dir + "/usr.bin.foo", "abi <abi/3.0>,\n"
                                    "/usr/bin/foo {\n"
                                    "  /etc/foo r,\n"
                                    "  ^hat {\n    /tmp/x rw,\n  }\n"
                                    "  profile child {\n    /tmp/y r,\n  }\n"
                                    "}\n");
    writeFile(dir + "/bar", "profile bar /usr/bin/bar flags=(complain) {\n  /x r,\n}\n");
    auto found = findProfileSource(dir, "/usr/bin/foo");
    REQUIRE(found);
    CHECK(found->file == dir + "/usr.bin.foo");
    CHECK(found->text.starts_with("abi <abi/3.0>,"));
    CHECK(findProfileSource(dir, "/usr/bin/foo//hat"));
    CHECK(findProfileSource(dir, "/usr/bin/foo//child"));
    REQUIRE(findProfileSource(dir, "bar"));
    CHECK(findProfileSource(dir, "bar")->file == dir + "/bar");
    CHECK_FALSE(findProfileSource(dir, "/usr/bin/bar")); // an attachment, not a name
    CHECK_FALSE(findProfileSource(dir, "/usr/bin/nothing"));
    CHECK_FALSE(findProfileSource(dir, "child"));
    CHECK_FALSE(findProfileSource(dir, ""));
}

TEST_CASE("control: a profile needs that profile's permission end to end", "[control]") {
    std::vector<Permissions::Pending> asked;
    std::mutex m;
    Permissions perms([&](const Permissions::Pending& p) {
        std::lock_guard lock(m);
        asked.push_back(p);
    });
    apparmor::ProfileIndex index;
    // Big enough to take several pages.
    std::string text = "/opt/bin/claude {\n";
    for (int i = 0; i < 3000; ++i)
        text += "  /some/fairly/long/path/number/" + std::to_string(i) + " r,\n";
    text += "}\n";
    auto source = [&](const std::string& name) -> std::optional<ProfileText> {
        if (name == "/opt/bin/claude")
            return ProfileText{"/etc/apparmor.d/opt.bin.claude", text};
        return std::nullopt;
    };
    Harness h(makeHandler(perms, index, {}, source));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());
    const std::string claude = hexEncode("/opt/bin/claude");

    CHECK(request(path, "REQUEST PROFILE " + hexEncode("/no/such"), 3s).text.starts_with(
        "no such profile in "));
    CHECK(asked.empty());
    CHECK(request(path, "PROFILE " + claude, 3s).text == "permission required");
    CHECK(request(path, "REQUEST PROFILE " + claude, 3s).text == "pending");
    std::uint64_t id = 0;
    {
        std::lock_guard lock(m);
        REQUIRE(asked.size() == 1);
        CHECK(asked[0].what == "profile:/opt/bin/claude");
        id = asked[0].id;
    }
    perms.decide(id, Grant::Once);

    std::string got;
    std::size_t start = 0;
    int pages = 0;
    for (; pages < 50; ++pages) {
        const ClientResult r =
            request(path, "PROFILE " + claude + " " + std::to_string(start), 3s);
        REQUIRE(r.status == ClientResult::Status::Ok);
        std::istringstream in(r.text);
        std::size_t size = 0, next = 0;
        std::string file, chunk;
        in >> size >> next >> file >> chunk;
        CHECK(size == text.size());
        CHECK(*base64Decode(file) == "/etc/apparmor.d/opt.bin.claude");
        got += *base64Decode(chunk);
        if (next >= size)
            break;
        CHECK(next > start);
        start = next;
    }
    CHECK(pages > 0); // more than one page
    CHECK(got == text);
    CHECK(request(path, "PROFILE " + claude, 3s).text == "permission required"); // once
}

TEST_CASE("control: SUGGEST and SUGGESTION are parsed strictly", "[control]") {
    const std::string claude = hexEncode("/opt/bin/claude");
    const std::string rules = hexEncode("/etc/foo r,\ncapability net_raw,");
    auto p = parseLine("SUGGEST " + claude + " " + rules);
    CHECK(p.command == Command::Suggest);
    CHECK(p.arg == "/opt/bin/claude");
    CHECK(p.text == "/etc/foo r,\ncapability net_raw,");
    CHECK(p.reason.empty());
    p = parseLine("suggest " + claude + " " + rules + " " + hexEncode("cargo needs it"));
    CHECK(p.command == Command::Suggest);
    CHECK(p.reason == "cargo needs it");

    const std::string needs = "SUGGEST needs the profile name and the rules, hex-encoded";
    CHECK(parseLine("SUGGEST").error == needs);
    CHECK(parseLine("SUGGEST " + claude).error == needs);
    CHECK(parseLine("SUGGEST " + claude + " " + rules + " 41 42").error == "unexpected arguments");
    CHECK(parseLine("SUGGEST 0a " + rules).error == "the profile name must be printable ASCII");
    CHECK(parseLine("SUGGEST " + claude + " 4g").error ==
          "the rules must be hex, at most 15360 bytes");
    CHECK(parseLine("SUGGEST " + claude + " " + hexEncode("/a r,\t")).error ==
          "the rules must be printable ASCII, one rule per line");
    CHECK(parseLine("SUGGEST " + claude + " " + hexEncode("/a r,\r\n")).error ==
          "the rules must be printable ASCII, one rule per line");
    CHECK(parseLine("SUGGEST " + claude + " " + rules + " " + hexEncode("a\nb")).error ==
          "the reason must be printable ASCII");
    CHECK(parseLine("SUGGEST " + claude + " " + rules + " " + hexEncode(std::string(501, 'x')))
              .error == "the reason must be hex, at most 500 bytes");

    p = parseLine("suggestion 42");
    CHECK(p.command == Command::Suggestion);
    CHECK(p.start == 42);
    CHECK(parseLine("SUGGESTION").error == "SUGGESTION needs the suggestion's id");
    CHECK(parseLine("SUGGESTION x1").error == "the id must be a number");
    CHECK(parseLine("SUGGESTION 1234567890").error == "the id must be a number");
    CHECK(parseLine("SUGGESTION 1 2").error == "unexpected arguments");
}

TEST_CASE("control: SUGGEST lines may be up to 32 KB, every other line 1 KB", "[control]") {
    CHECK(maxLineFor("SUGGEST 2f") == kMaxSuggestLine);
    CHECK(maxLineFor("  suggest 2f") == kMaxSuggestLine);
    CHECK(maxLineFor("SUGGESTION 1") == kMaxLine);
    CHECK(maxLineFor("SUGGEST") == kMaxLine);
    CHECK(maxLineFor("PING") == kMaxLine);
    CHECK(maxLineFor("") == kMaxLine);

    // The longest rules and reason fit.
    const std::string claude = hexEncode("/opt/bin/claude");
    const std::string longest = "SUGGEST " + claude + " " +
                                hexEncode(std::string(kMaxSuggestText, 'a')) + " " +
                                hexEncode(std::string(kMaxReason, 'r'));
    REQUIRE(longest.size() > kMaxLine);
    const auto p = parseLine(longest);
    CHECK(p.command == Command::Suggest);
    CHECK(p.text.size() == kMaxSuggestText);
    CHECK(p.reason.size() == kMaxReason);
    CHECK(parseLine("SUGGEST " + claude + " " + hexEncode(std::string(kMaxSuggestText + 1, 'a')))
              .error == "the rules must be hex, at most 15360 bytes");
    CHECK(parseLine("SUGGEST " + std::string(kMaxSuggestLine, 'A')).error == "line too long");
    CHECK(parseLine("LOGS " + std::string(kMaxLine, 'A')).error == "line too long");
    CHECK(parseLine("SUGGESTION " + std::string(kMaxLine, '1')).error == "line too long");

    // Through the worker: a long SUGGEST line reaches the privileged side
    // (whose default handler does not support it); longer lines do not.
    Harness h;
    const int fd = h.connect();
    std::string rules;
    for (int i = 0; i < 14; ++i)
        rules += "/" + std::string(1000, 'a') + " r,\n";
    const std::string line = "SUGGEST " + hexEncode("/p") + " " + hexEncode(rules);
    REQUIRE(line.size() > 16 * 1024);
    REQUIRE(line.size() <= kMaxSuggestLine);
    CHECK(ask(fd, line + "\n") == "ERR unsupported command\n");
    CHECK(ask(fd, "PING\n").starts_with("OK pong")); // the connection still works
    ::close(fd);

    const int big = h.connect();
    CHECK(ask(big, "SUGGEST " + std::string(kMaxSuggestLine, 'A')) == "ERR line too long\n");
    CHECK(closedByPeer(big));
    ::close(big);
    const int other = h.connect();
    CHECK(ask(other, "PING " + std::string(kMaxLine, 'A') + "\n") == "ERR line too long\n");
    CHECK(closedByPeer(other));
    ::close(other);

    // The client library has the same limits.
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());
    CHECK(request(path, line, 3s).text == "unsupported command");
    CHECK(request(path, "SUGGEST " + std::string(kMaxSuggestLine, 'A'), 3s).status ==
          ClientResult::Status::Failed);
}

TEST_CASE("control: SUGGEST records carry the rules and the reason", "[control]") {
    const Request r{3, Command::Suggest, Peer{1000, 1000, 42, "claude"}, "/opt/bin/claude", 0,
                    "/a r,\n/b r,", "why"};
    const RequestRecord rec = encodeRequest(r);
    auto back = decodeRequest(&rec, sizeof rec);
    REQUIRE(back);
    CHECK(back->command == Command::Suggest);
    CHECK(back->arg == "/opt/bin/claude");
    CHECK(back->text == "/a r,\n/b r,");
    CHECK(back->reason == "why");

    RequestRecord bad = rec;
    bad.reason[0] = '\n';
    CHECK_FALSE(decodeRequest(&bad, sizeof bad)); // newlines in the rules only
    bad = rec;
    bad.text[1] = '\t';
    CHECK_FALSE(decodeRequest(&bad, sizeof bad)); // control character
    bad = rec;
    std::memset(bad.text, 'x', sizeof bad.text);
    CHECK_FALSE(decodeRequest(&bad, sizeof bad)); // no terminating NUL
    bad = rec;
    bad.command = static_cast<std::uint32_t>(Command::Ping);
    CHECK_FALSE(decodeRequest(&bad, sizeof bad)); // rules for another command
    bad = rec;
    bad.version = 3;
    CHECK_FALSE(decodeRequest(&bad, sizeof bad)); // the old layout

    // Odd bytes are sanitized on the way in; newlines survive in the rules.
    Request odd = r;
    odd.text = "a\tb\nc";
    odd.reason = "x\ny";
    const RequestRecord oddRec = encodeRequest(odd);
    back = decodeRequest(&oddRec, sizeof oddRec);
    REQUIRE(back);
    CHECK(back->text == "a?b\nc");
    CHECK(back->reason == "x?y");
}

TEST_CASE("control: suggestions are one per caller, capped, and private to it", "[control]") {
    using Status = Suggestions::Status;
    std::vector<Suggestions::Pending> shown;
    Suggestions sug([&](const Suggestions::Pending& p) { shown.push_back(p); }, 1s, 2);
    const Peer a = peer(1000, "a"), b = peer(1000, "b"), c = peer(1001, "a");
    const std::string file = "/etc/apparmor.d/opt.bin.claude";

    const auto s1 = sug.submit(a, "/opt/bin/claude", file, {"/a r,", "/b r,"}, "why");
    REQUIRE(s1.id != 0);
    CHECK(s1.error.empty());
    REQUIRE(shown.size() == 1);
    CHECK(shown[0].id == s1.id);
    CHECK(shown[0].profile == "/opt/bin/claude");
    CHECK(shown[0].file == file);
    CHECK(shown[0].rules == std::vector<std::string>{"/a r,", "/b r,"});
    CHECK(shown[0].reason == "why");
    CHECK(shown[0].peer.label == "a");

    // One waiting per caller (uid and label); at most two waiting overall.
    const auto again = sug.submit(a, "/opt/bin/claude", file, {"/c r,"}, "");
    CHECK(again.id == 0);
    CHECK(again.error == "you already have a suggestion waiting for the user (suggestion " +
                             std::to_string(s1.id) + ")");
    const auto s2 = sug.submit(b, "/opt/bin/claude", file, {"/c r,"}, "");
    CHECK(s2.id != 0);
    const auto s3 = sug.submit(c, "/opt/bin/claude", file, {"/c r,"}, "");
    CHECK(s3.id == 0);
    CHECK(s3.error == "too many suggestions are waiting for the user");
    CHECK(shown.size() == 2);
    CHECK(sug.pendingCount() == 2);

    // Only the caller sees its suggestion's state.
    REQUIRE(sug.state(a, s1.id));
    CHECK(sug.state(a, s1.id)->status == Status::Pending);
    CHECK(sug.state(a, s1.id)->suggested == 2);
    CHECK_FALSE(sug.state(b, s1.id));
    CHECK_FALSE(sug.state(c, s1.id));
    CHECK_FALSE(sug.state(a, 999));

    // The user adds one of the two; a second answer changes nothing.
    Suggestions::State accepted;
    accepted.status = Status::Accepted;
    accepted.added = 1;
    accepted.suggested = 99; // ignored
    accepted.reload = Suggestions::Reload::Done;
    sug.finish(s1.id, accepted);
    Suggestions::State dismissed;
    dismissed.status = Status::Dismissed;
    sug.finish(s1.id, dismissed);
    auto st = sug.state(a, s1.id);
    REQUIRE(st);
    CHECK(st->status == Status::Accepted);
    CHECK(st->added == 1);
    CHECK(st->suggested == 2);
    CHECK(st->reload == Suggestions::Reload::Done);

    // After a dismissal the same caller waits a moment; others need not.
    sug.finish(s2.id, dismissed);
    CHECK(sug.state(b, s2.id)->status == Status::Dismissed);
    const auto early = sug.submit(b, "/opt/bin/claude", file, {"/d r,"}, "");
    CHECK(early.id == 0);
    CHECK(early.error.starts_with("the user dismissed your last suggestion moments ago"));
    const auto s4 = sug.submit(a, "/opt/bin/claude", file, {"/d r,"}, "");
    REQUIRE(s4.id != 0);

    // A failure's reason becomes one line.
    Suggestions::State failed;
    failed.status = Status::Failed;
    failed.error = "apparmor_parser said:\n  bad\tthing\n";
    failed.added = 3; // ignored
    sug.finish(s4.id, failed);
    st = sug.state(a, s4.id);
    REQUIRE(st);
    CHECK(st->status == Status::Failed);
    CHECK(st->error == "apparmor_parser said: bad thing");
    CHECK(st->added == 0);

    std::this_thread::sleep_for(1100ms);
    CHECK(sug.submit(b, "/opt/bin/claude", file, {"/d r,"}, "").id != 0); // cooled down
}

TEST_CASE("control: answered suggestions are forgotten beyond the history", "[control]") {
    Suggestions sug(nullptr, 0s);
    const Peer a = peer(1000, "a");
    Suggestions::State dismissed;
    dismissed.status = Suggestions::Status::Dismissed;
    std::vector<std::uint32_t> ids;
    for (std::size_t i = 0; i < Suggestions::kHistory + 3; ++i) {
        const auto s = sug.submit(a, "p", "f", {"/a r,"}, "");
        REQUIRE(s.id != 0);
        ids.push_back(s.id);
        sug.finish(s.id, dismissed);
    }
    CHECK_FALSE(sug.state(a, ids[0]));
    CHECK_FALSE(sug.state(a, ids[1]));
    CHECK(sug.state(a, ids[3]));
    CHECK(sug.state(a, ids.back()));
}

TEST_CASE("control: suggestion states have fixed replies", "[control]") {
    using Status = Suggestions::Status;
    using Reload = Suggestions::Reload;
    Suggestions::State s;
    s.suggested = 3;
    Response r = suggestionReply(5, s);
    CHECK(r.clientId == 5);
    CHECK(r.ok);
    CHECK(r.text == "pending");
    s.status = Status::Accepted;
    s.added = 2;
    s.reload = Reload::Done;
    CHECK(suggestionReply(5, s).text == "accepted 2 3 reloaded");
    s.reload = Reload::NotAsked;
    CHECK(suggestionReply(5, s).text == "accepted 2 3 not-reloaded");
    s.reload = Reload::Failed;
    CHECK(suggestionReply(5, s).text == "accepted 2 3 reload-failed");
    s.status = Status::Dismissed;
    CHECK(suggestionReply(5, s).text == "dismissed");
    CHECK(suggestionReply(5, s).ok);
    s.status = Status::Failed;
    s.error = "Cannot read /etc/apparmor.d/x";
    r = suggestionReply(5, s);
    CHECK_FALSE(r.ok);
    CHECK(r.text == "failed Cannot read /etc/apparmor.d/x");
}

TEST_CASE("control: rule suggestions reach the user only after the checks, end to end",
          "[control]") {
    std::vector<Suggestions::Pending> shown;
    std::mutex m;
    Permissions perms(nullptr);
    // No pause after a dismissal, so the test can go on suggesting.
    Suggestions sug(
        [&](const Suggestions::Pending& p) {
            std::lock_guard lock(m);
            shown.push_back(p);
        },
        0s);
    apparmor::ProfileIndex index;
    auto source = [&](const std::string& name) -> std::optional<ProfileText> {
        if (name == "/opt/bin/claude")
            return ProfileText{"/etc/apparmor.d/opt.bin.claude", "/opt/bin/claude {\n}\n"};
        return std::nullopt;
    };
    Harness h(makeHandler(perms, index, {}, source, &sug));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());
    const std::string claude = hexEncode("/opt/bin/claude");
    auto suggest = [&](const std::string& profile, const std::string& rules,
                       const std::string& reason = "") {
        std::string line = "SUGGEST " + profile + " " + hexEncode(rules);
        if (!reason.empty())
            line += " " + hexEncode(reason);
        return request(path, line, 3s);
    };
    auto shownCount = [&] {
        std::lock_guard lock(m);
        return shown.size();
    };

    // Refused before anyone is asked.
    ClientResult r = suggest(hexEncode("/no/such"), "/etc/foo r,\n");
    CHECK(r.status == ClientResult::Status::Refused);
    CHECK(r.text.starts_with("no such profile in "));
    r = suggest(claude, "/etc/foo r,\ninclude <abstractions/base>\n");
    CHECK(r.status == ClientResult::Status::Refused);
    CHECK(r.text == "line 2: include statements cannot be suggested");
    CHECK(suggest(claude, "/etc/foo r,\n^hat {\n").text ==
          "line 2: profiles and hats cannot be suggested");
    CHECK(suggest(claude, "change_profile -> **,").text ==
          "line 1: change_profile rules cannot be suggested");
    CHECK(suggest(claude, "# only a comment\n\n").text.starts_with("no rules"));
    CHECK(shownCount() == 0);

    // Three rules (more than 1 KB) with a reason.
    const std::string cache = "owner @{HOME}/.cache/" + std::string(900, 'c') + "/** rw,";
    r = suggest(claude, "# from the build\n/etc/foo r,\n\n" + cache + "\ncapability net_raw,\n",
                "cargo needs these");
    REQUIRE(r.status == ClientResult::Status::Ok);
    REQUIRE(r.text.starts_with("pending "));
    const std::string id = r.text.substr(8);
    {
        std::lock_guard lock(m);
        REQUIRE(shown.size() == 1);
        CHECK(std::to_string(shown[0].id) == id);
        CHECK(shown[0].profile == "/opt/bin/claude");
        CHECK(shown[0].file == "/etc/apparmor.d/opt.bin.claude");
        CHECK(shown[0].rules ==
              std::vector<std::string>{"/etc/foo r,", cache, "capability net_raw,"});
        CHECK(shown[0].reason == "cargo needs these");
        // The caller as the kernel sees it.
        CHECK(shown[0].peer.uid == ::getuid());
        CHECK(shown[0].peer.pid == ::getpid());
    }
    CHECK(request(path, "SUGGESTION " + id, 3s).text == "pending");
    r = suggest(claude, "/etc/bar r,\n");
    CHECK(r.status == ClientResult::Status::Refused);
    CHECK(r.text == "you already have a suggestion waiting for the user (suggestion " + id + ")");

    // The user adds two of the three.
    Suggestions::State answer;
    answer.status = Suggestions::Status::Accepted;
    answer.added = 2;
    sug.finish(static_cast<std::uint32_t>(std::stoul(id)), answer);
    r = request(path, "SUGGESTION " + id, 3s);
    CHECK(r.status == ClientResult::Status::Ok);
    CHECK(r.text == "accepted 2 3 not-reloaded");

    // The next one is dismissed.
    r = suggest(claude, "/etc/bar r,\n");
    REQUIRE(r.text.starts_with("pending "));
    const std::string id2 = r.text.substr(8);
    CHECK(id2 != id);
    answer = {};
    answer.status = Suggestions::Status::Dismissed;
    sug.finish(static_cast<std::uint32_t>(std::stoul(id2)), answer);
    r = request(path, "SUGGESTION " + id2, 3s);
    CHECK(r.status == ClientResult::Status::Ok);
    CHECK(r.text == "dismissed");

    // And the one after that cannot be written.
    r = suggest(claude, "/etc/baz r,\n");
    REQUIRE(r.text.starts_with("pending "));
    const std::string id3 = r.text.substr(8);
    answer = {};
    answer.status = Suggestions::Status::Failed;
    answer.error = "Cannot read /etc/apparmor.d/opt.bin.claude";
    sug.finish(static_cast<std::uint32_t>(std::stoul(id3)), answer);
    r = request(path, "SUGGESTION " + id3, 3s);
    CHECK(r.status == ClientResult::Status::Refused);
    CHECK(r.text == "failed Cannot read /etc/apparmor.d/opt.bin.claude");

    CHECK(request(path, "SUGGESTION 999", 3s).text == "no such suggestion");
    CHECK(shownCount() == 3);
}

TEST_CASE("control: without a suggestion store, suggestions are refused", "[control]") {
    Permissions perms(nullptr);
    apparmor::ProfileIndex index;
    Harness h(makeHandler(perms, index));
    const std::string path = "@linuxauditmgr-test-" + std::to_string(::getpid());
    CHECK(request(path, "SUGGEST " + hexEncode("/p") + " " + hexEncode("/a r,"), 3s).text ==
          "suggestions are not available");
    CHECK(request(path, "SUGGESTION 1", 3s).text == "suggestions are not available");
}

#ifdef LINUXAUDITMGR_CTL
namespace {

struct CtlRun {
    int status = -1;
    std::string out; // standard output only
};

// Run linuxauditmgr-ctl against the test service with `args` (shell words).
CtlRun runCtl(const std::string& args) {
    const std::string cmd = std::string("'") + LINUXAUDITMGR_CTL + "' --socket @linuxauditmgr-test-" +
                            std::to_string(::getpid()) + " " + args + " 2>/dev/null";
    CtlRun r;
    FILE* p = ::popen(cmd.c_str(), "r");
    REQUIRE(p);
    char buf[512];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, p)) > 0)
        r.out.append(buf, n);
    const int st = ::pclose(p);
    r.status = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return r;
}

} // namespace

TEST_CASE("control: linuxauditmgr-ctl suggest and suggestion report the user's answer",
          "[control]") {
    // The "user" answers each suggestion after a moment, as its reason says.
    std::vector<std::thread> answers;
    std::mutex m;
    Suggestions* store = nullptr;
    Suggestions sug(
        [&](const Suggestions::Pending& p) {
            std::lock_guard lock(m);
            answers.emplace_back([p, &store] {
                std::this_thread::sleep_for(300ms);
                Suggestions::State s;
                if (p.reason == "accept") {
                    s.status = Suggestions::Status::Accepted;
                    s.added = p.rules.size() - 1;
                    s.reload = Suggestions::Reload::Done;
                } else if (p.reason == "fail") {
                    s.status = Suggestions::Status::Failed;
                    s.error = "Cannot read\n" + p.file;
                } else if (p.reason == "dismiss") {
                    s.status = Suggestions::Status::Dismissed;
                } else {
                    return; // no answer
                }
                store->finish(p.id, s);
            });
        },
        0s);
    store = &sug;
    Permissions perms(nullptr);
    apparmor::ProfileIndex index;
    auto source = [](const std::string& name) -> std::optional<ProfileText> {
        if (name == "/opt/bin/claude")
            return ProfileText{"/etc/apparmor.d/opt.bin.claude", "/opt/bin/claude {\n}\n"};
        return std::nullopt;
    };
    {
        Harness h(makeHandler(perms, index, {}, source, &sug));
        const std::string dir = scratchDir("ctl-suggest");
        writeFile(dir + "/rules", "# for the build\n/etc/foo r,\n\tcapability net_raw,\r\n");
        writeFile(dir + "/bad", "/etc/foo r,\ninclude <abstractions/base>\n");
        const std::string rules = "--rules-file '" + dir + "/rules'";

        CtlRun r = runCtl("suggest /opt/bin/claude " + rules + " --reason accept --wait");
        CHECK(r.out == "accepted 1 2 reloaded\n");
        CHECK(r.status == 0);

        r = runCtl("--json suggest /opt/bin/claude --reason accept --wait < '" + dir + "/rules'");
        CHECK(r.out.starts_with(R"({"command": "suggest", "profile": "/opt/bin/claude", )"
                                R"("status": "ok", "id": )"));
        CHECK(r.out.ends_with(R"(, "state": "accepted", "added": 1, "suggested": 2, )"
                              R"("reload": "reloaded"})"
                              "\n"));
        CHECK(r.status == 0);

        // Without --wait: the id at once, the answer from `suggestion`.
        r = runCtl("suggest /opt/bin/claude " + rules + " --reason dismiss");
        REQUIRE(r.out.starts_with("pending "));
        CHECK(r.status == 6);
        const std::string id = r.out.substr(8, r.out.size() - 9);
        r = runCtl("suggestion " + id + " --wait");
        CHECK(r.out == "dismissed\n");
        CHECK(r.status == 2);
        r = runCtl("--json suggestion " + id);
        CHECK(r.out == R"({"command": "suggestion", "status": "ok", "id": )" + id +
                           R"(, "state": "dismissed"})" + "\n");

        r = runCtl("suggest /opt/bin/claude " + rules + " --reason fail --wait");
        CHECK(r.out == "failed Cannot read /etc/apparmor.d/opt.bin.claude\n");
        CHECK(r.status == 2);

        // Refused before anyone is asked: nothing on standard output.
        r = runCtl("suggest /opt/bin/claude --rules-file '" + dir + "/bad' --wait");
        CHECK(r.out.empty());
        CHECK(r.status == 2);
        r = runCtl("--json suggest /no/such --rules-file '" + dir + "/rules'");
        CHECK(r.out.starts_with(R"({"command": "suggest", "profile": "/no/such", )"
                                R"("status": "refused", "error": "no such profile in )"));
        CHECK(r.status == 2);

        // Giving up waiting leaves it open.
        r = runCtl("suggest /opt/bin/claude " + rules + " --reason later --wait --timeout 1.5");
        CHECK(r.out.starts_with("pending "));
        CHECK(r.status == 4);
        CHECK(runCtl("suggestion 999").status == 2);
    }
    std::lock_guard lock(m);
    for (auto& t : answers)
        t.join();
}
#endif
