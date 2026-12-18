// linuxauditmgr-ctl: talk to a running linuxauditmgr through its control
// socket. For people and for agents: every command has a help page, and
// `help all` prints them all.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "ControlClient.h"
#include "ControlWorker.h"

namespace {

// Exit statuses, documented in the help.
constexpr int kOk = 0;
constexpr int kError = 1;
constexpr int kRefused = 2;
constexpr int kNotRunning = 3;
constexpr int kTimeout = 4;

constexpr std::string_view kOverview = R"HELP(linuxauditmgr-ctl: talk to a running linuxauditmgr

linuxauditmgr, when it runs as root (and not from a snap), listens on a UNIX
socket for commands. Any local user may connect. A small, unprivileged,
sandboxed worker process checks each request before anything reaches the
privileged program. This tool sends one command and prints the reply.

Usage:
  linuxauditmgr-ctl [options] <command>
  linuxauditmgr-ctl help [<command> | all]
  linuxauditmgr-ctl <command> --help

Commands:
  ping      Check that linuxauditmgr is running and answering; prints its
            version.
  whoami    Print how linuxauditmgr sees you: your uid, gid, pid and AppArmor
            label (profile), as the kernel reports them for the connection.

Options:
  --socket PATH     The control socket (default /run/linuxauditmgr/control.sock,
                    or $LINUXAUDITMGR_SOCKET). A path starting with '@' is a
                    socket in the abstract namespace.
  --timeout SECONDS How long to wait for the reply (default 5).
  --json            Print the result as one JSON object instead of text.
  -h, --help        Help for the tool, or for a command after its name.
  -V, --version     Print this tool's version.

Exit status:
  0  OK: the command succeeded.
  1  Error: bad usage, no permission on the socket, I/O errors, a malformed
     reply.
  2  Refused: linuxauditmgr answered, but refused the request (ERR ...).
  3  Not running: no linuxauditmgr serves the socket. It only opens the socket
     when running as root, not from a snap.
  4  Timeout: no reply in time.
Errors and refusals are explained on standard error.

Run `linuxauditmgr-ctl help <command>` for a command's details, or
`linuxauditmgr-ctl help all` for everything at once.
)HELP";

constexpr std::string_view kPing = R"HELP(linuxauditmgr-ctl ping: is linuxauditmgr running?

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] ping

Sends PING through the control socket. The privileged linuxauditmgr process
answers it itself, so a reply shows the whole path works: socket, sandboxed
worker and main program.

Output:
  text:   linuxauditmgr is running: <reply>   e.g. "pong linuxauditmgr 0.1.0"
  --json: {"command": "ping", "status": "ok", "reply": "pong linuxauditmgr 0.1.0"}

Exit status: 0 running and answering, 3 not running, 4 no reply in time,
1 other errors (see `linuxauditmgr-ctl --help`).

Examples:
  linuxauditmgr-ctl ping
  linuxauditmgr-ctl ping --json --timeout 2
)HELP";

constexpr std::string_view kWhoami = R"HELP(linuxauditmgr-ctl whoami: how linuxauditmgr sees you

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] whoami

linuxauditmgr's worker identifies each connection from what the kernel
reports: SO_PEERCRED (uid, gid, pid) and SO_PEERSEC (the LSM label, here the
AppArmor profile the connecting process runs under, e.g. "unconfined" or
"/usr/bin/foo (enforce)"; "none" when there is no label). Later commands will
use this to scope what you may see, e.g. denials for your own profile.

Output:
  text:   uid=<n> gid=<n> pid=<n> label=<label>
  --json: {"command": "whoami", "status": "ok", "uid": <n>, "gid": <n>,
           "pid": <n>, "label": "<label>", "reply": "<the raw reply>"}

The label is the one your process had when it connected.

Exit status: as for every command (see `linuxauditmgr-ctl --help`).

Example:
  linuxauditmgr-ctl whoami --json
)HELP";

struct Command {
    std::string_view name;
    std::string_view request; // the line sent to the service
    std::string_view help;
};

constexpr Command kCommands[] = {
    {"ping", "PING", kPing},
    {"whoami", "WHOAMI", kWhoami},
};

const Command* find(std::string_view name) {
    for (const auto& c : kCommands)
        if (c.name == name)
            return &c;
    return nullptr;
}

std::string commandList() {
    std::string s;
    for (const auto& c : kCommands) {
        if (!s.empty())
            s += ", ";
        s += c.name;
    }
    return s;
}

std::string jsonString(std::string_view s) {
    std::string out = "\"";
    for (char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof buf, "\\u%04x", c);
                out += buf;
            } else {
                out += c;
            }
        }
    }
    return out + "\"";
}

// "uid=1000 gid=1000 pid=42 label=/usr/bin/x (enforce)" -> JSON fields.
std::string whoamiFields(std::string_view reply) {
    std::string out;
    auto field = [&](std::string_view key, bool number) {
        const auto at = reply.find(std::string(key) + "=");
        if (at == std::string_view::npos)
            return;
        auto value = reply.substr(at + key.size() + 1);
        // label= is last and may contain spaces; the others end at a space.
        if (key != "label")
            value = value.substr(0, value.find(' '));
        out += ", " + jsonString(key) + ": ";
        out += number ? std::string(value) : jsonString(value);
    };
    field("uid", true);
    field("gid", true);
    field("pid", true);
    field("label", false);
    return out;
}

int usage(const std::string& msg, std::string_view page) {
    std::fprintf(stderr, "linuxauditmgr-ctl: %s (see linuxauditmgr-ctl %s--help)\n",
                 msg.c_str(), page.empty() ? "" : (std::string(page) + " ").c_str());
    return kError;
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string_view> args(argv + 1, argv + argc);
    std::string socketPath = control::kSocketPath;
    if (const char* env = std::getenv("LINUXAUDITMGR_SOCKET"); env && *env)
        socketPath = env;
    double timeoutSecs = 5;
    bool json = false;
    bool help = false;
    std::vector<std::string_view> words;

    // The command, if any, so usage errors can point at its help page.
    std::string_view page;
    for (auto a : args)
        if (find(a)) {
            page = a;
            break;
        }

    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto a = args[i];
        auto value = [&](std::string_view name) -> const std::string_view* {
            if (i + 1 >= args.size())
                return nullptr;
            (void)name;
            return &args[++i];
        };
        if (a == "-h" || a == "--help") {
            help = true;
        } else if (a == "-V" || a == "--version") {
            std::printf("linuxauditmgr-ctl %s\n", LINUXAUDITMGR_VERSION);
            return kOk;
        } else if (a == "--json") {
            json = true;
        } else if (a == "--socket") {
            const auto* v = value(a);
            if (!v || v->empty())
                return usage("--socket needs a path", page);
            socketPath = std::string(*v);
        } else if (a == "--timeout") {
            const auto* v = value(a);
            if (!v)
                return usage("--timeout needs a number of seconds", page);
            char* end = nullptr;
            const std::string s(*v);
            timeoutSecs = std::strtod(s.c_str(), &end);
            if (end == s.c_str() || *end != '\0' || !(timeoutSecs > 0) || timeoutSecs > 3600)
                return usage("--timeout is a number of seconds (more than 0, at most 3600), "
                             "not \"" + s + "\"",
                             page);
        } else if (a.starts_with("-")) {
            return usage("unknown option " + std::string(a), page);
        } else {
            words.push_back(a);
        }
    }

    // Help: none of the arguments, "help [topic]", or --help.
    if (words.empty() || words[0] == "help" || help) {
        std::string_view topic;
        if (!words.empty())
            topic = words[0] == "help" ? (words.size() > 1 ? words[1] : "") : words[0];
        if (topic.empty()) {
            std::fwrite(kOverview.data(), 1, kOverview.size(), stdout);
        } else if (topic == "all") {
            std::fwrite(kOverview.data(), 1, kOverview.size(), stdout);
            for (const auto& c : kCommands) {
                std::printf("\n========================================================================\n\n");
                std::fwrite(c.help.data(), 1, c.help.size(), stdout);
            }
        } else if (const Command* c = find(topic)) {
            std::fwrite(c->help.data(), 1, c->help.size(), stdout);
        } else {
            std::fprintf(stderr,
                         "linuxauditmgr-ctl: no command \"%s\"; the commands are %s (or \"all\")\n",
                         std::string(topic).c_str(), commandList().c_str());
            return kError;
        }
        return kOk;
    }

    const Command* cmd = find(words[0]);
    if (!cmd) {
        std::fprintf(stderr,
                     "linuxauditmgr-ctl: unknown command \"%s\"; the commands are %s "
                     "(see linuxauditmgr-ctl --help)\n",
                     std::string(words[0]).c_str(), commandList().c_str());
        return kError;
    }
    if (words.size() > 1)
        return usage("unexpected argument \"" + std::string(words[1]) + "\"", cmd->name);

    const auto timeout = std::chrono::milliseconds(static_cast<long long>(timeoutSecs * 1000));
    const control::ClientResult r = control::request(socketPath, cmd->request, timeout);

    using Status = control::ClientResult::Status;
    const char* status = "error";
    int code = kError;
    switch (r.status) {
    case Status::Ok: status = "ok"; code = kOk; break;
    case Status::Refused: status = "refused"; code = kRefused; break;
    case Status::NotRunning: status = "not-running"; code = kNotRunning; break;
    case Status::Timeout: status = "timeout"; code = kTimeout; break;
    case Status::Failed: break;
    }

    if (json) {
        std::string out = "{\"command\": " + jsonString(cmd->name) +
                          ", \"status\": " + jsonString(status);
        if (r.status == Status::Ok) {
            if (cmd->name == "whoami")
                out += whoamiFields(r.text);
            out += ", \"reply\": " + jsonString(r.text);
        } else {
            out += ", \"error\": " + jsonString(r.text);
        }
        out += "}\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
        return code;
    }
    if (r.status != Status::Ok) {
        std::fprintf(stderr, "linuxauditmgr-ctl: %s%s\n",
                     r.status == Status::Refused ? "linuxauditmgr refused the request: " : "",
                     r.text.c_str());
        return code;
    }
    if (cmd->name == "ping")
        std::printf("linuxauditmgr is running: %s\n", r.text.c_str());
    else
        std::printf("%s\n", r.text.c_str());
    return kOk;
}
