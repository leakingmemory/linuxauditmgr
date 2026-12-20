// linuxauditmgr-ctl: talk to a running linuxauditmgr through its control
// socket. For people and for agents: every command has a help page, and
// `help all` prints them all.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <thread>
#include <cstdlib>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "ControlClient.h"
#include "ControlProtocol.h"
#include "ControlWorker.h"

namespace {

// Exit statuses, documented in the help.
constexpr int kOk = 0;
constexpr int kError = 1;
constexpr int kRefused = 2;
constexpr int kNotRunning = 3;
constexpr int kTimeout = 4;
constexpr int kPermissionRequired = 5;
constexpr int kPending = 6;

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
  request profiles
            Ask the user for permission to use `profiles`. The user answers
            in a dialog in linuxauditmgr; --wait waits for the answer.
  profiles  List the AppArmor profiles with messages in the audit log loaded
            in linuxauditmgr, with message counts. Needs permission first.
  request logs <profile>
            Ask the user for permission to read one profile's raw messages.
  logs <profile>
            Print the raw audit records of a profile's messages in the loaded
            log. Needs that profile's permission first.
  request loaded
            Ask the user for permission to use `loaded`.
  loaded    List the AppArmor profiles loaded in the kernel, with their modes
            (enforce, complain, ...). Needs permission first.
  request profile <profile>
            Ask the user for permission to read one profile's source.
  profile <profile>
            Print the profile file that defines a profile (from
            /etc/apparmor.d). Needs that profile's permission first.

Permissions: some commands need the user's approval. Run
`linuxauditmgr-ctl request <what> --wait`, then the command (`request
profiles` for `profiles`; `request logs <profile>` for `logs <profile>`, once
per profile; `request loaded` for `loaded`; `request profile <profile>` for
`profile <profile>`, once per profile). A permission is
for your user *and* your AppArmor label (see `whoami`), and lasts for one use
or until linuxauditmgr exits, as the user chose.

Options:
  --socket PATH     The control socket (default /run/linuxauditmgr/control.sock,
                    or $LINUXAUDITMGR_SOCKET). A path starting with '@' is a
                    socket in the abstract namespace.
  --timeout SECONDS How long to wait for the reply (default 5). With
                    `request --wait`: how long to wait for the user's answer
                    overall (default: no limit).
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
  5  Permission required: run `linuxauditmgr-ctl request <what>` first.
  6  Pending: the user has not answered the permission request yet.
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

constexpr std::string_view kRequest = R"HELP(linuxauditmgr-ctl request: ask the user for a permission

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] request <what> [--wait]

<what> is the permission:
  profiles          use `linuxauditmgr-ctl profiles`
  loaded            use `linuxauditmgr-ctl loaded`
  profile <profile> use `linuxauditmgr-ctl profile <profile>`, for that one
                    profile; it must be defined in a file in /etc/apparmor.d
                    (otherwise the request is refused without asking: exit 2)
  logs <profile>    use `linuxauditmgr-ctl logs <profile>`, for that one
                    profile, which must have messages in the loaded log
                    (otherwise the request is refused without asking: exit 2)

linuxauditmgr shows the user a dialog (and a desktop notification) naming
you by uid, pid and AppArmor label, as the kernel reports them; you cannot add
text to it. The user chooses Deny, Allow once (one use) or Allow until
linuxauditmgr exits. There is no time limit: the user may be away.

Asking again is safe: it reports the state of your request instead of asking
twice. After a denial, requests are answered "denied" for 30 seconds.

  --wait     Wait until the user answers (checks once a second). Without it,
             the command reports the state at once.
  --timeout  With --wait: give up after this many seconds (default: never).

Output:
  text:   granted | pending | denied
  --json: {"command": "request", "permission": "profiles", "status": "ok",
           "state": "granted"}   (state: granted, pending or denied)

Exit status: 0 granted, 2 denied (or too many requests waiting), 6 still
pending (without --wait), 4 gave up waiting (--wait with --timeout), 3 not
running, 1 other errors.

Allow once means one use: one `profiles` call, one `loaded` call, one read of
a profile's logs, or one read of a profile (`logs`, `loaded` and `profile` read
in pages, within 10 minutes).

Examples:
  linuxauditmgr-ctl request profiles --wait && linuxauditmgr-ctl profiles
  linuxauditmgr-ctl request logs /opt/bin/claude --wait
  linuxauditmgr-ctl request profiles --json
)HELP";

constexpr std::string_view kProfiles = R"HELP(linuxauditmgr-ctl profiles: AppArmor profiles with log messages

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] profiles

Lists the AppArmor profiles that have DENIED or ALLOWED messages in the audit
log the user has loaded in linuxauditmgr (whatever log it shows, including
lines added by live follow), with how many messages each has, most first.

Needs permission: run `linuxauditmgr-ctl request profiles --wait` first. A
permission granted "once" is used up by one `profiles`.

Output:
  text:   one line per profile, "<messages> <profile>", e.g.
            12 /opt/bin/claude
             3 /usr/bin/foo
          nothing when no profile has messages. If the list was cut to fit
          one reply, a note on standard error says how many were left out.
  --json: {"command": "profiles", "status": "ok", "total": 2,
           "truncated": false, "profiles": [{"profile": "/opt/bin/claude",
           "messages": 12}, ...]}

Exit status: 0 OK, 5 permission required, 3 not running, 4 no reply in
time, 1 other errors.
)HELP";

constexpr std::string_view kLogs = R"HELP(linuxauditmgr-ctl logs: a profile's raw audit messages

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] logs <profile>

Prints the raw audit records of every DENIED or ALLOWED message of AppArmor
profile <profile> in the log loaded in linuxauditmgr, oldest first: for each
event, all its records (AVC, SYSCALL, PROCTITLE, ...) exactly as in the log,
one per line. At most the newest 20000 events per profile are kept. <profile>
is a name as `profiles` prints it, e.g. /opt/bin/claude.

Needs permission for that profile: `linuxauditmgr-ctl request logs <profile>
--wait` first. A permission granted "once" covers one complete `logs` read.

Output:
  text:   the raw records; events follow each other as in audit.log.
  --json: {"command": "logs", "profile": "<profile>", "status": "ok",
           "total": <events>, "entries": ["<one event's records>", ...]}

Exit status: 0 OK, 5 permission required, 2 refused (e.g. the profile has
no messages in the loaded log), 3 not running, 4 no reply in time, 1 other
errors.

Example:
  linuxauditmgr-ctl request logs /opt/bin/claude --wait &&
    linuxauditmgr-ctl logs /opt/bin/claude
)HELP";

constexpr std::string_view kLoaded = R"HELP(linuxauditmgr-ctl loaded: AppArmor profiles loaded in the kernel

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] loaded

Lists every AppArmor profile currently loaded in the kernel, with its mode
(enforce, complain, kill, unconfined, ...), sorted by name. This is the
kernel's own list (/sys/kernel/security/apparmor/profiles, which only root
can read), not the profile files on disk, and does not depend on the log
loaded in linuxauditmgr.

Needs permission: run `linuxauditmgr-ctl request loaded --wait` first. A
permission granted "once" covers one complete `loaded` call.

Output:
  text:   one line per profile, "<mode> <profile>", e.g.
            enforce  /opt/bin/claude
            complain /usr/bin/foo
  --json: {"command": "loaded", "status": "ok", "total": 2,
           "profiles": [{"profile": "/opt/bin/claude", "mode": "enforce"},
           ...]}

Exit status: 0 OK, 5 permission required, 2 refused (e.g. linuxauditmgr
cannot read the kernel's list), 3 not running, 4 no reply in time, 1 other
errors.

Example:
  linuxauditmgr-ctl request loaded --wait && linuxauditmgr-ctl loaded
)HELP";

constexpr std::string_view kProfile = R"HELP(linuxauditmgr-ctl profile: an AppArmor profile's source

Usage:
  linuxauditmgr-ctl [--socket PATH] [--timeout SECONDS] [--json] profile <profile>

Prints the profile file that defines AppArmor profile <profile>, exactly as
it is on disk: the whole file under /etc/apparmor.d (or the directory
linuxauditmgr was told to use), including any other profiles in that file.
Many profile files are readable by root only; linuxauditmgr reads it for you.
<profile> is a profile name as `loaded` prints it, e.g. /opt/bin/claude; a
child profile or hat is named parent//child. Files the profile includes
(abstractions/, local/, ...) are not printed.

Needs permission for that profile: `linuxauditmgr-ctl request profile
<profile> --wait` first. A permission granted "once" covers one complete read.

Output:
  text:   the file's contents on standard output; its path on standard
          error ("linuxauditmgr-ctl: <profile> is defined in <file>").
  --json: {"command": "profile", "profile": "<profile>", "status": "ok",
           "file": "/etc/apparmor.d/...", "text": "<the file>"}

Exit status: 0 OK, 5 permission required, 2 refused (e.g. no file defines
that profile), 3 not running, 4 no reply in time, 1 other errors.

Example:
  linuxauditmgr-ctl request profile /opt/bin/claude --wait &&
    linuxauditmgr-ctl profile /opt/bin/claude
)HELP";

struct Command {
    std::string_view name;
    std::string_view request; // the line sent to the service
    std::string_view help;
};

constexpr Command kCommands[] = {
    {"ping", "PING", kPing},
    {"whoami", "WHOAMI", kWhoami},
    {"request", "REQUEST", kRequest},
    {"profiles", "PROFILES", kProfiles},
    {"logs", "LOGS", kLogs},
    {"loaded", "LOADED", kLoaded},
    {"profile", "PROFILE", kProfile},
};

// Permissions `request` can ask for: the argument and the request line.
struct Permission {
    std::string_view name;
    std::string_view request;
};
constexpr Permission kPermissions[] = {
    {"profiles", "REQUEST PROFILES"},
    {"logs", "REQUEST LOGS"}, // + the hex-encoded profile
    {"loaded", "REQUEST LOADED"},
    {"profile", "REQUEST PROFILE"}, // + the hex-encoded profile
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

// `logs <profile>`: page through LOGS until the end.
int readLogs(const std::string& socketPath, const std::string& profile, double timeoutSecs,
             bool json) {
    using Status = control::ClientResult::Status;
    const auto timeout = std::chrono::milliseconds(static_cast<long long>(timeoutSecs * 1000));
    const std::string hex = control::hexEncode(profile);
    std::vector<std::string> entries;
    std::size_t total = 0;
    std::size_t start = 0;
    for (;;) {
        const control::ClientResult r = control::request(
            socketPath, "LOGS " + hex + " " + std::to_string(start), timeout);
        if (r.status != Status::Ok) {
            int code = kError;
            const char* status = "error";
            std::string text = r.text;
            switch (r.status) {
            case Status::Refused:
                code = kRefused;
                status = "refused";
                if (r.text == "permission required") {
                    code = kPermissionRequired;
                    status = "permission-required";
                    text = "permission required: run `linuxauditmgr-ctl request logs " + profile +
                           " --wait` first";
                }
                break;
            case Status::NotRunning: code = kNotRunning; status = "not-running"; break;
            case Status::Timeout: code = kTimeout; status = "timeout"; break;
            default: break;
            }
            if (start > 0)
                text += " (after " + std::to_string(entries.size()) + " entries)";
            if (json)
                std::printf("{\"command\": \"logs\", \"profile\": %s, \"status\": %s, "
                            "\"error\": %s}\n",
                            jsonString(profile).c_str(), jsonString(status).c_str(),
                            jsonString(text).c_str());
            else
                std::fprintf(stderr, "linuxauditmgr-ctl: %s%s\n",
                             code == kRefused ? "linuxauditmgr refused the request: " : "",
                             text.c_str());
            return code;
        }
        // "<total> <next> <entry> ..."
        std::vector<std::string_view> parts;
        std::string_view rest = r.text;
        while (!rest.empty()) {
            const auto sp = rest.find(' ');
            parts.push_back(rest.substr(0, sp));
            rest = sp == std::string_view::npos ? std::string_view{} : rest.substr(sp + 1);
        }
        if (parts.size() < 2) {
            std::fprintf(stderr, "linuxauditmgr-ctl: malformed reply from linuxauditmgr\n");
            return kError;
        }
        total = std::strtoul(std::string(parts[0]).c_str(), nullptr, 10);
        const std::size_t next = std::strtoul(std::string(parts[1]).c_str(), nullptr, 10);
        for (std::size_t i = 2; i < parts.size(); ++i) {
            auto e = control::base64Decode(parts[i]);
            if (!e) {
                std::fprintf(stderr, "linuxauditmgr-ctl: malformed entry from linuxauditmgr\n");
                return kError;
            }
            if (json)
                entries.push_back(std::move(*e));
            else
                std::printf("%s\n", e->c_str());
        }
        if (!json)
            entries.resize(entries.size() + (parts.size() - 2));
        // Done at the end, or if the log shrank (cleared or reloaded).
        if (next >= total || next <= start)
            break;
        start = next;
    }
    if (json) {
        std::string out = "{\"command\": \"logs\", \"profile\": " + jsonString(profile) +
                          ", \"status\": \"ok\", \"total\": " + std::to_string(total) +
                          ", \"entries\": [";
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (i)
                out += ", ";
            out += jsonString(entries[i]);
        }
        out += "]}\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
    }
    return kOk;
}

// `profile <profile>`: page through PROFILE until the end of the file.
int readProfile(const std::string& socketPath, const std::string& profile, double timeoutSecs,
                bool json) {
    using Status = control::ClientResult::Status;
    const auto timeout = std::chrono::milliseconds(static_cast<long long>(timeoutSecs * 1000));
    const std::string hex = control::hexEncode(profile);
    std::string file, text;
    std::size_t start = 0;
    for (;;) {
        const control::ClientResult r = control::request(
            socketPath, "PROFILE " + hex + " " + std::to_string(start), timeout);
        if (r.status != Status::Ok) {
            int code = kError;
            const char* status = "error";
            std::string msg = r.text;
            switch (r.status) {
            case Status::Refused:
                code = kRefused;
                status = "refused";
                if (r.text == "permission required") {
                    code = kPermissionRequired;
                    status = "permission-required";
                    msg = "permission required: run `linuxauditmgr-ctl request profile " +
                          profile + " --wait` first";
                }
                break;
            case Status::NotRunning: code = kNotRunning; status = "not-running"; break;
            case Status::Timeout: code = kTimeout; status = "timeout"; break;
            default: break;
            }
            if (json)
                std::printf("{\"command\": \"profile\", \"profile\": %s, \"status\": %s, "
                            "\"error\": %s}\n",
                            jsonString(profile).c_str(), jsonString(status).c_str(),
                            jsonString(msg).c_str());
            else
                std::fprintf(stderr, "linuxauditmgr-ctl: %s%s\n",
                             code == kRefused ? "linuxauditmgr refused the request: " : "",
                             msg.c_str());
            return code;
        }
        // "<size> <next> <file> <chunk>"
        std::istringstream in(r.text);
        std::size_t size = 0, next = 0;
        std::string fileB64, chunkB64;
        in >> size >> next >> fileB64 >> chunkB64;
        const auto f = control::base64Decode(fileB64);
        const auto chunk = control::base64Decode(chunkB64);
        if (!in.eof() || !f || !chunk || next < start) {
            std::fprintf(stderr, "linuxauditmgr-ctl: malformed reply from linuxauditmgr\n");
            return kError;
        }
        file = *f;
        text += *chunk;
        // Done at the end, or if nothing came (the file shrank meanwhile).
        if (next >= size || next == start)
            break;
        start = next;
    }
    if (json) {
        std::string out = "{\"command\": \"profile\", \"profile\": " + jsonString(profile) +
                          ", \"status\": \"ok\", \"file\": " + jsonString(file) +
                          ", \"text\": " + jsonString(text) + "}\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
    } else {
        std::fprintf(stderr, "linuxauditmgr-ctl: %s is defined in %s\n", profile.c_str(),
                     file.c_str());
        std::fwrite(text.data(), 1, text.size(), stdout);
    }
    return kOk;
}

// `loaded`: page through LOADED until the end.
int readLoaded(const std::string& socketPath, double timeoutSecs, bool json) {
    using Status = control::ClientResult::Status;
    const auto timeout = std::chrono::milliseconds(static_cast<long long>(timeoutSecs * 1000));
    std::vector<std::pair<std::string, std::string>> profiles; // (mode, name)
    std::size_t total = 0;
    std::size_t start = 0;
    for (;;) {
        const control::ClientResult r =
            control::request(socketPath, "LOADED " + std::to_string(start), timeout);
        if (r.status != Status::Ok) {
            int code = kError;
            const char* status = "error";
            std::string text = r.text;
            switch (r.status) {
            case Status::Refused:
                code = kRefused;
                status = "refused";
                if (r.text == "permission required") {
                    code = kPermissionRequired;
                    status = "permission-required";
                    text = "permission required: run `linuxauditmgr-ctl request loaded --wait` "
                           "first";
                }
                break;
            case Status::NotRunning: code = kNotRunning; status = "not-running"; break;
            case Status::Timeout: code = kTimeout; status = "timeout"; break;
            default: break;
            }
            if (start > 0)
                text += " (after " + std::to_string(profiles.size()) + " profiles)";
            if (json)
                std::printf("{\"command\": \"loaded\", \"status\": %s, \"error\": %s}\n",
                            jsonString(status).c_str(), jsonString(text).c_str());
            else
                std::fprintf(stderr, "linuxauditmgr-ctl: %s%s\n",
                             code == kRefused ? "linuxauditmgr refused the request: " : "",
                             text.c_str());
            return code;
        }
        // "<total> <next>|<mode> <name>|..."
        std::string_view rest = r.text;
        const auto bar = rest.find('|');
        const std::string head(rest.substr(0, bar));
        rest = bar == std::string_view::npos ? std::string_view{} : rest.substr(bar + 1);
        char* end = nullptr;
        total = std::strtoul(head.c_str(), &end, 10);
        const std::size_t next = std::strtoul(end, &end, 10);
        if (*end != '\0') {
            std::fprintf(stderr, "linuxauditmgr-ctl: malformed reply from linuxauditmgr\n");
            return kError;
        }
        while (!rest.empty()) {
            const auto cut = rest.find('|');
            const std::string_view entry = rest.substr(0, cut);
            const auto space = entry.find(' ');
            if (space != std::string_view::npos)
                profiles.emplace_back(std::string(entry.substr(0, space)),
                                      std::string(entry.substr(space + 1)));
            rest = cut == std::string_view::npos ? std::string_view{} : rest.substr(cut + 1);
        }
        // Done at the end, or if the list shrank meanwhile.
        if (next >= total || next <= start)
            break;
        start = next;
    }
    if (json) {
        std::string out = "{\"command\": \"loaded\", \"status\": \"ok\", \"total\": " +
                          std::to_string(total) + ", \"profiles\": [";
        for (std::size_t i = 0; i < profiles.size(); ++i) {
            if (i)
                out += ", ";
            out += "{\"profile\": " + jsonString(profiles[i].second) +
                   ", \"mode\": " + jsonString(profiles[i].first) + "}";
        }
        out += "]}\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
        return kOk;
    }
    std::size_t width = 1;
    for (const auto& [mode, _] : profiles)
        width = std::max(width, mode.size());
    for (const auto& [mode, name] : profiles)
        std::printf("%-*s %s\n", static_cast<int>(width), mode.c_str(), name.c_str());
    return kOk;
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
    bool wait = false;
    bool timeoutSet = false;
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
        } else if (a == "--wait") {
            wait = true;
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
            timeoutSet = true;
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
    // `request` takes the permission's name; nothing else takes arguments.
    std::string requestLine(cmd->request);
    std::string_view permission;
    std::string profile; // request logs <profile>, logs <profile>
    auto takeProfile = [&](std::size_t at) -> std::string {
        if (words.size() <= at)
            return "needs the profile name (as `profiles` prints it)";
        profile = std::string(words[at]);
        if (profile.size() > control::kMaxArg)
            return "the profile name is longer than 255 bytes";
        for (char c : profile)
            if (c < 0x20 || c > 0x7e)
                return "the profile name must be printable ASCII";
        if (words.size() > at + 1)
            return "unexpected argument \"" + std::string(words[at + 1]) + "\"";
        return {};
    };
    if (cmd->name == "request") {
        if (words.size() < 2)
            return usage("request needs the permission to ask for (profiles, logs <profile>, loaded, "
                         "profile <profile>)",
                         cmd->name);
        for (const auto& p : kPermissions)
            if (p.name == words[1]) {
                permission = p.name;
                requestLine = std::string(p.request);
            }
        if (permission.empty())
            return usage("there is no permission \"" + std::string(words[1]) +
                             "\"; the permissions are: profiles, logs <profile>, loaded, "
                             "profile <profile>",
                         cmd->name);
        if (permission == "logs" || permission == "profile") {
            if (auto err = takeProfile(2); !err.empty())
                return usage("request " + std::string(permission) + " " + err, cmd->name);
            requestLine += " " + control::hexEncode(profile);
        } else if (words.size() > 2) {
            return usage("unexpected argument \"" + std::string(words[2]) + "\"", cmd->name);
        }
    } else if (cmd->name == "logs") {
        if (auto err = takeProfile(1); !err.empty())
            return usage("logs " + err, cmd->name);
        if (wait)
            return usage("--wait is only for `request`", cmd->name);
        return readLogs(socketPath, profile, timeoutSecs, json);
    } else if (cmd->name == "profile") {
        if (auto err = takeProfile(1); !err.empty())
            return usage("profile " + err, cmd->name);
        if (wait)
            return usage("--wait is only for `request`", cmd->name);
        return readProfile(socketPath, profile, timeoutSecs, json);
    } else if (cmd->name == "loaded") {
        if (words.size() > 1)
            return usage("unexpected argument \"" + std::string(words[1]) + "\"", cmd->name);
        if (wait)
            return usage("--wait is only for `request`", cmd->name);
        return readLoaded(socketPath, timeoutSecs, json);
    } else {
        if (words.size() > 1)
            return usage("unexpected argument \"" + std::string(words[1]) + "\"", cmd->name);
        if (wait)
            return usage("--wait is only for `request`", cmd->name);
    }

    using Status = control::ClientResult::Status;
    using Clock = std::chrono::steady_clock;
    const auto timeout = std::chrono::milliseconds(static_cast<long long>(timeoutSecs * 1000));
    // One reply waits at most 5 s; with `request --wait`, --timeout bounds
    // the whole wait instead.
    const bool waiting = wait && cmd->name == "request";
    const auto perReply = waiting ? std::chrono::milliseconds(5000) : timeout;
    const auto deadline = Clock::now() + timeout;
    control::ClientResult r = control::request(socketPath, requestLine, perReply);
    bool told = false;
    while (waiting && r.status == Status::Ok && r.text == "pending") {
        if (timeoutSet && Clock::now() >= deadline) {
            r = {Status::Timeout, "the user has not answered the permission request yet"};
            break;
        }
        if (!told && !json) {
            std::fprintf(stderr, "linuxauditmgr-ctl: waiting for the user to answer the "
                                 "permission request in linuxauditmgr...\n");
            told = true;
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
        r = control::request(socketPath, requestLine, perReply);
    }

    const char* status = "error";
    int code = kError;
    switch (r.status) {
    case Status::Ok: status = "ok"; code = kOk; break;
    case Status::Refused: status = "refused"; code = kRefused; break;
    case Status::NotRunning: status = "not-running"; code = kNotRunning; break;
    case Status::Timeout: status = "timeout"; code = kTimeout; break;
    case Status::Failed: break;
    }
    if (r.status == Status::Refused && r.text == "permission required") {
        status = "permission-required";
        code = kPermissionRequired;
        r.text = "permission required: run `linuxauditmgr-ctl request " +
                 std::string(cmd->name) + " --wait` first";
    }
    // request: "denied" is an answer, not an error.
    std::string state;
    if (cmd->name == "request") {
        if (r.status == Status::Ok)
            state = r.text; // granted or pending
        else if (r.status == Status::Refused && r.text == "denied")
            state = "denied";
        if (state == "pending")
            code = kPending;
    }

    // profiles: "<total>|<messages> <profile>|..."
    std::vector<std::pair<std::string, std::string>> profiles; // (messages, name)
    std::size_t total = 0;
    if (cmd->name == "profiles" && r.status == Status::Ok) {
        std::string_view rest = r.text;
        const auto bar = rest.find('|');
        total = std::strtoul(std::string(rest.substr(0, bar)).c_str(), nullptr, 10);
        rest = bar == std::string_view::npos ? std::string_view{} : rest.substr(bar + 1);
        while (!rest.empty()) {
            const auto next = rest.find('|');
            const std::string_view entry = rest.substr(0, next);
            const auto space = entry.find(' ');
            if (space != std::string_view::npos)
                profiles.emplace_back(std::string(entry.substr(0, space)),
                                      std::string(entry.substr(space + 1)));
            rest = next == std::string_view::npos ? std::string_view{} : rest.substr(next + 1);
        }
    }

    if (json) {
        std::string out = "{\"command\": " + jsonString(cmd->name);
        if (!permission.empty())
            out += ", \"permission\": " + jsonString(permission);
        out += ", \"status\": " + jsonString(status);
        if (!state.empty())
            out += ", \"state\": " + jsonString(state);
        if (cmd->name == "profiles" && r.status == Status::Ok) {
            out += ", \"total\": " + std::to_string(total);
            out += std::string(", \"truncated\": ") + (profiles.size() < total ? "true" : "false");
            out += ", \"profiles\": [";
            for (std::size_t i = 0; i < profiles.size(); ++i) {
                if (i)
                    out += ", ";
                out += "{\"profile\": " + jsonString(profiles[i].second) +
                       ", \"messages\": " + profiles[i].first + "}";
            }
            out += "]";
        } else if (r.status == Status::Ok) {
            if (cmd->name == "whoami")
                out += whoamiFields(r.text);
            out += ", \"reply\": " + jsonString(r.text);
        } else if (state.empty()) {
            out += ", \"error\": " + jsonString(r.text);
        }
        out += "}\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
        return code;
    }
    if (!state.empty()) {
        std::printf("%s\n", state.c_str());
        return code;
    }
    if (r.status != Status::Ok) {
        std::fprintf(stderr, "linuxauditmgr-ctl: %s%s\n",
                     r.status == Status::Refused && code == kRefused
                         ? "linuxauditmgr refused the request: "
                         : "",
                     r.text.c_str());
        return code;
    }
    if (cmd->name == "ping") {
        std::printf("linuxauditmgr is running: %s\n", r.text.c_str());
    } else if (cmd->name == "profiles") {
        std::size_t width = 1;
        for (const auto& [n, _] : profiles)
            width = std::max(width, n.size());
        for (const auto& [n, name] : profiles)
            std::printf("%*s %s\n", static_cast<int>(width), n.c_str(), name.c_str());
        if (profiles.size() < total)
            std::fprintf(stderr, "linuxauditmgr-ctl: %zu more profiles did not fit in the reply\n",
                         total - profiles.size());
    } else {
        std::printf("%s\n", r.text.c_str());
    }
    return kOk;
}
