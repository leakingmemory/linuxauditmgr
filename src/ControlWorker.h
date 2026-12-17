#pragma once

// The control socket's unprivileged worker.
//
// When linuxauditmgr runs as root (and not from a snap), startControl() is
// called first thing in main(), before wxWidgets or any other thread starts.
// It creates the socket, then forks a worker that
//   - keeps only the listening socket and its end of an internal socketpair,
//   - chroots into an empty directory, switches to the unprivileged "nobody"
//     user, drops every capability (bounding and ambient sets included), sets
//     no_new_privs, and installs a seccomp filter allowing only the system
//     calls its event loop needs,
//   - accepts client connections, parses their requests, and forwards only
//     re-encoded, validated records to the privileged process.
// The privileged process keeps the other end of the socketpair (see
// ControlServer) and never touches client data.

#include <chrono>
#include <optional>
#include <string>

#include <sys/types.h>

namespace control {

inline constexpr const char* kRunDir = "/run/linuxauditmgr";
inline constexpr const char* kSocketPath = "/run/linuxauditmgr/control.sock";
inline constexpr const char* kEmptyDir = "/run/linuxauditmgr/empty";

// What the privileged process keeps after startControl().
struct ControlHandle {
    int channel = -1;     // its end of the internal socketpair
    pid_t worker = -1;    // the worker's pid
    std::string socketPath;
};

// Create the socket and fork the worker. Returns nothing (and sets `note`)
// when there is no control socket: not running as root, running from a snap,
// another instance already listening, or a setup step failed.
std::optional<ControlHandle> startControl(std::string& note);

struct WorkerOptions {
    int maxClients = 16;
    std::chrono::seconds idleTimeout{30};
    // Largest reply backlog per client before it is disconnected.
    std::size_t maxPendingOutput = 64 * 1024;
};

// The worker's event loop: serve clients on `listenFd`, forward requests to
// and replies from `channelFd`. Returns when the channel closes (the
// privileged process went away) or fails. Does not drop privileges itself, so
// tests can run it unprivileged.
int runWorker(int listenFd, int channelFd, const WorkerOptions& options = {});

// Install the worker's seccomp allowlist (needs no_new_privs or
// CAP_SYS_ADMIN). Other system calls kill the process; with `trap`, they
// raise SIGSYS instead, so tests can report which call was refused.
std::optional<std::string> installSyscallFilter(bool trap = false);

// Drop to an unprivileged, sandboxed process (see the header comment). Every
// step must succeed: on failure it returns an error and the caller must exit
// rather than serve clients with privileges left.
std::optional<std::string> dropPrivileges(uid_t uid, gid_t gid, const char* emptyDir);

} // namespace control
