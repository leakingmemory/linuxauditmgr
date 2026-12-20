#include "ControlWorker.h"
#include "ControlProtocol.h"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

namespace control {

namespace {

std::string errnoText(const char* what) {
    return std::string(what) + ": " + std::strerror(errno);
}

// --- Setup (privileged, before the fork) -----------------------------------

// A directory that must be owned by root and not writable by anyone else.
std::optional<std::string> ensureRootDir(const char* path, mode_t mode) {
    if (::mkdir(path, mode) != 0 && errno != EEXIST)
        return errnoText(path);
    struct stat st{};
    if (::lstat(path, &st) != 0)
        return errnoText(path);
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
        return std::string(path) + " is not a root-owned directory writable only by root";
    if ((st.st_mode & 07777) != mode && ::chmod(path, mode) != 0)
        return errnoText(path);
    return std::nullopt;
}

// Is something already serving on the socket?
bool socketInUse(const char* path) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path, sizeof addr.sun_path - 1);
    const bool used = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0;
    ::close(fd);
    return used;
}

// Close every descriptor except the ones in `keep` (and stderr, for
// diagnostics).
void closeOtherFds(std::initializer_list<int> keep) {
    rlimit rl{};
    int max = 1024;
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
        max = static_cast<int>(std::min<rlim_t>(rl.rlim_cur, 65536));
    for (int fd = 0; fd < max; ++fd) {
        if (fd == STDERR_FILENO || std::find(keep.begin(), keep.end(), fd) != keep.end())
            continue;
        ::close(fd);
    }
}

// --- Seccomp ----------------------------------------------------------------

#if defined(__x86_64__)
#define LAM_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define LAM_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

} // namespace

std::optional<std::string> installSyscallFilter(bool trap) {
#ifndef LAM_AUDIT_ARCH
    return std::string("no seccomp filter for this architecture");
#else
    // The system calls the event loop (and the C library under it) uses.
    const int allowed[] = {
        SYS_read, SYS_write, SYS_close, SYS_ppoll, SYS_accept4, SYS_getsockopt,
        SYS_recvfrom, SYS_sendto, SYS_recvmsg, SYS_sendmsg, SYS_fcntl,
        SYS_clock_gettime, SYS_brk, SYS_mmap, SYS_munmap, SYS_mremap,
        SYS_madvise, SYS_futex, SYS_rt_sigreturn, SYS_rt_sigprocmask,
        SYS_getppid, SYS_exit, SYS_exit_group,
#ifdef SYS_poll
        SYS_poll,
#endif
#ifdef SYS_accept
        SYS_accept,
#endif
    };
    std::vector<sock_filter> f;
    // Kill anything from another architecture's system call table.
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LAM_AUDIT_ARCH, 1, 0));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
#if defined(__x86_64__)
    // x32 system calls share the arch value; refuse them.
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1));
    f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
#endif
    for (int nr : allowed) {
        f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<__u32>(nr), 0, 1));
        f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    // Everything else ends the worker (and shows up in the audit log); tests
    // trap instead, to learn which call it was.
    f.push_back(BPF_STMT(BPF_RET | BPF_K, trap ? SECCOMP_RET_TRAP : SECCOMP_RET_KILL_PROCESS));
    sock_fprog prog{static_cast<unsigned short>(f.size()), f.data()};
    if (::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0)
        return errnoText("seccomp");
    return std::nullopt;
#endif
}

namespace {

// --- Event loop ---------------------------------------------------------------

struct Client {
    int fd = -1;
    Peer peer;
    std::string in;
    std::string out;
    std::chrono::steady_clock::time_point active;
    bool closeAfterWrite = false;
};

// Say why the worker stops (stderr is inherited from linuxauditmgr). Only
// write(2): it runs under the seccomp filter.
void logExit(const char* why, int err) {
    std::string msg = "linuxauditmgr control worker: ";
    msg += why;
    if (err != 0) {
        msg += ": ";
        msg += std::strerror(err);
    }
    msg += "\n";
    (void)!::write(STDERR_FILENO, msg.data(), msg.size());
}

Peer peerOf(int fd) {
    Peer p;
    ucred cred{};
    socklen_t len = sizeof cred;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0) {
        p.uid = cred.uid;
        p.gid = cred.gid;
        p.pid = cred.pid;
    }
    char label[kLabelSize] = {};
    len = sizeof label - 1;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &len) == 0) {
        std::string_view l(label, std::min<std::size_t>(len, sizeof label - 1));
        while (!l.empty() && (l.back() == '\0' || l.back() == '\n'))
            l.remove_suffix(1);
        p.label = sanitize(l, kLabelSize - 1);
    }
    return p;
}

std::string whoami(const Peer& p) {
    return "uid=" + std::to_string(p.uid) + " gid=" + std::to_string(p.gid) +
           " pid=" + std::to_string(p.pid) +
           " label=" + (p.label.empty() ? std::string("none") : p.label);
}

} // namespace

int runWorker(int listenFd, int channelFd, const WorkerOptions& options) {
    std::map<std::uint32_t, Client> clients;
    std::uint32_t nextId = 1;
    const auto setNonblock = [](int fd) {
        const int fl = ::fcntl(fd, F_GETFL);
        ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    };
    setNonblock(listenFd);

    for (;;) {
        std::vector<pollfd> fds;
        std::vector<std::uint32_t> ids;
        fds.push_back({channelFd, POLLIN, 0});
        const bool acceptMore = static_cast<int>(clients.size()) < options.maxClients;
        fds.push_back({listenFd, static_cast<short>(acceptMore ? POLLIN : 0), 0});
        for (auto& [id, c] : clients) {
            short ev = c.closeAfterWrite ? 0 : POLLIN;
            if (!c.out.empty())
                ev |= POLLOUT;
            fds.push_back({c.fd, ev, 0});
            ids.push_back(id);
        }
        const int n = ::poll(fds.data(), fds.size(), 1000);
        if (n < 0 && errno != EINTR) {
            logExit("poll failed", errno);
            return 1;
        }
        const auto now = std::chrono::steady_clock::now();
        std::vector<std::uint32_t> drop;

        // Replies from the privileged process.
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ResponseRecord rec;
            const ssize_t got = ::recv(channelFd, &rec, sizeof rec, 0);
            if (got < 0) {
                logExit("reading the internal channel failed", errno);
                return 1;
            }
            if (got == 0) {
                logExit("the main process closed the internal channel; stopping", 0);
                return 0;
            }
            if (auto r = decodeResponse(&rec, static_cast<std::size_t>(got))) {
                auto it = clients.find(r->clientId);
                if (it != clients.end())
                    it->second.out += replyLine(r->ok, r->text);
            }
        }

        // New clients.
        if (fds[1].revents & POLLIN) {
            const int cfd = ::accept4(listenFd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) {
                Client c;
                c.fd = cfd;
                c.peer = peerOf(cfd);
                c.active = now;
                clients.emplace(nextId++, std::move(c));
                if (nextId == 0)
                    nextId = 1;
            }
        }

        for (std::size_t i = 0; i < ids.size(); ++i) {
            const auto id = ids[i];
            Client& c = clients.at(id);
            const short re = fds[i + 2].revents;
            if (re & (POLLERR | POLLNVAL)) {
                drop.push_back(id);
                continue;
            }
            if (re & POLLIN) {
                char buf[4096];
                const ssize_t got = ::read(c.fd, buf, sizeof buf);
                if (got <= 0) {
                    drop.push_back(id);
                    continue;
                }
                c.active = now;
                c.in.append(buf, static_cast<std::size_t>(got));
                std::size_t nl;
                while (!c.closeAfterWrite && (nl = c.in.find('\n')) != std::string::npos) {
                    const std::string line = c.in.substr(0, nl);
                    c.in.erase(0, nl + 1);
                    const ParsedLine p = parseLine(line);
                    if (!p.command) {
                        c.out += replyLine(false, p.error);
                        if (p.error == "line too long")
                            c.closeAfterWrite = true;
                    } else if (!forwarded(*p.command)) {
                        c.out += replyLine(true, whoami(c.peer));
                    } else {
                        const RequestRecord rec = encodeRequest(
                            Request{id, *p.command, c.peer, p.arg, p.start, p.text, p.reason});
                        if (::send(channelFd, &rec, sizeof rec, MSG_NOSIGNAL) != sizeof rec)
                            c.out += replyLine(false, "the service is unavailable");
                    }
                }
                // What is left is the start of the next line; SUGGEST may be
                // longer than the others.
                if (c.in.size() > maxLineFor(c.in)) {
                    c.out += replyLine(false, "line too long");
                    c.in.clear();
                    c.closeAfterWrite = true;
                }
            }
            if ((re & POLLOUT) && !c.out.empty()) {
                const ssize_t put = ::send(c.fd, c.out.data(), c.out.size(), MSG_NOSIGNAL);
                if (put < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    drop.push_back(id);
                    continue;
                }
                if (put > 0)
                    c.out.erase(0, static_cast<std::size_t>(put));
            }
            if (c.out.size() > options.maxPendingOutput ||
                (c.closeAfterWrite && c.out.empty()) ||
                now - c.active > options.idleTimeout)
                drop.push_back(id);
        }
        for (auto id : drop) {
            auto it = clients.find(id);
            if (it != clients.end()) {
                ::close(it->second.fd);
                clients.erase(it);
            }
        }
    }
}

std::optional<std::string> dropPrivileges(uid_t uid, gid_t gid, const char* emptyDir) {
    if (uid == 0 || gid == 0)
        return std::string("refusing to run the worker as root");
    // Nothing to see: an empty, root-owned, read-only directory as "/".
    if (::chroot(emptyDir) != 0 || ::chdir("/") != 0)
        return errnoText("chroot");
    // Capabilities: the bounding set (needs CAP_SETPCAP, so before setuid),
    // then the ambient set; changing to a non-root uid clears the rest.
    for (int cap = 0; cap <= 63; ++cap) {
        if (::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && errno != EINVAL)
            return errnoText("dropping the capability bounding set");
    }
    if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
        return errnoText("clearing ambient capabilities");
    if (::setgroups(0, nullptr) != 0)
        return errnoText("setgroups");
    if (::setresgid(gid, gid, gid) != 0)
        return errnoText("setresgid");
    if (::setresuid(uid, uid, uid) != 0)
        return errnoText("setresuid");
    // The uid change cleared the parent-death signal; set it again so the
    // worker never outlives the privileged process.
    if (::prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0)
        return errnoText("parent-death signal");
    // The uid change clears the effective and permitted sets but leaves the
    // inheritable set as it was (sudo, for one, starts us with some bits in
    // it). Clear all three explicitly; lowering needs no privilege.
    __user_cap_header_struct hdr{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct cleared[2] = {};
    if (::syscall(SYS_capset, &hdr, cleared) != 0)
        return errnoText("clearing the capability sets");
    // Verify: no way back to root, and no capabilities left.
    if (::setuid(0) == 0 || ::geteuid() == 0 || ::getegid() == 0)
        return std::string("still able to become root");
    hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2] = {};
    if (::syscall(SYS_capget, &hdr, data) != 0)
        return errnoText("capget");
    const auto bits = [&](__u32 __user_cap_data_struct::*field) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "%08x%08x", data[1].*field, data[0].*field);
        return std::string(buf);
    };
    for (auto& d : data)
        if (d.effective || d.permitted || d.inheritable)
            return "capabilities left after dropping privileges (effective " +
                   bits(&__user_cap_data_struct::effective) + ", permitted " +
                   bits(&__user_cap_data_struct::permitted) + ", inheritable " +
                   bits(&__user_cap_data_struct::inheritable) + ")";
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return errnoText("no_new_privs");
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return errnoText("dumpable");
    const rlimit none{0, 0};
    const rlimit few{64, 64};
    if (::setrlimit(RLIMIT_NPROC, &none) != 0 || ::setrlimit(RLIMIT_FSIZE, &none) != 0 ||
        ::setrlimit(RLIMIT_CORE, &none) != 0 || ::setrlimit(RLIMIT_NOFILE, &few) != 0)
        return errnoText("setrlimit");
    return installSyscallFilter(false);
}

std::optional<ControlHandle> startControl(std::string& note) {
    if (std::getenv("SNAP")) {
        note = "running from a snap: no control socket";
        return std::nullopt;
    }
    if (::geteuid() != 0)
        return std::nullopt;
    const passwd* nobody = ::getpwnam("nobody");
    if (!nobody || nobody->pw_uid == 0) {
        note = "no unprivileged \"nobody\" user for the control socket's worker";
        return std::nullopt;
    }
    const uid_t uid = nobody->pw_uid;
    const gid_t gid = nobody->pw_gid;

    // Reachable by every user, writable only by root.
    if (auto e = ensureRootDir(kRunDir, 0755)) {
        note = "control socket: " + *e;
        return std::nullopt;
    }
    if (auto e = ensureRootDir(kEmptyDir, 0555)) {
        note = "control socket: " + *e;
        return std::nullopt;
    }
    struct stat st{};
    if (::lstat(kSocketPath, &st) == 0) {
        if (socketInUse(kSocketPath)) {
            note = "another linuxauditmgr serves the control socket";
            return std::nullopt;
        }
        if (!S_ISSOCK(st.st_mode) || ::unlink(kSocketPath) != 0) {
            note = std::string("control socket: cannot replace ") + kSocketPath;
            return std::nullopt;
        }
    }
    const int listenFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        note = errnoText("control socket");
        return std::nullopt;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, kSocketPath, sizeof addr.sun_path - 1);
    if (::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 ||
        ::chmod(kSocketPath, 0666) != 0 || ::listen(listenFd, 16) != 0) {
        note = errnoText("control socket");
        ::close(listenFd);
        return std::nullopt;
    }
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
        note = errnoText("control socket");
        ::close(listenFd);
        ::unlink(kSocketPath);
        return std::nullopt;
    }
    const pid_t parent = ::getpid();
    const pid_t pid = ::fork();
    if (pid < 0) {
        note = errnoText("control socket: fork");
        ::close(listenFd);
        ::close(pair[0]);
        ::close(pair[1]);
        ::unlink(kSocketPath);
        return std::nullopt;
    }
    if (pid == 0) {
        // The worker. Single-threaded: main() calls this before anything else.
        ::close(pair[0]);
        closeOtherFds({listenFd, pair[1]});
        if (auto e = dropPrivileges(uid, gid, kEmptyDir)) {
            const std::string msg = "linuxauditmgr control worker: " + *e + "\n";
            (void)!::write(STDERR_FILENO, msg.data(), msg.size());
            ::_exit(1);
        }
        // The parent may have gone before the parent-death signal was set.
        if (::getppid() != parent) {
            logExit("the main process is gone; stopping", 0);
            ::_exit(0);
        }
        ::_exit(runWorker(listenFd, pair[1]));
    }
    ::close(listenFd);
    ::close(pair[1]);
    return ControlHandle{pair[0], pid, kSocketPath};
}

} // namespace control
