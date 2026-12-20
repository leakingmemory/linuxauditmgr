#pragma once

// Permissions for control-socket clients (see ControlWorker.h). A client asks
// for a permission (REQUEST PROFILES); the user approves or denies it in the
// GUI; the client may then use it (PROFILES). Grants are bound to the
// caller's uid *and* AppArmor label, as the kernel reported them, so another
// program running as the same user, or the same program unconfined, does not
// get them.
//
// Thread-safe: requests arrive on the control server's thread, decisions on
// the GUI thread.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "ControlProtocol.h"

namespace control {

// How long an approval lasts.
enum class Grant {
    Once,    // one use
    Session, // until linuxauditmgr exits
};

class Permissions {
public:
    // A request waiting for the user, for the GUI to show.
    struct Pending {
        std::uint64_t id = 0;
        Peer peer;
        std::string what; // "profiles", "loaded", "logs:<p>" or "profile:<p>"
    };
    using Notify = std::function<void(const Pending&)>;

    enum class State { Granted, Pending, Denied, TooMany };

    // `notify` is called (without the lock held) once for each new request.
    // After a denial, the same caller's requests are answered "denied" for
    // `denyCooldown` before a new request reaches the user again.
    explicit Permissions(Notify notify,
                         std::chrono::seconds denyCooldown = std::chrono::seconds(30),
                         std::size_t maxPending = 8);

    // REQUEST: the current state of the caller's request, creating it (and
    // notifying the user) if there is none. Pending requests do not expire:
    // the user may be away.
    State request(const Peer& peer, std::string_view what);

    // The user's answer: a grant, or nullopt to deny. Unknown ids are ignored.
    void decide(std::uint64_t id, std::optional<Grant> grant);

    // Use the caller's grant for `what`, if it has one (a Once grant is used
    // up). False when there is none.
    bool use(const Peer& peer, std::string_view what);

    // Like use(), for a read that takes several requests (pages). The first
    // request (`first`) uses a Once grant up but opens a lease of
    // `readLease` in which the following pages may be read.
    bool useForRead(const Peer& peer, std::string_view what, bool first);

    static constexpr std::chrono::seconds readLease{600};

    std::size_t pendingCount() const;

private:
    enum class Status { Pending, Granted, Denied };
    struct Entry {
        Status status = Status::Pending;
        std::uint64_t id = 0;
        Grant grant = Grant::Once;
        std::chrono::steady_clock::time_point deniedAt{};
        // Once grant being read page by page: valid until then.
        std::optional<std::chrono::steady_clock::time_point> leaseUntil;
    };
    static std::string key(const Peer& peer, std::string_view what);

    Notify m_notify;
    std::chrono::seconds m_denyCooldown;
    std::size_t m_maxPending;
    mutable std::mutex m_mutex;
    std::map<std::string, Entry> m_entries;
    std::uint64_t m_nextId = 1;
};

} // namespace control
