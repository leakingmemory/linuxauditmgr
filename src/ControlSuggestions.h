#pragma once

// Rule suggestions from control-socket clients (see ControlWorker.h). A client
// suggests rules for an AppArmor profile (SUGGEST); the GUI shows them to the
// user, who adds some or all of them to the profile, or dismisses them; the
// client asks how it went (SUGGESTION <id>). Suggestions belong to the
// caller's uid *and* AppArmor label, as the kernel reported them: only that
// caller can see a suggestion's state, and each caller has at most one
// suggestion waiting for the user.
//
// The rules are checked (apparmor::checkSuggestedRules) before they get here.
//
// Thread-safe: suggestions arrive on the control server's thread, answers on
// the GUI thread.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "ControlProtocol.h"

namespace control {

class Suggestions {
public:
    // A suggestion waiting for the user, for the GUI to show.
    struct Pending {
        std::uint32_t id = 0;
        Peer peer;
        std::string profile;            // the profile's name
        std::string file;               // the file that defines it
        std::vector<std::string> rules; // one rule each, checked
        std::string reason;             // the caller's own words; may be empty
    };
    using Notify = std::function<void(const Pending&)>;

    enum class Status { Pending, Accepted, Dismissed, Failed };
    // After rules were added: was the profile reapplied into the kernel?
    enum class Reload {
        NotAsked, // no: the file was written only (not root, or unchecked)
        Done,     // apparmor_parser -r succeeded
        Failed,   // apparmor_parser -r failed; the file was written
    };
    struct State {
        Status status = Status::Pending;
        std::size_t added = 0;     // Accepted: how many rules were added
        std::size_t suggested = 0; // how many rules were suggested
        Reload reload = Reload::NotAsked;
        std::string error;         // Failed: why nothing was added
    };

    // `notify` is called (without the lock held) once for each new
    // suggestion. After the user dismisses one, the same caller's new
    // suggestions are refused for `dismissCooldown`.
    explicit Suggestions(Notify notify,
                         std::chrono::seconds dismissCooldown = std::chrono::seconds(30),
                         std::size_t maxPending = 8);

    // SUGGEST: record a suggestion and notify the user. `id` is 0 and `error`
    // says why when it is refused: the caller already has one waiting, too
    // many are waiting, or the caller's last one was dismissed moments ago.
    struct Submitted {
        std::uint32_t id = 0;
        std::string error;
    };
    Submitted submit(const Peer& peer, std::string profile, std::string file,
                     std::vector<std::string> rules, std::string reason);

    // SUGGESTION: the state of the caller's suggestion `id`; nullopt when
    // there is none (unknown, forgotten, or another caller's).
    std::optional<State> state(const Peer& peer, std::uint32_t id) const;

    // The user's answer: status Accepted (with `added` and `reload`),
    // Dismissed or Failed (with `error`); `suggested` is ignored. Unknown or
    // already answered ids are ignored.
    void finish(std::uint32_t id, State answer);

    std::size_t pendingCount() const;

    // Answered suggestions are remembered for SUGGESTION, the oldest
    // forgotten beyond this many.
    static constexpr std::size_t kHistory = 256;

private:
    struct Entry {
        std::string caller; // key(peer)
        State state;
        std::chrono::steady_clock::time_point answeredAt{};
    };
    static std::string key(const Peer& peer);

    Notify m_notify;
    std::chrono::seconds m_dismissCooldown;
    std::size_t m_maxPending;
    mutable std::mutex m_mutex;
    std::map<std::uint32_t, Entry> m_entries; // by id, oldest first
    std::uint32_t m_nextId = 1;
};

// The SUGGESTION reply for a state:
//   "OK pending"
//   "OK accepted <added> <suggested> <reload>", <reload> one of reloaded,
//       not-reloaded, reload-failed
//   "OK dismissed"
//   "ERR failed <why>"
Response suggestionReply(std::uint32_t clientId, const Suggestions::State& state);

} // namespace control
