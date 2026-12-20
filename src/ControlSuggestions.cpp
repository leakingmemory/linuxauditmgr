#include "ControlSuggestions.h"

#include <algorithm>
#include <utility>

namespace control {

namespace {

// Ids stay within what SUGGESTION accepts (at most 9 digits).
constexpr std::uint32_t kMaxId = 999999999;

} // namespace

Suggestions::Suggestions(Notify notify, std::chrono::seconds dismissCooldown,
                         std::size_t maxPending)
    : m_notify(std::move(notify)), m_dismissCooldown(dismissCooldown),
      m_maxPending(maxPending) {}

std::string Suggestions::key(const Peer& peer) {
    // The label is printable ASCII (checked when decoded), so '\n' separates.
    return std::to_string(peer.uid) + '\n' + peer.label;
}

Suggestions::Submitted Suggestions::submit(const Peer& peer, std::string profile,
                                           std::string file, std::vector<std::string> rules,
                                           std::string reason) {
    Pending created;
    {
        std::lock_guard lock(m_mutex);
        const std::string caller = key(peer);
        const auto now = std::chrono::steady_clock::now();
        std::size_t pending = 0;
        std::optional<std::chrono::steady_clock::time_point> lastDismissed;
        for (const auto& [id, e] : m_entries) {
            if (e.state.status == Status::Pending) {
                if (e.caller == caller)
                    return {0, "you already have a suggestion waiting for the user (suggestion " +
                                   std::to_string(id) + ")"};
                ++pending;
            } else if (e.caller == caller && e.state.status == Status::Dismissed) {
                lastDismissed = std::max(lastDismissed.value_or(e.answeredAt), e.answeredAt);
            }
        }
        if (lastDismissed && now - *lastDismissed < m_dismissCooldown) {
            const auto left = std::chrono::ceil<std::chrono::seconds>(
                m_dismissCooldown - (now - *lastDismissed));
            return {0, "the user dismissed your last suggestion moments ago; try again in " +
                           std::to_string(left.count()) + " seconds"};
        }
        if (pending >= m_maxPending)
            return {0, "too many suggestions are waiting for the user"};

        // The next free id (they wrap after kMaxId).
        while (m_nextId == 0 || m_nextId > kMaxId || m_entries.contains(m_nextId))
            m_nextId = m_nextId == 0 || m_nextId > kMaxId ? 1 : m_nextId + 1;
        const std::uint32_t id = m_nextId++;

        Entry e;
        e.caller = caller;
        e.state.suggested = rules.size();
        m_entries.emplace(id, std::move(e));
        created = Pending{id, peer, std::move(profile), std::move(file), std::move(rules),
                          std::move(reason)};

        // Forget the oldest answered suggestions beyond kHistory.
        std::size_t answered = m_entries.size() - (pending + 1);
        for (auto it = m_entries.begin(); answered > kHistory && it != m_entries.end();) {
            if (it->second.state.status == Status::Pending) {
                ++it;
                continue;
            }
            it = m_entries.erase(it);
            --answered;
        }
    }
    if (m_notify)
        m_notify(created);
    return {created.id, {}};
}

std::optional<Suggestions::State> Suggestions::state(const Peer& peer, std::uint32_t id) const {
    std::lock_guard lock(m_mutex);
    const auto it = m_entries.find(id);
    if (it == m_entries.end() || it->second.caller != key(peer))
        return std::nullopt;
    return it->second.state;
}

void Suggestions::finish(std::uint32_t id, State answer) {
    std::lock_guard lock(m_mutex);
    const auto it = m_entries.find(id);
    if (it == m_entries.end() || it->second.state.status != Status::Pending ||
        answer.status == Status::Pending)
        return;
    Entry& e = it->second;
    // One line for the reply: apparmor_parser's output has newlines.
    std::string error;
    for (char c : answer.error) {
        if (error.size() >= 2000)
            break;
        const char d = c == '\n' || c == '\t' ? ' ' : c;
        if (d == ' ' && (error.empty() || error.back() == ' '))
            continue;
        error.push_back(d);
    }
    while (!error.empty() && error.back() == ' ')
        error.pop_back();
    e.state.status = answer.status;
    e.state.added = answer.status == Status::Accepted ? answer.added : 0;
    e.state.reload = answer.status == Status::Accepted ? answer.reload : Reload::NotAsked;
    e.state.error = answer.status == Status::Failed ? std::move(error) : std::string();
    e.answeredAt = std::chrono::steady_clock::now();
}

std::size_t Suggestions::pendingCount() const {
    std::lock_guard lock(m_mutex);
    return static_cast<std::size_t>(
        std::count_if(m_entries.begin(), m_entries.end(),
                      [](const auto& kv) { return kv.second.state.status == Status::Pending; }));
}

Response suggestionReply(std::uint32_t clientId, const Suggestions::State& state) {
    using Status = Suggestions::Status;
    using Reload = Suggestions::Reload;
    switch (state.status) {
    case Status::Pending:
        return {clientId, true, "pending"};
    case Status::Accepted: {
        const char* reload = state.reload == Reload::Done     ? "reloaded"
                             : state.reload == Reload::Failed ? "reload-failed"
                                                              : "not-reloaded";
        return {clientId, true,
                "accepted " + std::to_string(state.added) + " " +
                    std::to_string(state.suggested) + " " + reload};
    }
    case Status::Dismissed:
        return {clientId, true, "dismissed"};
    case Status::Failed:
        return {clientId, false,
                "failed " + (state.error.empty() ? std::string("unknown error") : state.error)};
    }
    return {clientId, false, "failed unknown error"};
}

} // namespace control
