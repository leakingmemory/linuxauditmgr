#include "ControlPermissions.h"

#include <utility>

namespace control {

Permissions::Permissions(Notify notify, std::chrono::seconds denyCooldown,
                         std::size_t maxPending)
    : m_notify(std::move(notify)), m_denyCooldown(denyCooldown), m_maxPending(maxPending) {}

std::string Permissions::key(const Peer& peer, std::string_view what) {
    // The label is printable ASCII (checked when decoded), so '\n' separates.
    return std::to_string(peer.uid) + '\n' + peer.label + '\n' + std::string(what);
}

Permissions::State Permissions::request(const Peer& peer, std::string_view what) {
    Pending created;
    {
        std::lock_guard lock(m_mutex);
        const std::string k = key(peer, what);
        auto it = m_entries.find(k);
        if (it != m_entries.end()) {
            Entry& e = it->second;
            switch (e.status) {
            case Status::Granted:
                return State::Granted;
            case Status::Pending:
                return State::Pending;
            case Status::Denied:
                if (std::chrono::steady_clock::now() - e.deniedAt < m_denyCooldown)
                    return State::Denied;
                m_entries.erase(it); // cooled down: ask the user again
                break;
            }
        }
        std::size_t pending = 0;
        for (const auto& [_, e] : m_entries)
            if (e.status == Status::Pending)
                ++pending;
        if (pending >= m_maxPending)
            return State::TooMany;
        Entry e;
        e.id = m_nextId++;
        m_entries.emplace(k, e);
        created = Pending{e.id, peer, std::string(what)};
    }
    if (m_notify)
        m_notify(created);
    return State::Pending;
}

void Permissions::decide(std::uint64_t id, std::optional<Grant> grant) {
    std::lock_guard lock(m_mutex);
    for (auto& [_, e] : m_entries) {
        if (e.id != id || e.status != Status::Pending)
            continue;
        if (grant) {
            e.status = Status::Granted;
            e.grant = *grant;
        } else {
            e.status = Status::Denied;
            e.deniedAt = std::chrono::steady_clock::now();
        }
        return;
    }
}

bool Permissions::use(const Peer& peer, std::string_view what) {
    std::lock_guard lock(m_mutex);
    auto it = m_entries.find(key(peer, what));
    if (it == m_entries.end() || it->second.status != Status::Granted)
        return false;
    if (it->second.grant == Grant::Once)
        m_entries.erase(it);
    return true;
}

std::size_t Permissions::pendingCount() const {
    std::lock_guard lock(m_mutex);
    std::size_t n = 0;
    for (const auto& [_, e] : m_entries)
        if (e.status == Status::Pending)
            ++n;
    return n;
}

} // namespace control
