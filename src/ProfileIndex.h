#pragma once

// Which AppArmor profiles have messages (DENIED or ALLOWED records) in the
// loaded audit log, how many, and the raw text of those events (all records
// of each event, one entry per event; the newest kMaxEntries per profile).
// Updated by the GUI as events load, read by the control server's thread;
// thread-safe.

#include <cstddef>
#include <deque>
#include <map>
#include <optional>
#include <mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "AuditParser.h"

namespace apparmor {

class ProfileIndex {
public:
    void reset();
    void add(std::span<const audit::Event> events);

    // (profile, messages), most messages first, then by name.
    std::vector<std::pair<std::string, std::size_t>> snapshot() const;

    bool has(const std::string& profile) const;

    // Entries [start, start + max) of `profile` (oldest first) and how many
    // it has in all; nullopt if the profile has no messages.
    struct Page {
        std::vector<std::string> entries;
        std::size_t total = 0;
    };
    std::optional<Page> entries(const std::string& profile, std::size_t start,
                                std::size_t max) const;

    static constexpr std::size_t kMaxEntries = 20000;

private:
    struct Profile {
        std::size_t count = 0;
        std::deque<std::string> entries;
    };
    mutable std::mutex m_mutex;
    std::map<std::string, Profile> m_profiles;
};

} // namespace apparmor
