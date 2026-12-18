#pragma once

// Which AppArmor profiles have messages (DENIED or ALLOWED records) in the
// loaded audit log, and how many. Updated by the GUI as events load, read by
// the control server's thread; thread-safe.

#include <cstddef>
#include <map>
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

private:
    mutable std::mutex m_mutex;
    std::map<std::string, std::size_t> m_counts;
};

} // namespace apparmor
