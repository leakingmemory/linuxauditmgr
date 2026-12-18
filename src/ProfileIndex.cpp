#include "ProfileIndex.h"

#include <algorithm>

#include "AppArmorDenials.h"

namespace apparmor {

void ProfileIndex::reset() {
    std::lock_guard lock(m_mutex);
    m_counts.clear();
}

void ProfileIndex::add(std::span<const audit::Event> events) {
    std::map<std::string, std::size_t> found;
    for (const auto& ev : events) {
        auto d = denialFromEvent(ev);
        if (!d)
            d = allowFromEvent(ev);
        if (d && !d->profile.empty())
            ++found[d->profile];
    }
    if (found.empty())
        return;
    std::lock_guard lock(m_mutex);
    for (const auto& [name, n] : found)
        m_counts[name] += n;
}

std::vector<std::pair<std::string, std::size_t>> ProfileIndex::snapshot() const {
    std::vector<std::pair<std::string, std::size_t>> out;
    {
        std::lock_guard lock(m_mutex);
        out.assign(m_counts.begin(), m_counts.end());
    }
    std::stable_sort(out.begin(), out.end(),
                     [](const auto& a, const auto& b) { return a.second > b.second; });
    return out;
}

} // namespace apparmor
