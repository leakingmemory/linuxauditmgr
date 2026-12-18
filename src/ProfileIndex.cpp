#include "ProfileIndex.h"

#include <algorithm>

#include "AppArmorDenials.h"

namespace apparmor {

void ProfileIndex::reset() {
    std::lock_guard lock(m_mutex);
    m_profiles.clear();
}

void ProfileIndex::add(std::span<const audit::Event> events) {
    std::vector<std::pair<std::string, std::string>> found; // (profile, raw event)
    for (const auto& ev : events) {
        auto d = denialFromEvent(ev);
        if (!d)
            d = allowFromEvent(ev);
        if (!d || d->profile.empty())
            continue;
        std::string raw;
        for (const auto& rec : ev.records) {
            if (!raw.empty())
                raw += '\n';
            raw += rec.raw;
        }
        found.emplace_back(d->profile, std::move(raw));
    }
    if (found.empty())
        return;
    std::lock_guard lock(m_mutex);
    for (auto& [name, raw] : found) {
        Profile& p = m_profiles[name];
        ++p.count;
        p.entries.push_back(std::move(raw));
        if (p.entries.size() > kMaxEntries)
            p.entries.pop_front();
    }
}

std::vector<std::pair<std::string, std::size_t>> ProfileIndex::snapshot() const {
    std::vector<std::pair<std::string, std::size_t>> out;
    {
        std::lock_guard lock(m_mutex);
        for (const auto& [name, p] : m_profiles)
            out.emplace_back(name, p.count);
    }
    std::stable_sort(out.begin(), out.end(),
                     [](const auto& a, const auto& b) { return a.second > b.second; });
    return out;
}

bool ProfileIndex::has(const std::string& profile) const {
    std::lock_guard lock(m_mutex);
    return m_profiles.contains(profile);
}

std::optional<ProfileIndex::Page> ProfileIndex::entries(const std::string& profile,
                                                       std::size_t start,
                                                       std::size_t max) const {
    std::lock_guard lock(m_mutex);
    auto it = m_profiles.find(profile);
    if (it == m_profiles.end())
        return std::nullopt;
    Page page;
    page.total = it->second.entries.size();
    for (std::size_t i = start; i < page.total && page.entries.size() < max; ++i)
        page.entries.push_back(it->second.entries[i]);
    return page;
}

} // namespace apparmor
