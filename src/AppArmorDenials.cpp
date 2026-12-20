#include "AppArmorDenials.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <utility>

namespace apparmor {
namespace {

std::string strOr(std::optional<std::string_view> v) {
    return v ? std::string(*v) : std::string();
}

const audit::Record* findAvc(const audit::Event& ev) {
    for (const auto& r : ev.records)
        if (r.type == "AVC")
            return &r;
    return nullptr;
}

// Wildcard match for a brace-free pattern ('?', '*', '**'), as AppArmor
// matches: '*' does not cross '/', '**' does, and either one right after a
// '/' must match at least one character, which is not a '/' (so "/dir/**"
// covers what is in /dir/ but not the directory "/dir/" itself, and
// "/dir/*" does not match "/dir/" or "/dir//x"). `start` is the start of
// the whole pattern.
bool wildMatch(const char* start, const char* p, const char* t) {
    while (*p) {
        if (*p == '*') {
            const bool dbl = (p[1] == '*');
            const char* pn = p + (dbl ? 2 : 1);
            if (p != start && p[-1] == '/') {
                // At least one character, not a path separator.
                if (*t == '\0' || *t == '/')
                    return false;
                ++t;
            }
            if (*pn == '\0') {
                // Trailing star: '**' swallows the rest; '*' must not cross '/'.
                if (dbl)
                    return true;
                for (const char* tt = t; *tt; ++tt)
                    if (*tt == '/')
                        return false;
                return true;
            }
            for (const char* tt = t;; ++tt) {
                if (wildMatch(start, pn, tt))
                    return true;
                if (*tt == '\0')
                    return false;
                if (!dbl && *tt == '/')
                    return false; // '*' stops at a path separator
            }
        }
        if (*p == '?') {
            if (*t == '\0' || *t == '/')
                return false;
            ++p;
            ++t;
            continue;
        }
        if (*p != *t)
            return false;
        ++p;
        ++t;
    }
    return *t == '\0';
}

// Expand the first {a,b,c} alternation into separate brace-free-er patterns.
void expandBraces(const std::string& pattern, std::vector<std::string>& out) {
    const auto open = pattern.find('{');
    if (open == std::string::npos) {
        out.push_back(pattern);
        return;
    }
    // Find the matching close brace, honouring nesting.
    int depth = 0;
    std::size_t close = std::string::npos;
    for (std::size_t i = open; i < pattern.size(); ++i) {
        if (pattern[i] == '{')
            ++depth;
        else if (pattern[i] == '}' && --depth == 0) {
            close = i;
            break;
        }
    }
    if (close == std::string::npos) { // unbalanced; treat literally
        out.push_back(pattern);
        return;
    }

    const std::string prefix = pattern.substr(0, open);
    const std::string suffix = pattern.substr(close + 1);
    const std::string body = pattern.substr(open + 1, close - open - 1);

    // Split body on top-level commas.
    std::vector<std::string> options;
    int d = 0;
    std::string cur;
    for (char c : body) {
        if (c == '{')
            ++d;
        else if (c == '}')
            --d;
        if (c == ',' && d == 0) {
            options.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    options.push_back(cur);

    for (const auto& opt : options)
        expandBraces(prefix + opt + suffix, out);
}

// Do two AppArmor permission/mask strings share at least one letter?
bool masksOverlap(const std::string& a, const std::string& b) {
    for (char c : a)
        if (b.find(c) != std::string::npos)
            return true;
    return false;
}

// Find a profile (recursively) whose name or attachment equals the denied
// profile string.
const Profile* findProfile(const std::vector<Profile>& profiles,
                           const std::string& name) {
    for (const auto& p : profiles) {
        if (p.name == name || (!p.attachment.empty() && p.attachment == name))
            return &p;
        if (const Profile* c = findProfile(p.children, name))
            return c;
    }
    return nullptr;
}

RuleKind kindForOperation(const Denial& d) {
    // Class/operation wins; the '/' path heuristic is only a fallback, because
    // a ptrace/signal peer can itself be a path.
    if (d.klass == "file")
        return RuleKind::File;
    if (d.operation == "ptrace" || d.klass == "ptrace")
        return RuleKind::Ptrace;
    if (d.operation == "signal" || d.klass == "signal")
        return RuleKind::Signal;
    if (!d.target.empty() && d.target[0] == '/')
        return RuleKind::File;
    return RuleKind::Other;
}

// Does this profile's name (or attachment) equal the denied profile string?
bool profileNameMatches(const Profile& p, const std::string& name) {
    return p.name == name || (!p.attachment.empty() && p.attachment == name);
}

// A ptrace/signal rule's argument string (everything after the keyword) split
// into its access modes and optional peer.
struct PeerRuleParts {
    std::vector<std::string> modes; // read/readby/trace/tracedby, send/receive...
    std::string              peer;  // value of peer=, unescaped
    bool                     hasPeer = false;
};

// Parse "readby peer=/opt/zoom/zoom" or "(read, trace) peer=..." into its
// modes and peer. Parens, commas and quotes are punctuation; a backslash
// escapes the next character (aa-tools write a profile name's literal '*' as
// '\*'). `set=`/`label=` qualifiers are not access modes and are ignored.
PeerRuleParts parsePeerRule(const std::string& arg) {
    PeerRuleParts out;
    std::string tok;
    auto commit = [&] {
        if (tok.empty())
            return;
        if (tok.rfind("peer=", 0) == 0) {
            const std::string raw = tok.substr(5);
            for (std::size_t k = 0; k < raw.size(); ++k) {
                if (raw[k] == '"')
                    continue;
                if (raw[k] == '\\' && k + 1 < raw.size())
                    out.peer += raw[++k];
                else
                    out.peer += raw[k];
            }
            out.hasPeer = true;
        } else if (tok.rfind("set=", 0) != 0 && tok.rfind("label=", 0) != 0) {
            out.modes.push_back(tok);
        }
        tok.clear();
    };
    for (char c : arg) {
        if (c == '(' || c == ')' || c == ',' ||
            std::isspace(static_cast<unsigned char>(c)))
            commit();
        else
            tok += c;
    }
    commit();
    return out;
}

// Does a ptrace/signal rule mediate this access? Match the access mode (a rule
// with no modes covers every mode) and the peer (a rule with no peer covers
// every peer; otherwise the rule's peer glob must match the denied peer).
bool peerRuleMatches(const Rule& r, const Denial& d, const std::string& mode) {
    const PeerRuleParts parts = parsePeerRule(r.target);
    if (!parts.modes.empty() && !mode.empty() &&
        std::find(parts.modes.begin(), parts.modes.end(), mode) ==
            parts.modes.end())
        return false;
    if (parts.hasPeer &&
        (d.target.empty() || !globMatch(parts.peer, d.target)))
        return false;
    return true;
}

// The two paths of a `link` rule's text ("[subset] <name> -> <target>"),
// quotes removed; nullopt if it is not of that form.
std::optional<std::pair<std::string, std::string>> linkRulePaths(const std::string& text) {
    std::vector<std::string> tokens;
    std::string tok;
    bool quoted = false;
    for (char c : text) {
        if (c == '"') {
            quoted = !quoted;
        } else if (!quoted && std::isspace(static_cast<unsigned char>(c))) {
            if (!tok.empty())
                tokens.push_back(std::move(tok));
            tok.clear();
        } else {
            tok += c;
        }
    }
    if (!tok.empty())
        tokens.push_back(std::move(tok));
    std::size_t i = 0;
    if (i < tokens.size() && tokens[i] == "subset")
        ++i;
    if (tokens.size() != i + 3 || tokens[i + 1] != "->")
        return std::nullopt;
    return std::pair{tokens[i], tokens[i + 2]};
}

// A `link` rule of the wanted decision that covers a link denial: its name
// and target globs match the new name and the link target.
const Rule* matchingLinkRule(const Profile& prof, const Denial& d, Decision want) {
    for (const auto& r : prof.rules) {
        if (r.decision != want || r.kind != RuleKind::Link)
            continue;
        if (r.owner && !d.owner)
            continue;
        const auto paths = linkRulePaths(r.target);
        if (paths && globMatch(paths->first, d.target) &&
            globMatch(paths->second, d.linkTarget))
            return &r;
    }
    return nullptr;
}

// Find the first rule in `prof` of the wanted decision that mediates `d`.
// `effMask` is the access mask to test (the denied mask for denials, the
// requested mask for allows): file-rule permissions for file rules, the access
// mode for ptrace/signal rules. Shared by the correlation passes and the
// per-rule hit counter so they always agree.
const Rule* firstMatchingRule(const Profile& prof, const Denial& d,
                              Decision want, const std::string& effMask) {
    // A hard link: an explicit link rule first, then file rules as before.
    if (isLinkDenial(d))
        if (const Rule* r = matchingLinkRule(prof, d, want))
            return r;
    const RuleKind wantKind = kindForOperation(d);
    for (const auto& r : prof.rules) {
        if (r.decision != want || r.kind != wantKind)
            continue;
        if (wantKind == RuleKind::File) {
            // An owner-conditional rule only matches an owner-conditional
            // access; a plain rule matches both.
            if (r.owner && !d.owner)
                continue;
            if (!globMatch(r.target, d.target))
                continue;
            // A perm-less rule (e.g. `deny <path>,`) covers everything;
            // otherwise the mask (normalized to rule permissions) must overlap.
            if (!r.perms.empty() &&
                !masksOverlap(r.perms, normalizeFilePerms(effMask)))
                continue;
        } else if (wantKind == RuleKind::Ptrace || wantKind == RuleKind::Signal) {
            // Match the peer and access mode, not just the rule kind, so an
            // unrelated `deny ptrace ... peer=X` does not swallow a denial whose
            // peer is Y.
            if (!peerRuleMatches(r, d, effMask))
                continue;
        }
        return &r;
    }
    return nullptr;
}

// For a denial: the first allow rule in `prof` when its allow rules cover the
// whole denied access, else nullptr. Stricter than firstMatchingRule, because
// a denial the file only partly allows still needs a rule: every denied file
// permission must be granted ('a' also by 'w'); a hard link needs an explicit
// link rule (a file rule cannot pass the link subset check); and a signal rule
// limited to a signal set does not count, since the group's signals are not
// known. Other classes are never covered.
const Rule* allowRuleCovering(const Profile& prof, const Denial& d) {
    if (d.operation == "link")
        return isLinkDenial(d) ? matchingLinkRule(prof, d, Decision::Allow)
                               : nullptr;
    switch (kindForOperation(d)) {
    case RuleKind::File: {
        const std::string perms = normalizeFilePerms(d.deniedMask);
        if (perms.empty())
            return nullptr;
        const Rule* first = nullptr;
        for (char c : perms) {
            const Rule* r =
                firstMatchingRule(prof, d, Decision::Allow, std::string(1, c));
            if (!r && c == 'a')
                r = firstMatchingRule(prof, d, Decision::Allow, "w");
            if (!r)
                return nullptr;
            if (!first)
                first = r;
        }
        return first;
    }
    case RuleKind::Ptrace:
        return d.deniedMask.empty()
                   ? nullptr
                   : firstMatchingRule(prof, d, Decision::Allow, d.deniedMask);
    case RuleKind::Signal:
        if (d.deniedMask.empty())
            return nullptr;
        for (const auto& r : prof.rules)
            if (r.decision == Decision::Allow && r.kind == RuleKind::Signal &&
                r.target.find("set=") == std::string::npos &&
                peerRuleMatches(r, d, d.deniedMask))
                return &r;
        return nullptr;
    default:
        return nullptr;
    }
}

} // namespace

const char* correlationName(Correlation c) {
    switch (c) {
    case Correlation::Unknown:       return "profile not loaded";
    case Correlation::ExplicitDeny:  return "explicit deny rule";
    case Correlation::Implicit:      return "implicit (no allow)";
    case Correlation::AllowedInFile:
        return "allowed by rule (process runs an older profile)";
    case Correlation::AllowedByRule: return "allowed by rule";
    case Correlation::ComplainOnly:  return "complain-mode only";
    }
    return "";
}

bool globMatch(const std::string& pattern, const std::string& text) {
    std::vector<std::string> expanded;
    expandBraces(pattern, expanded);
    for (const auto& pat : expanded)
        if (wildMatch(pat.c_str(), pat.c_str(), text.c_str()))
            return true;
    return false;
}

namespace {
// Extract an AppArmor mediation record with the given verdict ("DENIED" or
// "ALLOWED") into the shared structure.
std::optional<Denial> aaEvent(const audit::Event& event, const char* verdict) {
    const audit::Record* avc = findAvc(event);
    if (!avc)
        return std::nullopt;
    if (strOr(avc->getResolved("apparmor")) != verdict)
        return std::nullopt;

    Denial d;
    d.profile = strOr(avc->get("profile"));
    d.operation = strOr(avc->get("operation"));
    d.klass = strOr(avc->get("class"));
    d.requestedMask = strOr(avc->get("requested_mask"));
    d.deniedMask = strOr(avc->get("denied_mask"));
    d.comm = strOr(avc->getResolved("comm"));
    d.pid = strOr(avc->get("pid"));
    d.timestamp = event.timestamp;

    if (auto name = avc->get("name"))
        d.target = std::string(*name);
    else if (auto peer = avc->get("peer"))
        d.target = std::string(*peer);
    if (d.operation == "link")
        if (auto t = avc->get("target"))
            d.linkTarget = std::string(*t);

    // AppArmor's `owner` conditional matches when the accessing task's fsuid
    // equals the file owner's uid (ouid). When the kernel logged both and they
    // are equal, an owner rule covers this access and is the tighter grant, so
    // suggest one - matching what aa-logprof does.
    if (auto fsuid = avc->get("fsuid"), ouid = avc->get("ouid");
        fsuid && ouid && !fsuid->empty() && *fsuid == *ouid)
        d.owner = true;

    return d;
}
} // namespace

bool isLinkDenial(const Denial& d) {
    return d.operation == "link" && !d.linkTarget.empty() && !d.target.empty();
}

std::optional<Denial> denialFromEvent(const audit::Event& event) {
    return aaEvent(event, "DENIED");
}

std::optional<Denial> allowFromEvent(const audit::Event& event) {
    return aaEvent(event, "ALLOWED");
}

std::vector<DenialGroup> aggregateDenials(const std::vector<Denial>& denials) {
    std::map<std::string, DenialGroup> groups;
    for (const auto& d : denials) {
        const std::string key = d.profile + '\x1f' + d.operation + '\x1f' +
                                d.target + '\x1f' + d.deniedMask + '\x1f' +
                                (d.owner ? "o" : "");
        auto [it, inserted] = groups.try_emplace(key);
        DenialGroup& g = it->second;
        if (inserted) {
            g.sample = d;
            g.firstSeen = d.timestamp;
            g.lastSeen = d.timestamp;
        }
        ++g.count;
        g.firstSeen = std::min(g.firstSeen, d.timestamp);
        g.lastSeen = std::max(g.lastSeen, d.timestamp);
    }

    std::vector<DenialGroup> out;
    out.reserve(groups.size());
    for (auto& [_, g] : groups)
        out.push_back(std::move(g));
    std::sort(out.begin(), out.end(),
              [](const DenialGroup& a, const DenialGroup& b) {
                  if (a.count != b.count)
                      return a.count > b.count;
                  return a.sample.profile < b.sample.profile;
              });
    return out;
}

void correlate(std::vector<DenialGroup>& groups,
               const std::vector<Profile>& profiles) {
    for (auto& g : groups) {
        const Profile* prof = findProfile(profiles, g.sample.profile);
        if (!prof) {
            g.correlation = Correlation::Unknown;
            continue;
        }
        g.profileFile = prof->sourceFile;

        const Rule* match = firstMatchingRule(*prof, g.sample, Decision::Deny,
                                              g.sample.deniedMask);
        if (match) {
            g.correlation = Correlation::ExplicitDeny;
            g.matchedRule = match->raw;
        } else if (const Rule* allow = allowRuleCovering(*prof, g.sample)) {
            // The file allows it, yet the kernel denied it: the process ran
            // an older version of the profile.
            g.correlation = Correlation::AllowedInFile;
            g.matchedRule = allow->raw;
        } else {
            g.correlation = Correlation::Implicit;
        }
    }
}

void correlateAllows(std::vector<DenialGroup>& groups,
                     const std::vector<Profile>& profiles) {
    for (auto& g : groups) {
        const Profile* prof = findProfile(profiles, g.sample.profile);
        if (!prof) {
            g.correlation = Correlation::Unknown;
            continue;
        }
        g.profileFile = prof->sourceFile;

        const std::string mask = g.sample.requestedMask.empty()
                                     ? g.sample.deniedMask
                                     : g.sample.requestedMask;
        const Rule* match =
            firstMatchingRule(*prof, g.sample, Decision::Allow, mask);
        if (match) {
            g.correlation = Correlation::AllowedByRule;
            g.matchedRule = match->raw;
        } else if (prof->complain()) {
            // Permitted only because enforcement is off; would be denied.
            g.correlation = Correlation::ComplainOnly;
        } else {
            // Enforcing and allowed, but no rule here matched: the allow rule
            // lives in an included abstraction we do not expand.
            g.correlation = Correlation::AllowedByRule;
        }
    }
}

const Profile* findProfileByName(const std::vector<Profile>& profiles,
                                 const std::string& name) {
    return findProfile(profiles, name);
}

std::vector<RuleHitCount> countRuleHits(const Profile& profile,
                                        const std::vector<Denial>& denials,
                                        const std::vector<Denial>& allows) {
    std::vector<RuleHitCount> hits(profile.rules.size());

    auto bump = [&](const Rule* r, double ts) {
        if (!r)
            return;
        // firstMatchingRule returns a pointer into profile.rules' storage, so
        // its offset is the rule's index.
        const std::size_t i = static_cast<std::size_t>(r - profile.rules.data());
        RuleHitCount& h = hits[i];
        if (h.count == 0 || ts < h.firstSeen)
            h.firstSeen = ts;
        h.lastSeen = std::max(h.lastSeen, ts);
        ++h.count;
    };

    for (const auto& d : denials) {
        if (!profileNameMatches(profile, d.profile))
            continue;
        bump(firstMatchingRule(profile, d, Decision::Deny, d.deniedMask),
             d.timestamp);
    }
    for (const auto& a : allows) {
        if (!profileNameMatches(profile, a.profile))
            continue;
        const std::string mask =
            a.requestedMask.empty() ? a.deniedMask : a.requestedMask;
        bump(firstMatchingRule(profile, a, Decision::Allow, mask), a.timestamp);
    }
    return hits;
}

} // namespace apparmor
