#include "AppArmorDenials.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <ctime>
#include <iterator>
#include <map>
#include <optional>
#include <string_view>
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

// If a character class starts at `p` ('['), the position after its ']';
// nullptr when it is not closed.
const char* classEnd(const char* p) {
    ++p;
    if (*p == '^')
        ++p;
    for (bool first = true; *p; ++p, first = false) {
        if (*p == ']' && !first)
            return p + 1;
        if (*p == '\\' && p[1])
            ++p;
    }
    return nullptr;
}

// Does the character class [p, end) (brackets included) contain `c`?
bool classContains(const char* p, const char* end, char c) {
    ++p;
    --end; // the ']'
    const bool negated = *p == '^';
    if (negated)
        ++p;
    auto one = [&] { // the next, possibly escaped, character
        if (*p == '\\' && p + 1 < end)
            ++p;
        return static_cast<unsigned char>(*p++);
    };
    const auto ch = static_cast<unsigned char>(c);
    bool found = false;
    while (p < end) {
        const unsigned char lo = one();
        unsigned char hi = lo;
        if (p + 1 < end && *p == '-') {
            ++p;
            hi = one();
        }
        found = found || (lo <= ch && ch <= hi);
    }
    return found != negated;
}

// Wildcard match for a brace-free pattern from prepareGlob: '?', '*' (neither
// matches '/'), '**' (does), [classes] and backslash escapes.
bool wildMatch(const char* p, const char* t) {
    while (*p) {
        if (*p == '*') {
            const bool dbl = (p[1] == '*');
            const char* pn = p + (dbl ? 2 : 1);
            if (dbl && *pn == '\0')
                return true;
            for (const char* tt = t;; ++tt) {
                if (wildMatch(pn, tt))
                    return true;
                if (*tt == '\0' || (!dbl && *tt == '/'))
                    return false; // '*' stops at a path separator
            }
        }
        if (*t == '\0')
            return false;
        if (*p == '?') {
            if (*t == '/')
                return false;
            ++p;
        } else if (const char* end = *p == '[' ? classEnd(p) : nullptr) {
            if (!classContains(p, end, *t))
                return false;
            p = end;
        } else {
            if (*p == '\\' && p[1])
                ++p;
            if (*p != *t)
                return false;
            ++p;
        }
        ++t;
    }
    return *t == '\0';
}

// apparmor_parser makes a star match at least one character, not a '/', when
// it is a whole path component's start and end: right after a '/' and before
// a '/' or the end of the pattern. So "/dir/**" covers what is in /dir/ but
// not the directory "/dir/" itself, while "/dir/*bar" matches "/dir/bar".
// Written out here as a '?' before such a star (before braces are expanded,
// since the parser looks at the pattern as it is written).
std::string prepareGlob(const std::string& pattern) {
    std::string out;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
        const char c = pattern[i];
        if (c == '\\' && i + 1 < pattern.size()) {
            out += c;
            out += pattern[++i];
            continue;
        }
        if (c == '*') {
            const std::size_t end = pattern.find_first_not_of('*', i);
            if (i > 0 && pattern[i - 1] == '/' &&
                (end == std::string::npos || pattern[end] == '/'))
                out += '?';
            const std::size_t stop = end == std::string::npos ? pattern.size() : end;
            out.append(pattern, i, stop - i);
            i = stop - 1;
            continue;
        }
        out += c;
    }
    return out;
}

// Expand the first {a,b,c} alternation into separate brace-free-er patterns.
void expandBraces(const std::string& pattern, std::vector<std::string>& out) {
    // Skip escaped characters and character classes.
    auto next = [&](std::size_t i) {
        if (pattern[i] == '\\' && i + 1 < pattern.size())
            return i + 2;
        if (pattern[i] == '[')
            if (const char* end = classEnd(pattern.c_str() + i))
                return static_cast<std::size_t>(end - pattern.c_str());
        return i + 1;
    };
    std::size_t open = 0;
    while (open < pattern.size() && pattern[open] != '{')
        open = next(open);
    if (open >= pattern.size()) {
        out.push_back(pattern);
        return;
    }
    // Find the matching close brace, honouring nesting.
    int depth = 0;
    std::size_t close = std::string::npos;
    for (std::size_t i = open; i < pattern.size(); i = next(i)) {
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
    for (std::size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (c == '\\' && i + 1 < body.size()) {
            cur += c;
            cur += body[++i];
            continue;
        }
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

// A pattern ready to be matched against many paths.
class Glob {
public:
    explicit Glob(const std::string& pattern) {
        expandBraces(prepareGlob(pattern), m_alternatives);
    }
    bool matches(const std::string& text) const {
        return std::any_of(m_alternatives.begin(), m_alternatives.end(),
                           [&](const std::string& pat) {
                               return wildMatch(pat.c_str(), text.c_str());
                           });
    }

private:
    std::vector<std::string> m_alternatives;
};

bool contains(const std::string& letters, char c) {
    return letters.find(c) != std::string::npos;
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

// Does this profile's name (or attachment) equal the denied profile string?
bool profileNameMatches(const Profile& p, const std::string& name) {
    return p.name == name || (!p.attachment.empty() && p.attachment == name);
}

// A ptrace/signal rule's argument string (everything after the keyword) split
// into its access modes and optional peer.
struct PeerRuleParts {
    std::vector<std::string> modes; // read/readby/trace/tracedby, send/receive...
    std::string              peer;  // value of peer= (a glob), quotes removed
    bool                     hasPeer = false;
};

// Parse "readby peer=/opt/zoom/zoom" or "(read, trace) peer=..." into its
// modes and peer. Parens, commas and quotes are punctuation; a backslash
// escapes the next character (aa-tools write a profile name's literal '*' as
// '\*') and is kept for globMatch. `set=`/`label=` qualifiers are not access
// modes and are ignored.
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
                out.peer += raw[k];
                if (raw[k] == '\\' && k + 1 < raw.size())
                    out.peer += raw[++k];
            }
            out.hasPeer = true;
        } else if (tok.rfind("set=", 0) != 0 && tok.rfind("label=", 0) != 0) {
            out.modes.push_back(tok);
        }
        tok.clear();
    };
    bool quoted = false;
    int braces = 0; // {a,b} in a peer is one word
    for (std::size_t k = 0; k < arg.size(); ++k) {
        const char c = arg[k];
        if (c == '\\' && k + 1 < arg.size()) {
            tok += c;
            tok += arg[++k];
            continue;
        }
        if (c == '"')
            quoted = !quoted;
        else if (!quoted && c == '{')
            ++braces;
        else if (!quoted && c == '}')
            --braces;
        if (!quoted && braces <= 0 &&
            (c == '(' || c == ')' || c == ',' ||
             std::isspace(static_cast<unsigned char>(c))))
            commit();
        else
            tok += c;
    }
    commit();
    return out;
}

// Does a mode written in a ptrace/signal rule grant `mode` as the kernel logs
// it? Rules may use r, w, rw, read and write for the modes a process uses on
// its peer: read and trace for ptrace, receive and send for signal.
bool peerModeGrants(RuleKind kind, const std::string& written, const std::string& mode) {
    if (written == mode)
        return true;
    const bool ptrace = kind == RuleKind::Ptrace;
    if (mode == (ptrace ? "read" : "receive"))
        return written == "r" || written == "rw" || written == "read";
    if (mode == (ptrace ? "trace" : "send"))
        return written == "w" || written == "rw" || written == "write";
    return false;
}

// Does a ptrace/signal rule mediate this access? Match the access mode (a rule
// with no modes covers every mode) and the peer (a rule with no peer covers
// every peer; otherwise the rule's peer glob must match the denied peer).
bool peerRuleMatches(const Rule& r, const Denial& d, const std::string& mode) {
    const PeerRuleParts parts = parsePeerRule(r.target);
    if (!parts.modes.empty() && !mode.empty() &&
        std::none_of(parts.modes.begin(), parts.modes.end(),
                     [&](const std::string& m) { return peerModeGrants(r.kind, m, mode); }))
        return false;
    if (parts.hasPeer &&
        (d.target.empty() || !globMatch(parts.peer, d.target)))
        return false;
    return true;
}

// How an exec permission runs the program: "ix", "Px", "cux -> name"...
struct ExecMode {
    std::string text;       // as written; empty: a bare `x` (deny rules)
    std::string transition; // "-> <profile>" of the rule, if any

    // Whether environment scrubbing is off ("unsafe"): lower case p, c, u.
    bool unsafe() const { return text.find_first_of("pcu") != std::string::npos; }
    std::string rule() const {
        return transition.empty() ? text : text + " -> " + transition;
    }
    // The kernel lets a link name be executed only as its target is: the same
    // mode, and without scrubbing only if the target's is (xindex_is_subset).
    bool allowedBy(const ExecMode& target) const {
        auto type = [](const std::string& mode) {
            std::string t;
            for (char c : mode)
                t += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            std::sort(t.begin(), t.end());
            return t;
        };
        return type(text) == type(target.text) && transition == target.transition &&
               (!unsafe() || target.unsafe());
    }
};

// A file or link rule, as apparmor_parser reads it.
struct FileRule {
    const Rule* rule;
    Glob        path;
    std::string pathText;
    // Letters of "rwalkmx": `w` also gives `a`, an inherit mode (ix, pix...)
    // also gives `m`. A rule without permissions covers all of them.
    std::string perms;
    ExecMode    exec;             // when perms has 'x'
    bool        concrete = false; // no wildcards: its exec mode wins
    bool        everything = false; // names no permissions: covers any access
    // For a rule that allows (or denies) links with this name, the targets it
    // applies to; any target when empty.
    std::optional<Glob> linkTarget;
    // Such a rule asks for the link subset check: `link subset`, or `l` in a
    // file rule that names no target.
    bool subset = false;

    bool links() const { return contains(perms, 'l'); }
    bool linksTo(const std::string& target) const {
        return links() && (!linkTarget || linkTarget->matches(target));
    }
    bool applies(const std::string& to, bool owner) const {
        return (!rule->owner || owner) && path.matches(to);
    }
};

// Split a rule's text on whitespace; quotes group and are removed, backslash
// escapes are kept (globMatch understands them).
std::vector<std::string> ruleTokens(const std::string& text) {
    std::vector<std::string> tokens;
    std::string tok;
    bool quoted = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\\' && i + 1 < text.size()) {
            tok += c;
            tok += text[++i];
        } else if (c == '"') {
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
    return tokens;
}

// Read a rule as a file or link rule; nullopt if it is of another kind.
std::optional<FileRule> parseFileRule(const Rule& r) {
    if (r.kind != RuleKind::File && r.kind != RuleKind::Link && r.kind != RuleKind::Other)
        return std::nullopt;
    const std::vector<std::string> tokens = ruleTokens(r.raw);
    std::size_t i = 0;
    auto at = [&](std::size_t k) { return k < tokens.size() ? tokens[k] : std::string(); };
    auto take = [&](const char* word) {
        if (at(i) != word)
            return false;
        ++i;
        return true;
    };
    while (take("audit") || take("deny") || take("allow") || take("owner"))
        ;

    std::string path, perms, arrow;
    bool subset = false;
    bool pathFirst = false; // `/path perms -> x`: x is a profile, never a link target
    auto takeArrow = [&] {
        if (take("->"))
            arrow = at(i);
    };
    if (take("link")) {
        subset = take("subset");
        path = at(i++);
        perms = "l";
        takeArrow();
        if (arrow.empty())
            return std::nullopt;
    } else {
        const bool file = take("file");
        if (file && i == tokens.size()) { // `file,`: everything
            path = "/{**,}";
            perms = "rwlkmix";
        } else {
            if (!take("unsafe"))
                take("safe");
            const std::string first = at(i);
            if (first.empty())
                return std::nullopt;
            if (first[0] == '/' || first.starts_with("@{")) {
                path = first;
                pathFirst = true;
                ++i;
                if (at(i) != "->")
                    perms = at(i++);
            } else if (first.find_first_not_of("rwalkmxipcuPCU") == std::string::npos &&
                       i + 1 < tokens.size()) { // permissions first: `rw /path,`
                perms = first;
                ++i;
                subset = take("subset");
                path = at(i++);
            } else {
                return std::nullopt;
            }
            takeArrow();
        }
    }

    FileRule out{.rule = &r, .path = Glob(path), .pathText = path, .perms = {}, .exec = {},
                 .linkTarget = std::nullopt};
    out.concrete = path.find_first_of("*?{[") == std::string::npos;
    out.everything = perms.empty();
    auto add = [&](char c) {
        if (!contains(out.perms, c))
            out.perms += c;
    };
    for (char c : perms.empty() ? std::string("rwalkmx") : perms) {
        switch (c) {
        case 'r': case 'a': case 'l': case 'k': case 'm': add(c); break;
        case 'w': add('w'); add('a'); break;
        case 'x': add('x'); break;
        default:  out.exec.text += c; break; // the letters of an exec mode
        }
    }
    if (!out.exec.text.empty()) {
        if (contains(out.exec.text, 'i'))
            add('m');
        out.exec.text += 'x';
    }
    if (out.links() && !pathFirst && !arrow.empty()) {
        out.linkTarget.emplace(arrow);
        out.subset = subset;
    } else {
        out.subset = out.links();
        out.exec.transition = arrow;
    }
    return out;
}

// What the rules of a profile give a process on one path.
struct FileAccess {
    std::string perms;  // letters of "rwalkmx" allowed and not denied
    std::string denied; // letters taken away by deny rules
    ExecMode    exec;   // when perms has 'x'
};

// How the rules of a profile decide on a hard link.
struct LinkAccess {
    const Rule* rule = nullptr;         // allows this name for this target
    std::vector<const FileRule*> tests; // allow it, but ask for the subset check
    FileAccess name;                    // the new name
    FileAccess target;                  // the existing file
    bool execDiffers = false; // both are executable, but in different modes
    std::string missing;      // letters the name has and the target lacks
};

// The rules of a profile, ready to be matched against many events.
class ProfileRules {
public:
    explicit ProfileRules(const Profile& p) : m_profile(p) {
        for (const auto& r : p.rules)
            if (auto f = parseFileRule(r))
                m_files.push_back(std::move(*f));
    }

    const Profile& profile() const { return m_profile; }

    FileAccess fileAccess(const std::string& path, bool owner) const {
        FileAccess out;
        const FileRule* exec = nullptr;
        for (const auto& f : m_files) {
            if (!f.applies(path, owner))
                continue;
            std::string& letters =
                f.rule->decision == Decision::Deny ? out.denied : out.perms;
            for (char c : f.perms)
                if (!contains(letters, c))
                    letters += c;
            if (f.rule->decision == Decision::Allow && contains(f.perms, 'x') &&
                (!exec || (f.concrete && !exec->concrete)))
                exec = &f;
        }
        std::erase_if(out.perms, [&](char c) { return contains(out.denied, c); });
        if (exec && contains(out.perms, 'x'))
            out.exec = exec->exec;
        return out;
    }

    // The allow (deny) rules that give (take) any of `letters` on `path`.
    std::vector<const FileRule*> rulesFor(const std::string& path, bool owner,
                                          Decision decision,
                                          const std::string& letters) const {
        std::vector<const FileRule*> out;
        for (const auto& f : m_files)
            if (f.rule->decision == decision && masksOverlap(f.perms, letters) &&
                f.applies(path, owner))
                out.push_back(&f);
        return out;
    }

    // A `link` rule, or a file rule with `l`, of the wanted decision that
    // covers a hard link; one that asks for no subset check is preferred.
    const Rule* linkRule(const Denial& d, Decision want) const {
        const FileRule* found = nullptr;
        for (const auto& f : m_files)
            if (f.rule->decision == want && f.linksTo(d.linkTarget) &&
                f.applies(d.target, d.owner) && (!found || (found->subset && !f.subset)))
                found = &f;
        return found ? found->rule : nullptr;
    }

    LinkAccess linkAccess(const Denial& d) const {
        LinkAccess out;
        out.name = fileAccess(d.target, d.owner);
        out.target = fileAccess(d.linkTarget, d.owner);
        if (!linkRule(d, Decision::Deny))
            out.rule = linkRule(d, Decision::Allow);
        if (out.rule)
            for (const auto& f : m_files)
                if (f.rule->decision == Decision::Allow && f.subset &&
                    f.linksTo(d.linkTarget) && f.applies(d.target, d.owner))
                    out.tests.push_back(&f);
        for (char c : out.name.perms)
            if (c != 'l' && !contains(out.target.perms, c))
                out.missing += c;
        if (contains(out.name.perms, 'x') && contains(out.target.perms, 'x') &&
            !out.name.exec.allowedBy(out.target.exec)) {
            out.execDiffers = true;
            out.missing += 'x';
        }
        return out;
    }

    const std::vector<FileRule>& files() const { return m_files; }

private:
    const Profile&        m_profile;
    std::vector<FileRule> m_files;
};

// Does a capability rule cover this capability?
bool capabilityRuleMatches(const Rule& r, const std::string& name) {
    const std::vector<std::string> names = capabilitiesOf(r);
    return names.empty() || std::ranges::find(names, name) != names.end();
}

// Find the first rule in `rules` of the wanted decision that mediates `d`.
// `effMask` is the access mask to test (the denied mask for denials, the
// requested mask for allows): file-rule permissions for file rules, the access
// mode for ptrace/signal rules. Shared by the correlation passes and the
// per-rule hit counter so they always agree.
const Rule* firstMatchingRule(const ProfileRules& rules, const Denial& d,
                              Decision want, const std::string& effMask) {
    // A hard link: a rule for the pair first, then file rules as before.
    if (isLinkDenial(d))
        if (const Rule* r = rules.linkRule(d, want))
            return r;
    const RuleKind wantKind = ruleKindFor(d);
    if (wantKind == RuleKind::File) {
        // An owner-conditional rule only matches an owner-conditional access;
        // a plain rule matches both. A perm-less rule (e.g. `deny <path>,`)
        // covers everything; otherwise the mask (normalized to rule
        // permissions) must overlap.
        const std::string mask = normalizeFilePerms(effMask);
        for (const auto& f : rules.files())
            if (f.rule->decision == want && f.rule->kind != RuleKind::Link &&
                (f.everything || masksOverlap(f.perms, mask)) &&
                f.applies(d.target, d.owner))
                return f.rule;
        return nullptr;
    }
    for (const auto& r : rules.profile().rules) {
        if (r.decision != want || r.kind != wantKind)
            continue;
        // Match the peer and access mode, not just the rule kind, so an
        // unrelated `deny ptrace ... peer=X` does not swallow a denial whose
        // peer is Y.
        if ((wantKind == RuleKind::Ptrace || wantKind == RuleKind::Signal) &&
            !peerRuleMatches(r, d, effMask))
            continue;
        if (wantKind == RuleKind::Capability && !capabilityRuleMatches(r, d.target))
            continue;
        return &r;
    }
    return nullptr;
}

// For a denial other than a hard link: the first allow rule in `rules` when
// the allow rules cover the whole denied access, else nullptr. Stricter than
// firstMatchingRule, because a denial the file only partly allows still needs
// a rule: every denied file permission must be granted ('a' also by 'w'); and
// a signal rule limited to a signal set does not count, since the group's
// signals are not known. A capability has no mask: it is allowed or not. Other
// classes are never covered.
const Rule* allowRuleCovering(const ProfileRules& rules, const Denial& d) {
    const RuleKind kind = ruleKindFor(d);
    if (kind == RuleKind::Capability)
        return firstMatchingRule(rules, d, Decision::Allow, "");
    if (d.deniedMask.empty())
        return nullptr;
    switch (kind) {
    case RuleKind::File: {
        const Rule* first = nullptr;
        for (char c : normalizeFilePerms(d.deniedMask)) {
            const Rule* r =
                firstMatchingRule(rules, d, Decision::Allow, std::string(1, c));
            if (!r)
                return nullptr;
            if (!first)
                first = r;
        }
        return first;
    }
    case RuleKind::Ptrace:
        return firstMatchingRule(rules, d, Decision::Allow, d.deniedMask);
    case RuleKind::Signal:
        for (const auto& r : rules.profile().rules)
            if (r.decision == Decision::Allow && r.kind == RuleKind::Signal &&
                r.target.find("set=") == std::string::npos &&
                peerRuleMatches(r, d, d.deniedMask))
                return &r;
        return nullptr;
    default:
        return nullptr;
    }
}

std::vector<std::string> rawTexts(const std::vector<const FileRule*>& rules) {
    std::vector<std::string> out;
    for (const FileRule* f : rules)
        out.push_back(f->rule->raw);
    return out;
}

// The allow rule that already covers `path` most closely (the longest text
// before its first wildcard), as the place to add permissions to.
const Rule* closestRule(const ProfileRules& rules, const std::string& path, bool owner) {
    const FileRule* best = nullptr;
    auto literal = [](const FileRule& f) {
        return std::min(f.pathText.find_first_of("*?{["), f.pathText.size());
    };
    for (const FileRule* f : rules.rulesFor(path, owner, Decision::Allow, "rwakmx"))
        if (!best || literal(*f) > literal(*best))
            best = f;
    return best ? best->rule : nullptr;
}

// Judge a hard-link denial that no deny rule explains against the profile
// file: fills in the group's correlation and what goes with it.
void correlateLink(DenialGroup& g, const ProfileRules& rules) {
    const Denial& d = g.sample;
    const LinkAccess link = rules.linkAccess(d);
    // Rules in included files are not known here.
    const bool includes = !rules.profile().includeLines.empty();
    // The kernel got as far as the subset check, so the profile it used had a
    // rule for the pair; if the file has none, an included file may.
    const bool refused = isLinkSubsetDenial(d);
    if (!link.rule && !(refused && includes)) {
        g.correlation = Correlation::Implicit;
        return;
    }

    // What the target lacks: as the file is now and, unless the file shows
    // otherwise, as the kernel said.
    std::string missing = link.missing;
    if (refused)
        for (char c : normalizeFilePerms(d.deniedMask))
            if (!contains(missing, c) && !contains(link.target.perms, c) &&
                (includes || contains(link.name.perms, c)))
                missing += c;
    if (contains(missing, 'w'))
        std::erase(missing, 'a');
    // The kernel said that both have `x`, in different modes, and the rule
    // for one of them is not in the file itself.
    const bool modeUnknown =
        refused && includes && d.info.find("not subset") != std::string::npos &&
        !(contains(link.name.perms, 'x') && contains(link.target.perms, 'x'));
    if (modeUnknown && !contains(missing, 'x'))
        missing += 'x';

    const bool checked = !link.tests.empty() || (refused && includes);
    if (!checked || missing.empty()) {
        const Rule* by = link.rule;
        if (refused && checked) // name the rule that makes the check pass
            if (const auto on = rules.rulesFor(d.linkTarget, d.owner, Decision::Allow,
                                               normalizeFilePerms(d.deniedMask));
                !on.empty())
                by = on.front()->rule;
        g.correlation = by ? Correlation::AllowedInFile : Correlation::Implicit;
        if (by)
            g.matchedRule = by->raw;
        return;
    }

    g.correlation = Correlation::LinkSubset;
    if (const Rule* r = closestRule(rules, d.linkTarget, d.owner))
        g.matchedRule = r->raw;
    LinkSubset info;
    info.execDiffers = link.execDiffers || modeUnknown;
    info.nameRules = rawTexts(rules.rulesFor(d.target, d.owner, Decision::Allow, missing));
    info.testRules = rawTexts(link.tests);
    info.targetDenyRules =
        rawTexts(rules.rulesFor(d.linkTarget, d.owner, Decision::Deny, missing));

    const bool exec = contains(missing, 'x');
    const std::string mode = exec && !link.name.exec.text.empty() ? link.name.exec.rule() : "";
    for (char c : missing)
        if (c != 'x')
            info.missing += c;
    if (exec)
        info.missing += mode.empty() ? "x" : mode;

    // The permissions that make the check pass: exactly the missing ones, in
    // the name's own exec mode (the kernel accepts no other). `r` goes with an
    // exec mode, as in buildRule, when the target has it already. Nothing can
    // be added to the target when a deny rule takes it away or when it has
    // another exec mode.
    if (!info.execDiffers && info.targetDenyRules.empty()) {
        if (contains(missing, 'm'))
            info.grant += 'm';
        if (contains(missing, 'r') || (exec && contains(link.name.perms, 'r')))
            info.grant += 'r';
        for (char c : missing)
            if (c != 'm' && c != 'r' && c != 'x')
                info.grant += c;
        if (exec)
            info.grant += mode.empty() ? "ix" : mode;
    }
    g.linkSubset = std::move(info);
}

} // namespace

const char* correlationName(Correlation c) {
    switch (c) {
    case Correlation::Unknown:       return "profile not loaded";
    case Correlation::ExplicitDeny:  return "explicit deny rule";
    case Correlation::Implicit:      return "implicit (no allow)";
    case Correlation::LinkSubset:    return "link subset check";
    case Correlation::AllowedInFile: return "allowed by rule";
    case Correlation::AllowedByRule: return "allowed by rule";
    case Correlation::ComplainOnly:  return "complain-mode only";
    }
    return "";
}

namespace {
std::string localTime(double epoch) {
    const std::time_t secs = static_cast<std::time_t>(epoch);
    std::tm tm{};
    localtime_r(&secs, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

// "    <rule>," on a line of its own, for each rule.
std::string ruleLines(const std::vector<std::string>& rules) {
    std::string out;
    for (const auto& r : rules)
        out += "    " + r + ",\n";
    return out;
}

std::string explainLinkSubset(const DenialGroup& g) {
    const LinkSubset& s = *g.linkSubset;
    std::string out =
        "This is a hard link, and the link subset check refuses it: a rule allows the\n"
        "link, but the new name would then have permissions that its target does not\n"
        "have. ";
    out += isLinkSubsetDenial(g.sample)
               ? "The denied mask lists those.\n\n"
               : "(The kernel denied it because no rule allowed the link at all; the\n"
                 "file has one now, but this check would still refuse it.)\n\n";
    out += s.execDiffers
               ? "Name and target are executable in different modes: " + s.missing + " for the name.\n"
               : "The target lacks: " + s.missing + "\n";
    if (!s.nameRules.empty())
        out += "\nThe new name has more because of:\n" + ruleLines(s.nameRules);
    if (!s.testRules.empty())
        out += "\nThe check is made because of (`l` in a file rule, or `link subset`):\n" +
               ruleLines(s.testRules);
    if (s.nameRules.empty() || s.testRules.empty())
        out += "\nThe profile file itself does not show all the rules involved; look in the\n"
               "files it includes.\n";
    if (!s.targetDenyRules.empty())
        out += "\nThe target cannot get it as long as this denies it:\n" +
               ruleLines(s.targetDenyRules);

    out += "\nAnother link rule does not help, since permissions of all matching rules add\n"
           "up, and neither does restarting the program. Either of these does:\n";
    if (!s.grant.empty())
        out += "  - Give the target the missing permissions, in the exec mode of the new\n"
               "    name if `x` is one of them. Allow suggests such a rule (" + s.grant + ").\n";
    else
        out += "  - Change the rules for the name or for the target, so that the name has\n"
               "    nothing the target lacks" +
               std::string(s.execDiffers ? " and both have the same exec mode" : "") + ".\n";
    out += "  - Take `l` (or `subset`) out of the rules that ask for the check, and allow\n"
           "    the link with `link <name> -> <target>,` alone. Then the new name may have\n"
           "    more permissions than the target.\n";
    return out;
}

// Was this the check on the process that is read or traced? That is the one
// case where the kernel can use an older version of a profile than the loaded
// one: apparmor_ptrace_access_check takes that task's label as it is, while
// the other checks ask for the newest version of it.
bool checkedAsTracee(const Denial& d) {
    return (d.klass == "ptrace" || d.operation == "ptrace") &&
           (d.deniedMask == "readby" || d.deniedMask == "tracedby");
}

std::string explainAllowedInFile(const DenialGroup& g) {
    const Denial& d = g.sample;
    const bool traced = checkedAsTracee(d);
    const std::string restart =
        "the process that was read or traced still has an older version:\n"
        "the kernel checks it against the version that process holds, and it gets the\n"
        "newest one only when it does something itself that AppArmor checks. Restart\n"
        "the program that runs under\n    " + d.profile + "\n"
        "(the process named above is the one that reads or traces it).\n";

    std::string out = "The profile file allows this access, by this rule:\n" +
                      ruleLines({g.matchedRule}) + "\n";
    switch (fileTiming(g)) {
    case FileTiming::ChangedSince:
        out += "The file was changed (" + localTime(g.fileChanged) +
               ") after the last of these denials, so the\n"
               "rule may be newer than they are. If so, nothing more is needed once the\n"
               "profile is reloaded.\n";
        if (traced)
            out += "\nIf it is denied again after that, " + restart;
        break;
    case FileTiming::UnchangedSince:
    case FileTiming::Unknown:
        out += fileTiming(g) == FileTiming::UnchangedSince
                   ? "The file has not been changed since " + localTime(g.fileChanged) +
                         ", before the last of these\ndenials, so the kernel used another "
                         "version of the profile than the file.\n"
                   : std::string("When it denied this, the kernel used another version of the "
                                 "profile than the\nfile, perhaps from before the rule was "
                                 "added.\n");
        if (traced)
            out += "Either the profile was not reloaded after the rule was added, or\n" + restart;
        else
            out += "Most likely the profile was not reloaded after the rule was added.\n";
        break;
    }
    if (!traced)
        out += "\nA reloaded profile applies to running programs at once, so restarting the\n"
               "program is not what is missing. If it is denied again after a reload, look for\n"
               "a `deny` rule in the files the profile includes: they are not read here.\n";
    return out;
}
} // namespace

FileTiming fileTiming(const DenialGroup& g) {
    if (g.fileChanged <= 0.0 || g.lastSeen <= 0.0)
        return FileTiming::Unknown;
    return g.lastSeen < g.fileChanged ? FileTiming::ChangedSince
                                      : FileTiming::UnchangedSince;
}

std::string kindText(const DenialGroup& g) {
    std::string out = correlationName(g.correlation);
    if (g.correlation == Correlation::LinkSubset && g.linkSubset)
        out += g.linkSubset->execDiffers ? " (exec modes differ)"
                                         : " (target lacks " + g.linkSubset->missing + ")";
    else if (g.correlation == Correlation::AllowedInFile)
        switch (fileTiming(g)) {
        case FileTiming::ChangedSince:   out += " (file changed since)"; break;
        case FileTiming::UnchangedSince: out += " (older version in use)"; break;
        case FileTiming::Unknown:        break;
        }
    return out;
}

std::string explain(const DenialGroup& g) {
    if (g.linkSubset)
        return explainLinkSubset(g);
    if (g.correlation == Correlation::AllowedInFile)
        return explainAllowedInFile(g);
    return {};
}

std::string explainShort(const DenialGroup& g) {
    if (g.linkSubset) {
        const LinkSubset& s = *g.linkSubset;
        std::string out =
            "The link subset check refuses this hard link: its target must have every "
            "permission the new name has, in the same exec mode. ";
        if (s.execDiffers)
            return out + "Both are executable, but in different modes (" + s.missing +
                   " for the name).";
        out += "It lacks " + s.missing + '.';
        if (!s.targetDenyRules.empty())
            return out + " A deny rule takes it away: " + s.targetDenyRules.front() + ',';
        return out + " A rule for the target must add " + s.grant + '.';
    }
    if (g.correlation != Correlation::AllowedInFile)
        return {};
    std::string out;
    if (fileTiming(g) == FileTiming::ChangedSince) {
        out = "The file was changed after the last of these denials, so the rule may be "
              "newer than they are; then reloading the profile is enough.";
        if (checkedAsTracee(g.sample))
            out += " If it is denied again, restart the program that runs under " +
                   g.sample.profile + '.';
        return out;
    }
    out = "The kernel used another version of the profile than the file. Reload the "
          "profile if that was not done";
    if (checkedAsTracee(g.sample))
        out += "; if it was, the program that runs under " + g.sample.profile +
               " still has the older version: restart it";
    return out + '.';
}

bool globMatch(const std::string& pattern, const std::string& text) {
    return Glob(pattern).matches(text);
}

namespace {
// Capability names by number, as in <linux/capability.h> (part of the kernel's
// ABI) and as apparmor_parser writes them.
constexpr const char* kCapabilityNames[] = {
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
    "setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service",
    "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
    "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
    "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
    "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
};

// The capability a "capable" record is about, for Denial::target.
std::string capabilityTarget(const audit::Record& avc) {
    if (std::string name = strOr(avc.get("capname")); !name.empty())
        return name;
    const std::string number = strOr(avc.get("capability"));
    if (number.empty())
        return {};
    std::size_t n = 0;
    const char* end = number.data() + number.size();
    const auto [ptr, ec] = std::from_chars(number.data(), end, n);
    if (ec == std::errc() && ptr == end && n < std::size(kCapabilityNames))
        return kCapabilityNames[n];
    return "capability " + number;
}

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
    d.info = strOr(avc->get("info"));
    d.comm = strOr(avc->getResolved("comm"));
    d.pid = strOr(avc->get("pid"));
    d.timestamp = event.timestamp;

    if (isCapabilityDenial(d))
        d.target = capabilityTarget(*avc);
    else if (auto name = avc->get("name"))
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

RuleKind ruleKindFor(const Denial& d) {
    // Class/operation wins; the '/' path heuristic is only a fallback, because
    // a ptrace/signal peer can itself be a path.
    if (d.klass == "file")
        return RuleKind::File;
    if (d.operation == "ptrace" || d.klass == "ptrace")
        return RuleKind::Ptrace;
    if (d.operation == "signal" || d.klass == "signal")
        return RuleKind::Signal;
    if (isCapabilityDenial(d))
        return RuleKind::Capability;
    if (!d.target.empty() && d.target[0] == '/')
        return RuleKind::File;
    return RuleKind::Other;
}

bool isCapabilityDenial(const Denial& d) {
    // Kernels that do not log a class still log the operation.
    return d.klass == "cap" || d.operation == "capable";
}

bool isCapabilityName(const std::string& name) {
    return !name.empty() && std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || c == '_';
    });
}

std::vector<std::string> capabilitiesOf(const Rule& rule) {
    return ruleTokens(rule.target);
}

bool isLinkDenial(const Denial& d) {
    return d.operation == "link" && !d.linkTarget.empty() && !d.target.empty();
}

bool isLinkSubsetDenial(const Denial& d) {
    return isLinkDenial(d) && !d.deniedMask.empty() && !contains(d.deniedMask, 'l');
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
                                d.target + '\x1f' + d.linkTarget + '\x1f' +
                                d.deniedMask + '\x1f' +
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

namespace {
// The prepared rules of the profiles that groups refer to, by profile.
class RulesCache {
public:
    const ProfileRules& of(const Profile& p) {
        return m_rules.try_emplace(&p, p).first->second;
    }

private:
    std::map<const Profile*, ProfileRules> m_rules;
};
} // namespace

void correlate(std::vector<DenialGroup>& groups,
               const std::vector<Profile>& profiles) {
    RulesCache cache;
    for (auto& g : groups) {
        const Profile* prof = findProfile(profiles, g.sample.profile);
        if (!prof) {
            g.correlation = Correlation::Unknown;
            continue;
        }
        g.profileFile = prof->sourceFile;
        g.fileChanged = prof->sourceMtime;
        const ProfileRules& rules = cache.of(*prof);

        // A link refused by the subset check: only a rule that denies the
        // pair would explain it, not one for permissions on the new name.
        const Rule* deny =
            isLinkSubsetDenial(g.sample)
                ? rules.linkRule(g.sample, Decision::Deny)
                : firstMatchingRule(rules, g.sample, Decision::Deny, g.sample.deniedMask);
        if (deny) {
            g.correlation = Correlation::ExplicitDeny;
            g.matchedRule = deny->raw;
        } else if (isLinkDenial(g.sample)) {
            correlateLink(g, rules);
        } else if (const Rule* allow = allowRuleCovering(rules, g.sample)) {
            // The file allows it, yet the kernel denied it: it used another
            // version of the profile.
            g.correlation = Correlation::AllowedInFile;
            g.matchedRule = allow->raw;
        } else {
            g.correlation = Correlation::Implicit;
        }
    }
}

void correlateAllows(std::vector<DenialGroup>& groups,
                     const std::vector<Profile>& profiles) {
    RulesCache cache;
    for (auto& g : groups) {
        const Profile* prof = findProfile(profiles, g.sample.profile);
        if (!prof) {
            g.correlation = Correlation::Unknown;
            continue;
        }
        g.profileFile = prof->sourceFile;
        g.fileChanged = prof->sourceMtime;
        const ProfileRules& rules = cache.of(*prof);

        // In complain mode the kernel logs a link that the subset check would
        // refuse: a rule for the pair alone does not allow it.
        if (isLinkSubsetDenial(g.sample) && prof->complain()) {
            correlateLink(g, rules);
            g.correlation = g.correlation == Correlation::AllowedInFile
                                ? Correlation::AllowedByRule
                                : Correlation::ComplainOnly;
            continue;
        }

        const std::string mask = g.sample.requestedMask.empty()
                                     ? g.sample.deniedMask
                                     : g.sample.requestedMask;
        const Rule* match =
            firstMatchingRule(rules, g.sample, Decision::Allow, mask);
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
    const ProfileRules rules(profile);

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
        // No deny rule makes the kernel refuse a link in the subset check.
        if (!isLinkSubsetDenial(d))
            bump(firstMatchingRule(rules, d, Decision::Deny, d.deniedMask),
                 d.timestamp);
    }
    for (const auto& a : allows) {
        if (!profileNameMatches(profile, a.profile))
            continue;
        const std::string mask =
            a.requestedMask.empty() ? a.deniedMask : a.requestedMask;
        bump(firstMatchingRule(rules, a, Decision::Allow, mask), a.timestamp);
    }
    return hits;
}

} // namespace apparmor
