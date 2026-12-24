#include "AppArmorEditor.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace apparmor {
namespace {

const Profile* findProfileExact(const std::vector<Profile>& profiles,
                                const std::string& name) {
    for (const auto& p : profiles) {
        if (p.name == name || (!p.attachment.empty() && p.attachment == name))
            return &p;
        if (const Profile* c = findProfileExact(p.children, name))
            return c;
    }
    return nullptr;
}

// A child profile or hat by its path below `children`: "child" or
// "child//grandchild" (hats without their '^', as the kernel names them).
const Profile* findChildPath(const std::vector<Profile>& children,
                             std::string_view path) {
    const auto sep = path.find("//");
    const std::string_view head = path.substr(0, sep);
    for (const auto& c : children) {
        std::string_view own = c.name;
        if (own.starts_with('^'))
            own.remove_prefix(1);
        if (own != head)
            continue;
        if (sep == std::string_view::npos)
            return &c;
        if (const Profile* d = findChildPath(c.children, path.substr(sep + 2)))
            return d;
    }
    return nullptr;
}

// A profile by name or attachment, at any depth; or a child profile or hat
// named as the kernel does, parent//child.
const Profile* findProfile(const std::vector<Profile>& profiles,
                           const std::string& name) {
    if (const Profile* p = findProfileExact(profiles, name))
        return p;
    const auto sep = name.find("//");
    if (sep == std::string::npos || sep == 0)
        return nullptr;
    const std::string parent = name.substr(0, sep);
    for (const auto& p : profiles)
        if (p.name == parent)
            if (const Profile* c =
                    findChildPath(p.children, std::string_view(name).substr(sep + 2)))
                return c;
    return nullptr;
}

std::string readFile(const std::string& path, bool& ok) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        ok = false;
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    ok = true;
    return ss.str();
}

bool isAllSpace(std::string_view s) {
    for (char c : s)
        if (c != ' ' && c != '\t')
            return false;
    return true;
}

// Quote an AppArmor value that contains whitespace; leave it bare otherwise.
std::string maybeQuote(const std::string& s) {
    if (s.find_first_of(" \t") != std::string::npos)
        return '"' + s + '"';
    return s;
}

// peer= values are profile NAMES to be matched literally, not globs. A profile
// name routinely contains a literal '*' (its attachment glob is used as the
// name); an unescaped '*' in the rule is a wildcard and the kernel does NOT
// match it against that literal '*', so the access stays denied. So escape AARE
// metacharacters (as aa-logprof does: peer=/home/\*/...) and quote only when the
// name contains whitespace. The special "unconfined" keyword is emitted bare.
std::string peerToken(const std::string& peer) {
    if (peer.empty() || peer == "unconfined")
        return peer;
    return escapePeerLabel(peer);
}

// Crash-safe replace: write `content` to a temp file in the same directory,
// fsync it, verify the bytes, preserve permissions, then atomically rename it
// over `file`. The original is never modified in place. Returns false (with
// `err` set) on any failure, leaving the original untouched.
bool atomicReplace(const std::string& file, const std::string& content,
                   std::string& err) {
    namespace fs = std::filesystem;
    const fs::path target(file);
    const fs::path tmp =
        target.parent_path() /
        (target.filename().string() + ".aatmp." + std::to_string(::getpid()));

    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        err = "Cannot create temp file " + tmp.string() + ": " +
              std::strerror(errno);
        return false;
    }
    auto fail = [&](const std::string& msg) {
        ::close(fd);
        ::unlink(tmp.c_str());
        err = msg;
        return false;
    };

    std::size_t written = 0;
    while (written < content.size()) {
        ssize_t n =
            ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return fail(std::string("write failed: ") + std::strerror(errno));
        }
        written += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0)
        return fail(std::string("fsync failed: ") + std::strerror(errno));

    struct stat st{};
    if (::stat(file.c_str(), &st) == 0)
        ::fchmod(fd, st.st_mode & 0777);
    ::close(fd);

    // Verify the bytes on disk before replacing anything.
    bool vok = false;
    if (const std::string back = readFile(tmp.string(), vok);
        !vok || back != content) {
        ::unlink(tmp.c_str());
        err = "Verification of the temp file failed; file left unchanged";
        return false;
    }

    if (::rename(tmp.c_str(), file.c_str()) != 0) {
        const std::string msg =
            std::string("rename failed: ") + std::strerror(errno);
        ::unlink(tmp.c_str());
        err = msg;
        return false;
    }

    // Persist the directory entry so the rename survives a crash.
    if (int dfd = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY);
        dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

// A pending text edit on the original file: replace [start, end) with repl.
struct Edit {
    std::size_t start;
    std::size_t end;
    std::string repl;
};

// Parse a single rule's text (e.g. "/etc/foo rw,") into its structured form.
std::optional<Rule> parseSingleRule(const std::string& ruleText) {
    auto profs = parseText("profile __aa_tmp__ {\n" + ruleText + "\n}\n", "");
    if (profs.empty() || profs.front().rules.empty())
        return std::nullopt;
    return profs.front().rules.front();
}

// Permissions in `perms` that are not in `remove`, order preserved.
std::string subtractPerms(const std::string& perms, const std::string& remove) {
    std::string out;
    for (char c : perms)
        if (remove.find(c) == std::string::npos)
            out.push_back(c);
    return out;
}

// A target with no glob metacharacters; only such existing rules are safe to
// subsume, since "new pattern matches this exact path" is then sound coverage.
bool isConcretePath(const std::string& s) {
    return s.find_first_of("*?{}[]") == std::string::npos;
}

// Byte range [start, end) of a file rule's permission token in the source.
std::pair<std::size_t, std::size_t> locatePermsToken(const std::string& text,
                                                     const Rule& r) {
    std::vector<std::pair<std::size_t, std::size_t>> toks;
    std::size_t i = r.startOffset;
    const std::size_t n = std::min(r.endOffset, text.size());
    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(text[i])))
            ++i;
        const std::size_t s = i;
        while (i < n && !std::isspace(static_cast<unsigned char>(text[i])))
            ++i;
        if (i > s)
            toks.push_back({s, i});
    }
    std::size_t idx = 0;
    auto tok = [&](std::size_t k) {
        return text.substr(toks[k].first, toks[k].second - toks[k].first);
    };
    while (idx < toks.size()) {
        const std::string t = tok(idx);
        if (t == "audit" || t == "deny" || t == "allow" || t == "owner")
            ++idx;
        else
            break;
    }
    // idx -> path token, idx + 1 -> perms token.
    if (idx + 1 < toks.size())
        return toks[idx + 1];
    return {std::string::npos, std::string::npos};
}

// Whole-line byte range [start, end) containing a rule (incl. trailing newline).
std::pair<std::size_t, std::size_t> ruleLineRange(const std::string& text,
                                                  const Rule& r) {
    std::size_t ds = text.rfind('\n', r.startOffset);
    ds = (ds == std::string::npos) ? 0 : ds + 1;
    std::size_t de = text.find('\n', r.endOffset);
    de = (de == std::string::npos) ? text.size() : de + 1;
    return {ds, de};
}

// `[deny ][owner ]link <name> -> <target>,` for a hard-link denial.
std::string linkPairRule(const Denial& d, Decision decision) {
    return std::string(decision == Decision::Deny ? "deny " : "") +
           (d.owner ? "owner " : "") + "link " + maybeQuote(d.target) + " -> " +
           maybeQuote(d.linkTarget) + ',';
}

// `[owner ]<link target> <perms>,`: permissions for the existing file.
std::string linkTargetRule(const Denial& d, const std::string& perms) {
    return std::string(d.owner ? "owner " : "") + maybeQuote(d.linkTarget) + ' ' +
           perms + ',';
}

} // namespace

std::optional<std::string> buildRule(const DenialGroup& g, Decision decision) {
    const Denial& d = g.sample;
    if (!isLinkDenial(d))
        return buildRule(d, decision);
    if (decision == Decision::Deny || !g.linkSubset)
        return linkPairRule(d, decision);
    if (g.linkSubset->grant.empty())
        return std::nullopt;
    return linkTargetRule(d, g.linkSubset->grant);
}

std::optional<std::string> buildRule(const Denial& d, Decision decision) {
    const std::string prefix = (decision == Decision::Deny) ? "deny " : "";
    const std::string mask = !d.deniedMask.empty() ? d.deniedMask
                                                   : d.requestedMask;

    // A hard link. Refused by the link subset check, its target needs the
    // denied permissions (a rule for the new name would only widen the gap,
    // and a link rule matched already); otherwise the link needs a rule.
    if (isLinkDenial(d)) {
        if (decision == Decision::Deny || !isLinkSubsetDenial(d))
            return linkPairRule(d, decision);
        std::string perms = normalizeFilePerms(mask);
        if (std::erase(perms, 'x') > 0)
            perms += "ix";
        return linkTargetRule(d, perms);
    }

    switch (ruleKindFor(d)) {
    case RuleKind::File: {
        // The audit mask may carry letters ('c' create, 'd' delete) that are
        // not valid rule permissions; translate to a real permission string.
        std::string perms = normalizeFilePerms(mask);
        if (d.target.empty() || perms.empty())
            return std::nullopt;
        // An allow rule cannot grant a bare `x`: it needs an exec mode. Use
        // `ix` (inherit this profile), plus `m` and `r`, since an executable
        // is read and memory-mapped right after: "x" -> "mrix", "wx" ->
        // "mrwix". A deny rule takes a plain `x`.
        if (decision == Decision::Allow && perms.find('x') != std::string::npos) {
            std::string rest;
            for (char c : perms)
                if (c != 'x' && c != 'm' && c != 'r')
                    rest += c;
            perms = "mr" + rest + "ix";
        }
        // Qualifier order is `[deny] [owner] <path> <perms>,`. Emit `owner` when
        // the access was to a file the task owns (fsuid == ouid), matching the
        // tighter rule aa-logprof would suggest.
        const std::string ownerKw = d.owner ? "owner " : "";
        return prefix + ownerKw + maybeQuote(d.target) + ' ' + perms + ',';
    }
    case RuleKind::Ptrace: {
        std::string rule = prefix + "ptrace";
        if (!mask.empty())
            rule += " (" + mask + ")";
        if (!d.target.empty())
            rule += " peer=" + peerToken(d.target);
        return rule + ',';
    }
    case RuleKind::Signal: {
        std::string rule = prefix + "signal";
        if (!mask.empty())
            rule += " (" + mask + ")";
        if (!d.target.empty())
            rule += " peer=" + peerToken(d.target);
        return rule + ',';
    }
    case RuleKind::Capability:
        // The name comes from the log; anything else in it could add rules.
        if (!isCapabilityName(d.target))
            return std::nullopt;
        return prefix + "capability " + d.target + ',';
    default:
        return std::nullopt;
    }
}

std::string setOwnerQualifier(const std::string& ruleText, bool owner) {
    const std::size_t n = ruleText.size();
    auto isws = [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; };

    std::size_t scan = 0;
    while (scan < n && isws(ruleText[scan]))
        ++scan;
    const std::string indent = ruleText.substr(0, scan);

    // Walk the leading qualifiers, keeping audit/deny/allow in their original
    // order and dropping any existing owner (we re-add it from `owner`). The
    // body is whatever follows the qualifiers.
    std::vector<std::string> quals;
    std::size_t i = scan;
    std::size_t bodyStart = scan;
    while (i < n) {
        const std::size_t tokStart = i;
        while (i < n && !isws(ruleText[i]))
            ++i;
        const std::string tok = ruleText.substr(tokStart, i - tokStart);
        if (tok == "audit" || tok == "deny" || tok == "allow") {
            quals.push_back(tok);
        } else if (tok != "owner") {
            bodyStart = tokStart; // first non-qualifier token: the rule body
            break;
        }
        while (i < n && isws(ruleText[i]))
            ++i;
        bodyStart = i;
    }

    std::string out = indent;
    for (const auto& q : quals)
        out += q + ' ';
    if (owner)
        out += "owner ";
    out += ruleText.substr(bodyStart);
    return out;
}

bool ruleSupportsOwner(const std::string& ruleText) {
    auto r = parseSingleRule(ruleText);
    return r && (r->kind == RuleKind::File || r->kind == RuleKind::Link);
}

std::optional<std::string> buildPeerRule(const Denial& d, Decision decision) {
    const RuleKind k = ruleKindFor(d);
    if (k != RuleKind::Ptrace && k != RuleKind::Signal)
        return std::nullopt;
    // Need a confined peer (it becomes the rule's profile) and our own profile
    // (it becomes the rule's peer). An unconfined peer is not mediated.
    if (d.target.empty() || d.target == "unconfined" || d.profile.empty())
        return std::nullopt;

    const std::string mask =
        !d.deniedMask.empty() ? d.deniedMask : d.requestedMask;
    auto inverse = [](const std::string& m) -> std::string {
        if (m == "read")     return "readby";
        if (m == "readby")   return "read";
        if (m == "trace")    return "tracedby";
        if (m == "tracedby") return "trace";
        if (m == "send")     return "receive";
        if (m == "receive")  return "send";
        return {};
    };
    const std::string inv = inverse(mask);
    if (inv.empty())
        return std::nullopt;

    const std::string prefix = (decision == Decision::Deny) ? "deny " : "";
    const char* kw = (k == RuleKind::Ptrace) ? "ptrace" : "signal";
    return prefix + kw + " (" + inv + ") peer=" + peerToken(d.profile) + ',';
}

namespace {

// A rule's text without its leading qualifiers (audit, deny, allow, owner) and
// trailing comma, with whitespace outside quotes collapsed to single spaces.
std::string ruleBody(const std::string& text) {
    std::vector<std::string> tokens;
    std::string tok;
    bool quoted = false;
    for (char c : text) {
        if (c == '"')
            quoted = !quoted;
        if (!quoted && std::isspace(static_cast<unsigned char>(c))) {
            if (!tok.empty())
                tokens.push_back(std::move(tok));
            tok.clear();
        } else {
            tok += c;
        }
    }
    if (!tok.empty())
        tokens.push_back(std::move(tok));
    if (!tokens.empty())
        while (!tokens.back().empty() && tokens.back().back() == ',')
            tokens.back().pop_back();
    std::string body;
    std::size_t i = 0;
    while (i < tokens.size() && (tokens[i] == "audit" || tokens[i] == "deny" ||
                                 tokens[i] == "allow" || tokens[i] == "owner"))
        ++i;
    for (; i < tokens.size(); ++i)
        if (!tokens[i].empty())
            body += (body.empty() ? "" : " ") + tokens[i];
    return body;
}

// The same rule: same qualifiers (in any order) and the same text up to
// whitespace.
bool sameRule(const Rule& a, const Rule& b) {
    return a.kind == b.kind && a.decision == b.decision && a.audit == b.audit &&
           a.owner == b.owner && ruleBody(a.raw) == ruleBody(b.raw);
}

// Is `rule` already in the profile?
bool profileHasRule(const Profile& prof, const Rule& rule) {
    return std::any_of(prof.rules.begin(), prof.rules.end(),
                       [&](const Rule& e) { return sameRule(e, rule); });
}

// Insert `rule` into the named profile in `original` (the text of `file`),
// trimming the permissions it covers from existing rules: the new text, or
// nullopt with `error` set. Adds to `trimmed` / `deleted` the rules it
// trimmed / removed. When the profile already has the rule, returns
// `original` unchanged and sets `present`.
std::optional<std::string> insertRule(const std::string& original,
                                      const std::string& file,
                                      const std::string& profileName,
                                      const std::string& rule,
                                      std::string& error, std::size_t& trimmed,
                                      std::size_t& deleted, bool& present) {
    present = false;
    auto profiles = parseText(original, file);
    const Profile* prof = findProfile(profiles, profileName);
    if (!prof) {
        error = "Profile '" + profileName + "' not found in " + file;
        return std::nullopt;
    }
    if (prof->bodyEndOffset == 0 || prof->bodyEndOffset >= original.size()) {
        error = "Could not locate the body of profile '" + profileName + "'";
        return std::nullopt;
    }

    // Adding a rule the profile already has would only duplicate it.
    if (auto nr = parseSingleRule(rule); nr && profileHasRule(*prof, *nr)) {
        present = true;
        return original;
    }

    std::vector<Edit> edits;
    std::size_t removed = 0, cut = 0;

    // Subsume existing file rules the new rule covers: drop the overlapping
    // permissions, removing a rule entirely once nothing is left. Restricted to
    // same decision/audit/owner and concrete existing paths so effective policy
    // is preserved (the new, broader rule still covers what is trimmed away).
    if (auto nr = parseSingleRule(rule); nr && nr->kind == RuleKind::File &&
                                         !nr->target.empty() &&
                                         !nr->perms.empty()) {
        for (const Rule& e : prof->rules) {
            if (e.kind != RuleKind::File || e.perms.empty())
                continue;
            if (e.decision != nr->decision || e.audit != nr->audit ||
                e.owner != nr->owner)
                continue;
            if (!isConcretePath(e.target) || !globMatch(nr->target, e.target))
                continue;
            const std::string reduced = subtractPerms(e.perms, nr->perms);
            if (reduced == e.perms)
                continue; // no overlapping permissions
            if (reduced.empty()) {
                auto [ds, de] = ruleLineRange(original, e);
                edits.push_back({ds, de, ""});
                ++removed;
            } else if (auto [ps, pe] = locatePermsToken(original, e);
                       ps != std::string::npos) {
                edits.push_back({ps, pe, reduced});
                ++cut;
            }
        }
    }

    // Insert the new rule on its own line just before the profile's closing
    // brace (after all existing rules, so it never overlaps the edits above).
    const std::size_t brace = prof->bodyEndOffset;
    std::size_t lineStart = original.rfind('\n', brace);
    lineStart = (lineStart == std::string::npos) ? 0 : lineStart + 1;
    const std::string bracePrefix = original.substr(lineStart, brace - lineStart);
    if (isAllSpace(bracePrefix))
        edits.push_back({lineStart, lineStart, bracePrefix + "  " + rule + "\n"});
    else
        edits.push_back({brace, brace, rule + "\n  "});

    // Apply edits from the highest offset down so earlier offsets stay valid.
    std::sort(edits.begin(), edits.end(),
              [](const Edit& a, const Edit& b) { return a.start > b.start; });
    std::string content = original;
    std::size_t prevStart = std::string::npos;
    for (const Edit& ed : edits) {
        if (ed.end > prevStart)
            continue; // overlaps a higher edit (e.g. two rules on one line)
        content.replace(ed.start, ed.end - ed.start, ed.repl);
        prevStart = ed.start;
    }

    // Validate: the result parses and the rule count matches the delta.
    const std::size_t expected = prof->rules.size() + 1 - removed;
    auto reparsed = parseText(content, file);
    const Profile* after = findProfile(reparsed, profileName);
    if (!after || after->rules.size() != expected) {
        error = "Internal check failed: edited profile did not parse as "
                "expected; file left unchanged";
        return std::nullopt;
    }
    trimmed += cut;
    deleted += removed;
    return content;
}

void describeSubsumed(std::string& message, std::size_t trimmed,
                      std::size_t deleted) {
    if (trimmed)
        message += "\nTrimmed overlapping permissions from " +
                   std::to_string(trimmed) + " covered rule(s).";
    if (deleted)
        message += "\nRemoved " + std::to_string(deleted) +
                   " now-redundant rule(s).";
}

} // namespace

EditResult addRuleToProfile(const std::string& file,
                            const std::string& profileName,
                            const std::string& rule) {
    EditResult res;
    res.rule = rule;

    bool ok = false;
    const std::string original = readFile(file, ok);
    if (!ok) {
        res.message = "Cannot read " + file;
        return res;
    }

    std::size_t trimmed = 0, deleted = 0;
    bool present = false;
    const auto content = insertRule(original, file, profileName, rule,
                                    res.message, trimmed, deleted, present);
    if (!content)
        return res;
    if (present) {
        res.ok = true;
        res.unchanged = true;
        res.message = "The rule is already in the profile; nothing was added.\n"
                      "    " + rule + "\nFile: " + file;
        return res;
    }
    if (!atomicReplace(file, *content, res.message))
        return res;

    res.ok = true;
    res.added = 1;
    res.message = "Added to " + file + ":\n    " + rule;
    describeSubsumed(res.message, trimmed, deleted);
    return res;
}

EditResult addRulesToProfile(const std::string& file,
                             const std::string& profileName,
                             const std::vector<std::string>& rules) {
    EditResult res;
    for (const auto& r : rules)
        res.rule += (res.rule.empty() ? "" : "\n") + r;
    if (rules.empty()) {
        res.message = "No rules to add";
        return res;
    }

    bool ok = false;
    const std::string original = readFile(file, ok);
    if (!ok) {
        res.message = "Cannot read " + file;
        return res;
    }

    // Insert them one after the other in memory; write once at the end. A
    // rule already there (also one added earlier in this loop) is skipped.
    std::string content = original;
    std::size_t trimmed = 0, deleted = 0;
    std::vector<std::string> added, present;
    for (const auto& rule : rules) {
        std::string error;
        bool there = false;
        auto next = insertRule(content, file, profileName, rule, error, trimmed,
                               deleted, there);
        if (!next) {
            res.message = error + " (adding " + rule + "); no rule was added";
            return res;
        }
        (there ? present : added).push_back(rule);
        content = std::move(*next);
    }

    auto list = [&](const std::vector<std::string>& v) {
        for (const auto& rule : v)
            res.message += "\n    " + rule;
    };
    if (added.empty()) {
        res.ok = true;
        res.unchanged = true;
        res.message = rules.size() == 1
                          ? "The rule is already in the profile; nothing was added."
                          : "All " + std::to_string(rules.size()) +
                                " rules are already in the profile; nothing was "
                                "added.";
        list(present);
        res.message += "\nFile: " + file;
        return res;
    }
    if (!atomicReplace(file, content, res.message))
        return res;

    res.ok = true;
    res.added = added.size();
    res.message = "Added " + std::to_string(added.size()) + " rule(s) to " +
                  file + ":";
    list(added);
    if (!present.empty()) {
        res.message += "\nAlready in the profile, so not added again:";
        list(present);
    }
    describeSubsumed(res.message, trimmed, deleted);
    return res;
}

std::string normalizeRule(std::string s) {
    auto isws = [](unsigned char c) { return std::isspace(c) != 0; };
    while (!s.empty() && (isws(s.back()) || s.back() == ','))
        s.pop_back();
    const std::size_t first = s.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    return s.substr(first) + ',';
}

namespace {

std::string trimSpaces(std::string_view s) {
    const auto first = s.find_first_not_of(' ');
    if (first == std::string_view::npos)
        return {};
    const auto last = s.find_last_not_of(' ');
    return std::string(s.substr(first, last - first + 1));
}

// Braces may group alternatives inside a token (/usr/{bin,lib}/x, @{HOME});
// one at the start of a token, or one closing what the line did not open,
// would open or close a block. The items inside parentheses must be separated
// by spaces, which AppArmor accepts as well as commas ("signal (send,
// receive)"), so that a comma always ends the rule. Quoted text is skipped.
// Returns why the line is refused, or nullopt.
std::optional<std::string> checkGrouping(std::string_view line) {
    int depth = 0;
    int parens = 0;
    bool commaInParens = false;
    bool quoted = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (quoted) {
            if (c == '\\')
                ++i;
            else if (c == '"')
                quoted = false;
            continue;
        }
        if (c == '"') {
            quoted = true;
        } else if (c == '(') {
            ++parens;
        } else if (c == ')') {
            if (parens > 0 && commaInParens)
                return std::string("separate the items inside parentheses with "
                                   "spaces, not commas, e.g. signal (send "
                                   "receive) peer=foo,");
            parens = std::max(parens - 1, 0);
            commaInParens = commaInParens && parens > 0;
        } else if (c == ',' && parens > 0 && depth == 0) {
            commaInParens = true;
        } else if (c == '{') {
            if (depth == 0 && (i == 0 || line[i - 1] == ' '))
                return std::string("a rule cannot open a block ('{'); braces may only "
                                   "group alternatives inside a path or variable, "
                                   "e.g. /usr/{bin,lib}/foo or @{HOME}");
            ++depth;
        } else if (c == '}') {
            if (depth == 0)
                return std::string("a rule cannot close a block ('}')");
            --depth;
        }
    }
    if (depth != 0 || quoted)
        return std::string("unbalanced braces or quotes");
    return std::nullopt;
}

// Parse `text` - trimmed, ending in its comma - as it would be parsed inside a
// profile: the rule, or nullopt with `error` set when it is not exactly one
// rule with nothing after it.
std::optional<Rule> parseExactlyOneRule(const std::string& text,
                                        std::string& error) {
    const auto parsed = parseText("profile __aa_tmp__ {\n" + text + "\n}\n");
    if (parsed.size() != 1 || !parsed.front().children.empty() ||
        !parsed.front().includeLines.empty() ||
        parsed.front().rules.size() != 1) {
        error = "must be exactly one rule";
        return std::nullopt;
    }
    const Rule& r = parsed.front().rules.front();
    if (text.empty() || text.back() != ',' ||
        r.raw != trimSpaces(std::string_view(text).substr(0, text.size() - 1))) {
        error = "must be exactly one rule, with nothing after it (a second "
                "rule or a comment?)";
        return std::nullopt;
    }
    return r;
}

} // namespace

std::optional<std::string> checkSuggestedRule(const std::string& rule) {
    if (rule.size() > kMaxSuggestedRuleLength)
        return "longer than " + std::to_string(kMaxSuggestedRuleLength) +
               " bytes";
    for (char c : rule)
        if (c < 0x20 || c > 0x7e)
            return std::string("only printable ASCII is allowed (no tabs or "
                               "line breaks; one rule per line)");
    const std::string text = trimSpaces(rule);
    if (text.empty())
        return std::string("empty rule");

    // The first word after the qualifiers says what the statement is.
    std::istringstream words(text);
    std::string head;
    while (words >> head)
        if (head != "audit" && head != "deny" && head != "allow" &&
            head != "owner")
            break;
    while (!head.empty() && head.back() == ',')
        head.pop_back(); // "file," "mount,"
    if (head.starts_with("include") || head.starts_with("#include"))
        return std::string("include statements cannot be suggested");
    if (head == "profile" || head == "hat" || head.starts_with('^'))
        return std::string("profiles and hats cannot be suggested");
    if (head == "change_profile")
        return std::string("change_profile rules cannot be suggested");
    if (head == "mount" || head == "umount" || head == "remount" ||
        head == "pivot_root")
        return std::string("mount, umount, remount and pivot_root rules cannot "
                           "be suggested");
    if (head == "abi" || head == "alias")
        return head + " statements cannot be suggested";
    // "@{NAME} = value" or "@{NAME} += value"
    if (head.starts_with("@{")) {
        const auto close = text.find('}');
        const auto next = close == std::string::npos
                              ? std::string::npos
                              : text.find_first_not_of(' ', close + 1);
        if (next != std::string::npos &&
            (text[next] == '=' || text.compare(next, 2, "+=") == 0))
            return std::string("variable definitions cannot be suggested");
    }
    if (auto e = checkGrouping(text))
        return e;
    if (text.back() != ',')
        return std::string("a rule must end with a comma (and nothing may "
                           "follow it, not even a comment)");

    // Exactly one rule, as it would be parsed inside the profile.
    std::string error;
    const auto r = parseExactlyOneRule(text, error);
    if (!r)
        return error;

    switch (r->kind) {
    case RuleKind::File:
        // A path rule needs permissions (the "file" keyword form need not).
        if (head != "file") {
            static constexpr std::string_view kPerms = "rwalkmxiuUpPcC";
            if (r->perms.empty() ||
                r->perms.find_first_not_of(kPerms) != std::string::npos)
                return std::string("a file rule needs its permissions after "
                                   "the path, e.g. /etc/foo r, or "
                                   "/usr/bin/foo mrix,");
        }
        return std::nullopt;
    case RuleKind::Link:
    case RuleKind::Capability:
    case RuleKind::Network:
    case RuleKind::Signal:
    case RuleKind::Ptrace:
    case RuleKind::Dbus:
    case RuleKind::Unix:
    case RuleKind::Rlimit:
        return std::nullopt;
    case RuleKind::Mount:
        return std::string("mount, umount, remount and pivot_root rules cannot "
                           "be suggested");
    case RuleKind::ChangeProfile:
        return std::string("change_profile rules cannot be suggested");
    case RuleKind::Other:
        break;
    }
    return std::string("not a rule that may be suggested (file, link, "
                       "capability, network, signal, ptrace, dbus, unix or "
                       "set rlimit)");
}

SuggestedRules checkSuggestedRules(const std::string& text) {
    SuggestedRules out;
    std::size_t lineNo = 0;
    std::size_t at = 0;
    while (at <= text.size()) {
        const auto nl = text.find('\n', at);
        const std::string_view line =
            std::string_view(text).substr(at, nl == std::string::npos ? std::string::npos
                                                                     : nl - at);
        at = nl == std::string::npos ? text.size() + 1 : nl + 1;
        ++lineNo;
        const std::string t = trimSpaces(line);
        if (t.empty() || (t.starts_with('#') && !t.starts_with("#include")))
            continue;
        if (out.rules.size() == kMaxSuggestedRules) {
            out.rules.clear();
            out.error = "more than " + std::to_string(kMaxSuggestedRules) +
                        " rules; suggest fewer at a time";
            return out;
        }
        if (auto e = checkSuggestedRule(std::string(line))) {
            out.rules.clear();
            out.error = "line " + std::to_string(lineNo) + ": " + *e;
            return out;
        }
        out.rules.push_back(t);
    }
    if (out.rules.empty())
        out.error = "no rules (one rule per line; empty lines and comments are "
                    "skipped)";
    return out;
}

namespace {
// Remove the leading `deny` qualifier from a rule's text, preserving any other
// leading qualifiers (audit/owner) and the rest. Returns the original string if
// no leading `deny` qualifier is present.
std::string stripDenyQualifier(const std::string& ruleText) {
    const std::size_t n = ruleText.size();
    std::size_t i = 0;
    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(ruleText[i])))
            ++i;
        const std::size_t tokStart = i;
        while (i < n && !std::isspace(static_cast<unsigned char>(ruleText[i])))
            ++i;
        const std::string tok = ruleText.substr(tokStart, i - tokStart);
        if (tok == "deny") {
            std::size_t after = i;
            while (after < n &&
                   std::isspace(static_cast<unsigned char>(ruleText[after])))
                ++after;
            return ruleText.substr(0, tokStart) + ruleText.substr(after);
        }
        // Stop at the first non-qualifier token (the rule body).
        if (tok != "audit" && tok != "owner" && tok != "allow")
            break;
    }
    return ruleText;
}

// A rule of a profile as the file holds it now, filled in place by
// findRuleInFile. It points into its own `profiles`, so it is not copied.
struct RuleInFile {
    std::string original;          // the file's text
    std::vector<Profile> profiles; // parsed from it
    const Profile* profile = nullptr;
    const Rule* rule = nullptr;    // one of profile->rules

    RuleInFile() = default;
    RuleInFile(const RuleInFile&) = delete;
    RuleInFile& operator=(const RuleInFile&) = delete;

    // The rule's source text, without its terminating comma.
    std::string source() const {
        return original.substr(rule->startOffset,
                               rule->endOffset - rule->startOffset);
    }
};

// Read `file` and find in profile `profileName` the first rule whose text
// (Rule::raw) is `raw`. False with `error` set when the file cannot be read,
// the profile is not in it, or no rule of it has that text any more (the file
// was changed since it was parsed). `what` names the rule in the messages.
bool findRuleInFile(const std::string& file, const std::string& profileName,
                    const std::string& raw, const std::string& what,
                    RuleInFile& out, std::string& error) {
    bool ok = false;
    out.original = readFile(file, ok);
    if (!ok) {
        error = "Cannot read " + file;
        return false;
    }
    out.profiles = parseText(out.original, file);
    out.profile = findProfile(out.profiles, profileName);
    if (!out.profile) {
        error = "Profile '" + profileName + "' not found in " + file;
        return false;
    }
    for (const Rule& r : out.profile->rules)
        if (r.raw == raw) {
            out.rule = &r;
            break;
        }
    if (!out.rule) {
        error = "The " + what + " is no longer in the profile as it was (the "
                "file was changed since it was loaded; refresh and try "
                "again); nothing was written.\n    " + raw + "\nFile: " + file;
        return false;
    }
    if (out.rule->endOffset <= out.rule->startOffset ||
        out.rule->endOffset > out.profile->bodyEndOffset ||
        out.profile->bodyEndOffset >= out.original.size()) {
        error = "Could not locate the " + what + "'s text in the file";
        return false;
    }
    return true;
}

// `found.original` with the found rule's source text replaced by `text` (no
// terminating comma: the file's stays), the rest byte-identical. Checked
// before it is returned: the result parses with `text` as exactly one rule in
// that rule's place and the profile's other rules and end unchanged. The new
// contents, or nullopt with `error` set. `placed`, if given, gets the new
// rule as parsed there.
std::optional<std::string> spliceRule(const RuleInFile& found,
                                      const std::string& text,
                                      const std::string& file,
                                      const std::string& profileName,
                                      std::string& error,
                                      Rule* placed = nullptr) {
    const Profile& prof = *found.profile;
    const Rule& old = *found.rule;
    const std::size_t start = old.startOffset;
    const std::string content = found.original.substr(0, start) + text +
                                found.original.substr(old.endOffset);

    const auto index = static_cast<std::size_t>(&old - prof.rules.data());
    const std::size_t bodyEnd =
        prof.bodyEndOffset - (old.endOffset - start) + text.size();
    const auto reparsed = parseText(content, file);
    const Profile* after = findProfile(reparsed, profileName);
    bool same = reparsed.size() == found.profiles.size() && after &&
                after->rules.size() == prof.rules.size() &&
                after->bodyEndOffset == bodyEnd;
    for (std::size_t i = 0; same && i < prof.rules.size(); ++i)
        same = i == index ? after->rules[i].startOffset == start &&
                                after->rules[i].endOffset == start + text.size()
                          : after->rules[i].raw == prof.rules[i].raw;
    if (!same) {
        error = "Internal check failed: the edited profile did not parse as "
                "expected; file left unchanged";
        return std::nullopt;
    }
    if (placed)
        *placed = after->rules[index];
    return content;
}
} // namespace

std::string reverseAlsoAllows(const DenialGroup& g) {
    if (!isCapabilityDenial(g.sample))
        return {};
    const auto rule = parseSingleRule(g.matchedRule + ',');
    if (!rule || rule->kind != RuleKind::Capability)
        return {};
    const std::vector<std::string> names = capabilitiesOf(*rule);
    if (names.empty())
        return "every other capability";
    std::string out;
    for (const auto& name : names)
        if (name != g.sample.target)
            out += (out.empty() ? "" : ", ") + name;
    return out;
}

EditResult reverseDenyRule(const std::string& file,
                           const std::string& profileName,
                           const std::string& denyRuleRaw) {
    EditResult res;
    res.rule = denyRuleRaw;

    RuleInFile found;
    if (!findRuleInFile(file, profileName, denyRuleRaw, "deny rule", found,
                        res.message))
        return res;

    const std::string ruleText = found.source();
    const std::string reversed = stripDenyQualifier(ruleText);
    if (found.rule->decision != Decision::Deny || reversed == ruleText) {
        res.message = "Rule does not start with a 'deny' qualifier; nothing to "
                      "reverse";
        return res;
    }
    res.rule = reversed;

    // Validate: still parses, the same rules, this one now an allow.
    Rule placed;
    const auto content =
        spliceRule(found, reversed, file, profileName, res.message, &placed);
    if (!content)
        return res;
    if (placed.decision != Decision::Allow) {
        res.message = "Internal check failed: reversed profile did not parse as "
                      "expected; file left unchanged";
        return res;
    }

    if (!atomicReplace(file, *content, res.message))
        return res;

    res.ok = true;
    res.message = "Reversed deny rule in " + file +
                  ":\n    " + ruleText + "\n  ->\n    " + reversed;
    return res;
}

std::optional<std::string> checkEditedRule(const std::string& rule) {
    for (char c : rule)
        if (static_cast<unsigned char>(c) < 0x20 && c != '\t')
            return std::string("a rule must be on one line (no line breaks or "
                               "control characters)");
    const std::string text = normalizeRule(rule);
    if (text.empty())
        return std::string("the rule is empty");
    if (auto e = checkGrouping(text))
        return e;
    std::string error;
    if (!parseExactlyOneRule(text, error))
        return error;
    return std::nullopt;
}

EditResult replaceRuleInProfile(const std::string& file,
                                const std::string& profileName,
                                const std::string& oldRuleRaw,
                                const std::string& newRule) {
    EditResult res;
    const std::string rule = normalizeRule(newRule);
    res.rule = rule;
    if (const auto e = checkEditedRule(newRule)) {
        res.message = "The new rule cannot be written: " + *e +
                      "; nothing was written.\n    " + newRule;
        return res;
    }

    RuleInFile found;
    if (!findRuleInFile(file, profileName, oldRuleRaw, "rule", found,
                        res.message))
        return res;
    const auto wanted = parseExactlyOneRule(rule, res.message);
    if (!wanted)
        return res;

    if (sameRule(*found.rule, *wanted)) {
        res.ok = true;
        res.unchanged = true;
        res.message = "The rule is unchanged; nothing was written.\n    " +
                      rule + "\nFile: " + file;
        return res;
    }
    // Turning it into a rule the profile already has would only duplicate it.
    for (const Rule& e : found.profile->rules)
        if (&e != found.rule && sameRule(e, *wanted)) {
            res.message = "The profile already has this rule (line " +
                          std::to_string(e.line) +
                          "); nothing was written.\n    " + rule +
                          "\nFile: " + file;
            return res;
        }

    const std::string oldText = found.source();
    const auto content = spliceRule(found, rule.substr(0, rule.size() - 1),
                                    file, profileName, res.message);
    if (!content)
        return res;
    if (!atomicReplace(file, *content, res.message))
        return res;

    res.ok = true;
    res.message = "Replaced a rule in " + file + ":\n    " + oldText +
                  ",\n  ->\n    " + rule;
    return res;
}

namespace {
// Split a flags=(...) inner list on commas, trimming whitespace and dropping
// empty entries: "complain, attach_disconnected" -> {"complain","attach_disconnected"}.
std::vector<std::string> splitFlagList(const std::string& inner) {
    std::vector<std::string> out;
    std::stringstream ss(inner);
    std::string f;
    while (std::getline(ss, f, ',')) {
        const std::size_t a = f.find_first_not_of(" \t");
        if (a == std::string::npos)
            continue;
        const std::size_t b = f.find_last_not_of(" \t");
        out.push_back(f.substr(a, b - a + 1));
    }
    return out;
}
} // namespace

std::string setComplainInHeader(const std::string& header, bool complain) {
    // The parser recognises only the spaceless token form `flags=(a,b)`, so we
    // locate and emit exactly that.
    static const std::string kKey = "flags=(";
    const std::size_t fp = header.find(kKey);

    if (fp != std::string::npos) {
        const std::size_t innerStart = fp + kKey.size();
        const std::size_t close = header.find(')', innerStart);
        if (close == std::string::npos)
            return header; // malformed clause; leave it untouched

        std::vector<std::string> flags =
            splitFlagList(header.substr(innerStart, close - innerStart));
        const bool has =
            std::find(flags.begin(), flags.end(), "complain") != flags.end();
        if (complain == has)
            return header; // already in the requested state

        if (complain)
            flags.push_back("complain");
        else
            flags.erase(std::remove(flags.begin(), flags.end(), "complain"),
                        flags.end());

        if (flags.empty()) {
            // Drop the whole clause, absorbing one adjacent space so we do not
            // leave a double space or a gap before the body brace.
            std::size_t rmStart = fp;
            std::size_t rmEnd = close + 1;
            if (rmEnd < header.size() && header[rmEnd] == ' ')
                ++rmEnd;
            else if (rmStart > 0 && header[rmStart - 1] == ' ')
                --rmStart;
            return header.substr(0, rmStart) + header.substr(rmEnd);
        }

        std::string clause = "flags=(";
        for (std::size_t k = 0; k < flags.size(); ++k) {
            if (k)
                clause += ',';
            clause += flags[k];
        }
        clause += ')';
        return header.substr(0, fp) + clause + header.substr(close + 1);
    }

    // No flags clause present.
    if (!complain)
        return header; // already enforce
    const std::size_t last = header.find_last_not_of(" \t\r\n");
    if (last == std::string::npos)
        return header; // nothing but whitespace; nowhere sensible to insert
    return header.substr(0, last + 1) + " flags=(complain)" +
           header.substr(last + 1);
}

EditResult setComplainMode(const std::string& file,
                           const std::string& profileName, bool complain) {
    EditResult res;

    bool ok = false;
    const std::string original = readFile(file, ok);
    if (!ok) {
        res.message = "Cannot read " + file;
        return res;
    }

    auto profiles = parseText(original, file);
    const Profile* prof = findProfile(profiles, profileName);
    if (!prof) {
        res.message = "Profile '" + profileName + "' not found in " + file;
        return res;
    }
    if (prof->openBraceOffset == 0 || prof->openBraceOffset > original.size() ||
        prof->headerStartOffset >= prof->openBraceOffset) {
        res.message =
            "Could not locate the header of profile '" + profileName + "'";
        return res;
    }

    const std::string header =
        original.substr(prof->headerStartOffset,
                        prof->openBraceOffset - prof->headerStartOffset);
    const std::string newHeader = setComplainInHeader(header, complain);

    const char* word = complain ? "complain" : "enforce";
    if (newHeader == header) {
        res.ok = true;
        res.unchanged = true;
        res.rule = header;
        res.message =
            "Profile '" + profileName + "' is already in " + word + " mode.";
        return res;
    }

    const std::string content = original.substr(0, prof->headerStartOffset) +
                                newHeader +
                                original.substr(prof->openBraceOffset);

    // Validate: still parses, same number of top-level profiles, the target now
    // in the requested mode, and its rule set unchanged (we touched only flags).
    const std::size_t beforeRules = prof->rules.size();
    auto reparsed = parseText(content, file);
    const Profile* after = findProfile(reparsed, profileName);
    if (reparsed.size() != profiles.size() || !after ||
        after->complain() != complain || after->rules.size() != beforeRules) {
        res.message = "Internal check failed: edited profile did not parse as "
                      "expected; file left unchanged";
        return res;
    }

    if (!atomicReplace(file, content, res.message))
        return res;

    res.ok = true;
    res.rule = newHeader;
    res.message = "Set profile '" + profileName + "' to " + word + " mode in " +
                  file + ".";
    return res;
}

std::string disableLinkPath(const std::string& policyDir,
                            const std::string& file) {
    namespace fs = std::filesystem;
    return (fs::path(policyDir) / "disable" / fs::path(file).filename())
        .string();
}

bool isProfileFileDisabled(const std::string& policyDir,
                           const std::string& file) {
    namespace fs = std::filesystem;
    std::error_code ec;
    // A dangling symlink still counts as "disabled"; symlink_status does not
    // follow the link, so is_symlink is true even if the target is gone.
    return fs::is_symlink(fs::symlink_status(disableLinkPath(policyDir, file), ec));
}

ReloadResult disableProfileFile(const std::string& policyDir,
                                const std::string& file) {
    namespace fs = std::filesystem;
    ReloadResult r;
    const std::string link = disableLinkPath(policyDir, file);
    const fs::path linkDir = fs::path(link).parent_path();
    std::error_code ec;

    fs::create_directories(linkDir, ec);
    if (ec) {
        r.message = "Cannot create disable directory " + linkDir.string() +
                    ": " + ec.message();
        return r;
    }
    if (!fs::is_symlink(fs::symlink_status(link, ec))) {
        fs::create_symlink(fs::absolute(file), link, ec);
        if (ec) {
            r.message =
                "Cannot create disable symlink " + link + ": " + ec.message();
            return r;
        }
    }

    // The persistent disable is now in place; also unload from the running
    // kernel so the change takes effect immediately (best effort: needs root).
    const ReloadResult un = unloadProfile(file);
    r.ok = true;
    r.message = "Disabled across reboots: created " + link + ".\n" + un.message;
    if (!un.ok)
        r.message += "\n(The boot-time disable is in place, but the profile is "
                     "still loaded in the running kernel; it stays active until "
                     "the next reboot or a manual unload.)";
    return r;
}

ReloadResult enableProfileFile(const std::string& policyDir,
                               const std::string& file) {
    namespace fs = std::filesystem;
    ReloadResult r;
    const std::string link = disableLinkPath(policyDir, file);
    std::error_code ec;

    if (fs::is_symlink(fs::symlink_status(link, ec))) {
        fs::remove(link, ec);
        if (ec) {
            r.message =
                "Cannot remove disable symlink " + link + ": " + ec.message();
            return r;
        }
    }

    const ReloadResult rr = reloadProfile(file);
    r.ok = rr.ok;
    r.message = "Re-enabled: removed " + link + ".\n" + rr.message;
    return r;
}

bool removeDisableLink(const std::string& policyDir, const std::string& file,
                       std::string& err) {
    namespace fs = std::filesystem;
    const std::string link = disableLinkPath(policyDir, file);
    std::error_code ec;
    if (fs::is_symlink(fs::symlink_status(link, ec))) {
        fs::remove(link, ec);
        if (ec) {
            err = "Cannot remove disable symlink " + link + ": " + ec.message();
            return false;
        }
    }
    return true;
}

bool writeFileAtomically(const std::string& file, const std::string& content,
                         std::string& error) {
    return atomicReplace(file, content, error);
}

bool canReloadProfiles() {
    return ::geteuid() == 0;
}

bool isLivePolicyDir(const std::string& dir) {
    namespace fs = std::filesystem;
    if (dir.empty())
        return false;
    std::error_code ec;
    fs::path p = fs::weakly_canonical(dir, ec);
    if (ec)
        p = fs::path(dir).lexically_normal();
    return p == fs::path("/etc/apparmor.d");
}

namespace {
// Run `apparmor_parser <flag> <file>` with no shell, capturing stdout+stderr.
// Shared by reloadProfile (-r) and unloadProfile (-R). Requires root.
ReloadResult runApparmorParser(const char* flag, const std::string& file,
                               const std::string& successMsg) {
    ReloadResult r;
    if (!canReloadProfiles()) {
        r.message = "This action requires root (uid 0).";
        return r;
    }

    int pipefd[2];
    if (::pipe(pipefd) != 0) {
        r.message = std::string("pipe() failed: ") + std::strerror(errno);
        return r;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        r.message = std::string("fork() failed: ") + std::strerror(errno);
        return r;
    }
    if (pid == 0) {
        // Child: send stdout+stderr to the pipe and exec apparmor_parser.
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        // execlp avoids any shell, so the path needs no quoting/escaping.
        ::execlp("apparmor_parser", "apparmor_parser", flag, file.c_str(),
                 static_cast<char*>(nullptr));
        ::_exit(127); // exec failed
    }

    ::close(pipefd[1]);
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(pipefd[0], buf, sizeof buf)) > 0)
        out.append(buf, static_cast<std::size_t>(n));
    ::close(pipefd[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

    if (code == 127) {
        r.message = "Could not run apparmor_parser (is it installed and on "
                    "PATH?).";
        return r;
    }
    if (code != 0) {
        r.message = std::string("apparmor_parser ") + flag + " failed (exit " +
                    std::to_string(code) + ")";
        if (!out.empty())
            r.message += ":\n" + out;
        return r;
    }

    r.ok = true;
    r.message = successMsg;
    if (!out.empty())
        r.message += "\n" + out;
    return r;
}
} // namespace

ReloadResult reloadProfile(const std::string& file) {
    return runApparmorParser(
        "-r", file, "Profile reapplied into the kernel (apparmor_parser -r).");
}

ReloadResult unloadProfile(const std::string& file) {
    return runApparmorParser(
        "-R", file, "Profile unloaded from the kernel (apparmor_parser -R).");
}

} // namespace apparmor
