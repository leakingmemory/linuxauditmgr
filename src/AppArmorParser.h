#pragma once

#include <cstddef>
#include <string>
#include <vector>

// A pragmatic parser for AppArmor profile files (the kind found under
// /etc/apparmor.d). It is intentionally lenient: it extracts the structure a
// human reviewer cares about — which profile attaches to what, and what access
// it *gives* (allow rules) versus *takes away* (deny rules) — rather than
// validating the full AppArmor grammar.
namespace apparmor {

// Whether a rule grants access or explicitly removes it.
enum class Decision { Allow, Deny };

// Coarse classification of a rule, used to group the "gives"/"takes" views.
enum class RuleKind {
    File,
    Capability,
    Network,
    Signal,
    Ptrace,
    Dbus,
    Unix,
    Mount,
    ChangeProfile,
    Link,
    Rlimit,
    Other,
};

const char* ruleKindName(RuleKind kind);

// Canonical sort rank of a rule kind within a profile body (used when
// normalizing). Shares its source of truth with ruleKindName().
int ruleKindOrder(RuleKind kind);

// Expand a file permission string (e.g. "rwmix") into a human description
// ("read, write, mmap, inherit-exec"). Returns an empty string if perms empty.
std::string describePerms(const std::string& perms);

// Translate an audit file mask (which may contain letters like 'c' create or
// 'd' delete that are not valid rule permissions) into the equivalent AppArmor
// rule permission string, de-duplicated and order-preserving. 'c'/'d' map to
// 'w'; unknown letters are dropped; 'w' subsumes 'a'.
std::string normalizeFilePerms(const std::string& mask);

// Render a profile NAME as a peer= label that matches it literally: backslash-
// escape AARE metacharacters (* ? [ ] { } ^ \ ") and quote only when the name
// contains whitespace. A peer is matched literally, not as a glob, so a literal
// '*' in a profile name must be escaped or the rule will not match.
std::string escapePeerLabel(const std::string& profileName);

struct Rule {
    Decision    decision = Decision::Allow;
    bool        audit    = false;  // rule was prefixed with "audit"
    bool        owner    = false;  // file rule was prefixed with "owner"
    RuleKind    kind     = RuleKind::Other;
    std::string target;            // path, capability name, or rule spec
    std::string perms;             // file rules only (e.g. "rwmix"); else empty
    std::string raw;               // original rule text, trailing comma removed
    int         line     = 0;
    // Byte range [startOffset, endOffset) of the rule text in the source
    // (excluding the terminating comma). Valid against the original file thanks
    // to length-preserving comment stripping. Used to rewrite a rule in place.
    std::size_t startOffset = 0;
    std::size_t endOffset   = 0;
};

struct Profile {
    std::string name;                    // profile name
    std::string attachment;              // attachment path, if any
    std::vector<std::string> flags;      // e.g. "complain", "attach_disconnected"
    std::vector<std::string> includes;   // abstraction/local includes
    std::vector<std::string> includeLines; // raw `include ...` statements, in order
    std::vector<Rule>        rules;
    std::vector<Profile>     children;   // nested child profiles / hats
    std::string sourceFile;              // file the profile was read from
    double      sourceMtime = 0.0;       // when it was last changed (epoch
                                         // seconds); 0 when not known
    int         startLine = 0;
    // Byte offsets in the source text (valid against the original file thanks to
    // length-preserving comment stripping): where the header token begins, the
    // body's opening '{', and the body's closing '}'. Used to regenerate the
    // body while keeping the header verbatim, and to insert rules.
    std::size_t headerStartOffset = 0;
    std::size_t openBraceOffset = 0;
    std::size_t bodyEndOffset = 0;

    bool complain() const;               // runs in complain (log-only) mode
    std::size_t allowCount() const;      // allow rules at this level
    std::size_t denyCount() const;       // deny rules at this level
};

struct ParseResult {
    std::vector<Profile>     profiles;   // top-level profiles, sorted by name
    std::vector<std::string> errors;     // unreadable files, etc.
    std::size_t              filesParsed = 0;
    std::string              directory;  // the directory that was parsed
};

// List the candidate top-level profile files in a directory (full paths,
// sorted; non-recursive, skipping README/backups and subdirectories).
std::vector<std::string> listProfileFiles(const std::string& dir);

// Parse every top-level profile file in a directory (non-recursive; the
// abstractions/, tunables/, abi/, … subdirectories are not profiles).
ParseResult parseDirectory(const std::string& dir);

// Parse profile text directly (used by the tests and by parseDirectory).
std::vector<Profile> parseText(const std::string& text,
                               const std::string& sourceFile = "");

} // namespace apparmor
