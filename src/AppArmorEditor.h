#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#include "AppArmorDenials.h"
#include "AppArmorParser.h"

// Adds allow/deny rules to AppArmor profile files in response to a denial.
//
// Writes are crash-safe: the new contents go to a temporary file in the same
// directory, are fsync'd and re-parsed for validity, and only then atomically
// rename()d over the original. The original is never modified in place, so a
// crash mid-write cannot corrupt or lose it.
namespace apparmor {

// Build the AppArmor rule text (terminated with a comma) that would allow or
// deny the access described by a denial. Returns nullopt for denial classes we
// do not know how to express (the caller should not offer the action then).
std::optional<std::string> buildRule(const Denial& denial, Decision decision);

// The same for a correlated group, using what the profile file shows. This
// matters for hard links (DenialGroup::linkSubset): allowing one that the link
// subset check refuses takes a rule for the link's target, in the exec mode
// the new name has; nullopt when no added rule can allow it.
std::optional<std::string> buildRule(const DenialGroup& group, Decision decision);

// Add (owner=true) or remove (owner=false) the `owner` qualifier on a rule,
// preserving AppArmor's qualifier order ([audit] [deny|allow] owner <body>).
// Idempotent and safe on rules that already do (not) carry it; lets the UI flip
// an owner-conditional rule to apply to any user, or vice versa.
std::string setOwnerQualifier(const std::string& ruleText, bool owner);

// True if `rule` is a file rule - the only kind the `owner` qualifier applies
// to - so the UI knows whether to offer an owner/any toggle.
bool ruleSupportsOwner(const std::string& ruleText);

// For a peer-mediated denial (ptrace/signal), build the COMPLEMENTARY rule the
// PEER profile needs - AppArmor mediates these on both ends, so allowing the
// access in only one profile is not enough. The access mode is inverted
// (read<->readby, trace<->tracedby, send<->receive) and the peer becomes the
// denial's own profile. Returns nullopt when the denial is not peer-mediated,
// the peer is unconfined, or the inverse mode is unknown.
std::optional<std::string> buildPeerRule(const Denial& denial, Decision decision);

struct EditResult {
    bool        ok = false;
    std::string message;    // human-readable success or error description
    std::string rule;       // the rule that was (or would have been) added
    std::size_t added = 0;  // adding rules: how many were written
    bool        unchanged = false; // ok, but there was nothing to change: the
                                   // file was not written
};

// Insert `rule` into the named profile in `file`, crash-safely. The file is
// re-parsed to find the profile and to validate the result before replacing.
// `profileName` is a profile's name or attachment, or a child profile or hat
// named as the kernel does (parent//child). When the profile already has the
// same rule (same qualifiers, same text up to whitespace), nothing is written:
// ok and `unchanged`, `added` 0, and the message says so.
EditResult addRuleToProfile(const std::string& file,
                            const std::string& profileName,
                            const std::string& rule);

// Insert several rules, each as addRuleToProfile would, with one crash-safe
// write: either all of them are added or the file is left unchanged. A rule
// the profile already has (or that comes twice in `rules`) is skipped and
// named in the message; `added` counts the others. When none is left to add,
// the file is not written (`unchanged`).
EditResult addRulesToProfile(const std::string& file,
                             const std::string& profileName,
                             const std::vector<std::string>& rules);

// Tidy a rule a person typed: trim surrounding whitespace and any trailing
// commas, then add exactly one trailing comma. Empty if nothing is left.
std::string normalizeRule(std::string rule);

// --- Rules suggested by other programs (linuxauditmgr-ctl suggest) ---------

inline constexpr std::size_t kMaxSuggestedRules = 50;
inline constexpr std::size_t kMaxSuggestedRuleLength = 1024;

// Check one rule another program suggests for a profile (and the user may have
// edited): one line of printable ASCII, at most kMaxSuggestedRuleLength bytes,
// ending in a comma, that parses as exactly one rule of a kind that may be
// suggested - file, link, capability, network, signal, ptrace, dbus, unix or
// set rlimit. Refused: include/#include, profile, hat and ^hat, abi, alias,
// variable definitions, change_profile, mount/umount/remount/pivot_root,
// anything else the parser does not know, a file rule without permissions,
// a trailing comment, two rules on one line, braces that would open or close
// a block (braces grouping alternatives inside a path or variable, like
// /usr/{bin,lib}/foo or @{HOME}, are fine), and commas inside parentheses
// (write "signal (send receive)", which AppArmor accepts too). Returns why it
// is refused, or nullopt when it may be offered to the user.
std::optional<std::string> checkSuggestedRule(const std::string& rule);

struct SuggestedRules {
    std::vector<std::string> rules; // trimmed, in order
    std::string error;              // set when refused: "line <n>: <why>"
};

// Split a suggestion's text into rules, one per line, and check each with
// checkSuggestedRule. Empty lines and comment lines ('#' first, but not
// "#include") are skipped. Refused unless there are 1 to kMaxSuggestedRules
// rules and every one passes.
SuggestedRules checkSuggestedRules(const std::string& text);

// The other capabilities that reversing the group's matched deny rule would
// allow besides the denied one ("net_admin, sys_admin", or "every other
// capability" for `deny capability,`). Empty when there are none, or when the
// group is not about a capability.
std::string reverseAlsoAllows(const DenialGroup& group);

// Reverse an explicit deny rule into an allow, crash-safely: find the rule in
// the named profile whose text matches `denyRuleRaw` (e.g. the matched rule of
// an "explicit deny" denial) and rewrite it in place with the leading `deny`
// qualifier removed. The file is re-parsed to validate before replacing.
EditResult reverseDenyRule(const std::string& file,
                           const std::string& profileName,
                           const std::string& denyRuleRaw);

// Check a rule a person edited to replace another (replaceRuleInProfile): one
// line that, tidied as normalizeRule does, parses as exactly one rule with
// nothing after it, and no brace that would open or close a block. Returns
// why it is refused, or nullopt.
std::optional<std::string> checkEditedRule(const std::string& rule);

// Replace a rule in place, crash-safely: find the first rule in the named
// profile whose text matches `oldRuleRaw` (Rule::raw, e.g. the matched rule of
// a denial) and rewrite its text with `newRule` (tidied as normalizeRule
// does); the rest of the file stays byte-identical. Refused, leaving the file
// untouched, when `newRule` fails checkEditedRule, when no rule of the
// profile has that text any more (the file was changed since it was parsed),
// or when the profile already has `newRule` as another rule. When `newRule`
// is the same rule (same qualifiers, same text up to whitespace), nothing is
// written: ok and `unchanged`. The file is re-parsed to validate the result
// before replacing.
EditResult replaceRuleInProfile(const std::string& file,
                                const std::string& profileName,
                                const std::string& oldRuleRaw,
                                const std::string& newRule);

// Crash-safely replace a file's contents: write to a temp file in the same
// directory, fsync, verify the bytes, preserve permissions, then atomically
// rename over the original. Returns false (with `error` set) on failure,
// leaving the original untouched.
bool writeFileAtomically(const std::string& file, const std::string& content,
                         std::string& error);

// True if the process can load profiles into the kernel (i.e. runs as root).
bool canReloadProfiles();

// True if `dir` is the live kernel policy directory (/etc/apparmor.d), the one
// the kernel actually loads profiles from. Edits to any other directory (e.g. a
// readable copy) do not affect the running kernel until copied there and
// reloaded - the UI warns when writing outside it. Comparison is by canonical
// path, so symlinks and trailing slashes do not matter.
bool isLivePolicyDir(const std::string& dir);

struct ReloadResult {
    bool        ok = false;
    std::string message;
};

// Reload (replace) a profile into the kernel with `apparmor_parser -r <file>`.
// Requires root; captures the parser's output on failure.
ReloadResult reloadProfile(const std::string& file);

// Unload (remove) every profile in `file` from the kernel with
// `apparmor_parser -R <file>`. Requires root; captures output on failure.
ReloadResult unloadProfile(const std::string& file);

// --- Profile mode: enforce / complain / disable ----------------------------

// Pure header transform used by setComplainMode (exposed for testing). Given a
// profile header - the text from the optional `profile`/`hat` keyword up to but
// excluding the body '{' - return it with the `complain` flag present
// (complain=true) or absent (complain=false) in its `flags=(...)` clause. Adds
// the clause when switching a flagless profile to complain and drops an emptied
// clause when switching the last flag off; other flags are preserved. Returns
// the header unchanged when it is already in the requested state.
std::string setComplainInHeader(const std::string& header, bool complain);

// Switch a profile between enforce and complain mode by editing its flags in
// `file`, crash-safely (write temp, fsync, re-parse to validate, atomic
// rename). The file edit alone does not change the running kernel; call
// reloadProfile() afterwards (requires root) to apply it. Idempotent: returns
// ok with an explanatory message when already in the requested mode.
EditResult setComplainMode(const std::string& file,
                           const std::string& profileName, bool complain);

// Path of the boot-time disable symlink for `file` under `policyDir`
// (policyDir/disable/<basename>). Pure; touches nothing on disk.
std::string disableLinkPath(const std::string& policyDir,
                            const std::string& file);

// True if a disable symlink for `file` exists under `policyDir` (the file is
// set to stay unloaded across reboots).
bool isProfileFileDisabled(const std::string& policyDir,
                           const std::string& file);

// Disable the whole profile file: create the boot-persistent disable symlink in
// policyDir/disable/ and unload it from the kernel. AppArmor disables by file,
// so this affects every profile the file defines. Requires root.
ReloadResult disableProfileFile(const std::string& policyDir,
                                const std::string& file);

// Re-enable a disabled profile file: remove the disable symlink and reload the
// file into the kernel (apparmor_parser -r). Requires root.
ReloadResult enableProfileFile(const std::string& policyDir,
                               const std::string& file);

// Remove just the boot-time disable symlink for `file` under `policyDir`,
// without touching the kernel. Returns true on success, including when no link
// existed; sets `err` on failure. Used to re-enable a profile as a side effect
// of switching it to an active (enforce/complain) mode.
bool removeDisableLink(const std::string& policyDir, const std::string& file,
                       std::string& err);

} // namespace apparmor
