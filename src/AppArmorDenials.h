#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#include "AppArmorParser.h"
#include "AuditParser.h"

// Correlates AppArmor "DENIED" events from the audit log with the deny rules in
// the loaded profiles, to answer "which denials are happening, and which are an
// explicit deny rule versus an implicit (nothing-allowed-it) denial".
namespace apparmor {

// A single AppArmor DENIED record extracted from an audit event.
struct Denial {
    std::string profile;       // the confined profile that was denied
    std::string operation;     // ptrace, open, link, signal, ...
    std::string klass;         // "file", "ptrace", "signal", ...
    std::string target;        // denied path (file ops) or peer (ptrace/signal)
    std::string requestedMask; // e.g. "r", "wr", "readby"
    std::string deniedMask;
    std::string comm;
    std::string pid;
    double      timestamp = 0.0;
    bool        owner = false; // task fsuid == file ouid: an owner rule applies
    // operation "link": the existing file the new name (`target`) would link
    // to (the record's target= field); empty otherwise.
    std::string linkTarget;
};

// A hard-link denial with a known link target. AppArmor denies a link when
// the new name would get permissions its target lacks (the link "subset"
// check); the denied mask lists those permissions. A file rule cannot fix
// that; an explicit `link <name> -> <target>,` rule can.
bool isLinkDenial(const Denial& d);

// Extract an AppArmor denial from a parsed audit event, or nullopt if the event
// is not an AppArmor DENIED record.
std::optional<Denial> denialFromEvent(const audit::Event& event);

// Extract an AppArmor ALLOWED record (logged in complain mode, or by an `audit`
// allow rule) into the same structure, or nullopt if it is not one.
std::optional<Denial> allowFromEvent(const audit::Event& event);

// How a group relates to the loaded profiles. Unknown applies to both; the
// next three describe denials, the last two describe allows.
enum class Correlation {
    Unknown,       // the profile was not found among the loaded profiles
    ExplicitDeny,  // an explicit `deny` rule in the profile matches
    Implicit,      // no rule allowed it (a silent/default denial)
    // Denied although allow rules in the profile file cover it: the process
    // that was checked runs an older version of the profile (a task with
    // no_new_privs keeps it while it runs), or the file was not reloaded.
    // Adding the rule again does not help.
    AllowedInFile,
    AllowedByRule, // an explicit allow rule in the profile matches
    ComplainOnly,  // allowed only because the profile is in complain mode
};

const char* correlationName(Correlation c);

// Identical denials collapsed together, with a count and time span.
struct DenialGroup {
    Denial      sample;
    std::size_t count = 0;
    double      firstSeen = 0.0;
    double      lastSeen = 0.0;
    Correlation correlation = Correlation::Unknown;
    std::string matchedRule;  // raw text of the matching rule, if any
    std::string profileFile;  // source file of the matched profile (for editing)
};

// Collapse identical denials (same profile/operation/target/denied mask).
// Result is sorted by descending count.
std::vector<DenialGroup> aggregateDenials(const std::vector<Denial>& denials);

// Set each group's correlation/matchedRule against the loaded profiles (for
// denial groups): a matching deny rule makes it ExplicitDeny; otherwise, when
// allow rules in the profile cover the whole denied access, AllowedInFile
// (matchedRule is the first of them); otherwise Implicit.
void correlate(std::vector<DenialGroup>& groups,
               const std::vector<Profile>& profiles);

// Same, for allow groups: looks for a matching allow rule (AllowedByRule),
// otherwise flags entries permitted only because the profile is in complain
// mode (ComplainOnly).
void correlateAllows(std::vector<DenialGroup>& groups,
                     const std::vector<Profile>& profiles);

// How often a single rule in a profile was hit by the audit log.
struct RuleHitCount {
    std::size_t count = 0;     // number of matching audit events
    double      firstSeen = 0.0;
    double      lastSeen = 0.0;
};

// Count, per rule of `profile`, how many audit events that rule mediated. The
// returned vector is parallel to profile.rules (result[i] is for rules[i]).
// `denials` and `allows` are the DENIED / ALLOWED records extracted from the
// log; a deny rule is credited for the denials it matches, an allow rule for
// the allows it matches, using the same matching as the correlation passes
// (so only the first matching rule of a kind is credited, like the kernel).
std::vector<RuleHitCount> countRuleHits(const Profile& profile,
                                        const std::vector<Denial>& denials,
                                        const std::vector<Denial>& allows);

// Find a loaded profile by its name or attachment, searching child profiles
// too, or nullptr if it is not among `profiles`. Used to locate a denial's peer
// profile so a complementary rule can be written there.
const Profile* findProfileByName(const std::vector<Profile>& profiles,
                                 const std::string& name);

// AppArmor-style glob match. Supports '?', '*' (does not cross '/'), '**'
// (crosses '/') and '{a,b,c}' alternation. Used to match denied paths against
// file rule patterns.
bool globMatch(const std::string& pattern, const std::string& text);

} // namespace apparmor
