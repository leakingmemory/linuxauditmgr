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
    // Denied path (file ops), peer (ptrace/signal) or capability name (see
    // isCapabilityDenial).
    std::string target;
    std::string requestedMask; // e.g. "r", "wr", "readby"
    std::string deniedMask;
    std::string comm;
    std::string pid;
    double      timestamp = 0.0;
    bool        owner = false; // task fsuid == file ouid: an owner rule applies
    // operation "link": the existing file the new name (`target`) would link
    // to (the record's target= field); empty otherwise.
    std::string linkTarget;
    std::string info; // the kernel's info= remark, usually empty
};

// The kind of rule that decides on this access; Other for a class that is not
// known here.
RuleKind ruleKindFor(const Denial& d);

// A refused capability (operation "capable"). Its target is the name as rules
// write it ("sys_ptrace"), or "capability <number>" when the record has only a
// number that is not known here. The name is what the log says, so it goes into
// a rule only if it is a capability name.
bool isCapabilityDenial(const Denial& d);

// Can `name` be a capability's name in a rule: lower-case letters and '_' only?
bool isCapabilityName(const std::string& name);

// The capabilities a `capability` rule names; none when it is for all of them
// (`capability,`).
std::vector<std::string> capabilitiesOf(const Rule& rule);

// A hard-link denial with a known link target.
bool isLinkDenial(const Denial& d);

// A hard link the kernel refused in its link subset check. It decides on a
// link in two steps (profile_path_link in security/apparmor/file.c):
//  1. A rule must allow this name for this target: `link <name> -> <target>,`
//     or `l` in a file rule for the name. If none does, the denied mask is `l`.
//  2. If one of the matching rules asks for it - `l` in a file rule does, and
//     `link subset` - the target must have every permission the new name has,
//     in the same exec mode. If not, the denied mask lists what the target
//     lacks, never `l`.
// So a mask without `l` means that the link rule did match, and that neither
// another link rule nor permissions for the new name can help.
bool isLinkSubsetDenial(const Denial& d);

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
    // A hard link that the link subset check refuses: see LinkSubset.
    LinkSubset,
    // Denied although the profile file allows the whole access: the kernel
    // used another version of the profile. See fileTiming for what is known
    // about it. Adding the rule again does not help.
    AllowedInFile,
    AllowedByRule, // an explicit allow rule in the profile matches
    ComplainOnly,  // allowed only because the profile is in complain mode
};

const char* correlationName(Correlation c);

// Why the link subset check refuses a hard link, going by the profile file.
// Rules are given as Rule::raw. The file may not show all of it: rules in
// included files are not read.
struct LinkSubset {
    std::string missing;      // what the target lacks, as rule permissions: "mix"
    bool execDiffers = false; // both have `x`, but in different exec modes
    // Permissions that make the check pass when a rule gives them to the
    // target ("mrix", "Px -> name"): the missing ones, in the exec mode the new
    // name has. Empty when adding a rule cannot do it.
    std::string grant;
    std::vector<std::string> nameRules; // give the new name what is missing
    std::vector<std::string> testRules; // ask for the check
    std::vector<std::string> targetDenyRules; // deny it on the target
};

// Identical denials collapsed together, with a count and time span.
struct DenialGroup {
    Denial      sample;
    std::size_t count = 0;
    double      firstSeen = 0.0;
    double      lastSeen = 0.0;
    Correlation correlation = Correlation::Unknown;
    // Raw text of the matching rule, if any. For LinkSubset, the rule that
    // covers the link's target most closely (where permissions could be added).
    std::string matchedRule;
    std::string profileFile;  // source file of the matched profile (for editing)
    double      fileChanged = 0.0; // when that file was last changed; 0: unknown
    std::optional<LinkSubset> linkSubset; // set for LinkSubset, and for such a
                                          // link in complain mode
};

// Whether the profile file was changed after the last denial of a group, so
// that a rule in it may be newer than the denials.
enum class FileTiming { Unknown, ChangedSince, UnchangedSince };
FileTiming fileTiming(const DenialGroup& g);

// The group's kind for a list: correlationName plus what is known about it,
// e.g. "link subset check (target lacks mix)".
std::string kindText(const DenialGroup& g);

// What happened and what to do about it, in lines of text, for a group that
// is LinkSubset, AllowedInFile or has linkSubset set; empty for others.
std::string explain(const DenialGroup& g);

// The same in a sentence or two on one line, for a dialog.
std::string explainShort(const DenialGroup& g);

// Collapse identical denials (same profile/operation/target/denied mask, and
// link target).
// Result is sorted by descending count.
std::vector<DenialGroup> aggregateDenials(const std::vector<Denial>& denials);

// Set each group's correlation/matchedRule against the loaded profiles (for
// denial groups): a matching deny rule makes it ExplicitDeny; otherwise, when
// allow rules in the profile cover the whole denied access, AllowedInFile
// (matchedRule is the first of them); a hard link that has a rule but does not
// pass the link subset check, LinkSubset; otherwise Implicit.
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
// (crosses '/'), '[a-z]' and '[^a-z]' classes, '{a,b,c}' alternation and
// backslash escapes. Used to match denied paths against file rule patterns,
// and peers against peer= patterns.
bool globMatch(const std::string& pattern, const std::string& text);

} // namespace apparmor
