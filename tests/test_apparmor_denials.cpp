#include <catch2/catch_all.hpp>

#include "AppArmorDenials.h"
#include "AppArmorParser.h"
#include "AuditParser.h"

using namespace apparmor;

namespace {
audit::Event eventFromLine(const std::string& line) {
    audit::Event ev;
    auto rec = audit::parseLine(line);
    REQUIRE(rec.has_value());
    ev.timestamp = rec->timestamp;
    ev.serial = rec->serial;
    ev.records.push_back(std::move(*rec));
    return ev;
}
} // namespace

TEST_CASE("allowFromEvent extracts ALLOWED records, not DENIED ones") {
    const std::string allowed =
        R"(type=AVC msg=audit(1.0:1): apparmor="ALLOWED" operation="open" )"
        R"(class="file" profile="/usr/bin/app" name="/etc/app.conf" pid=42 )"
        R"(comm="app" requested_mask="r" denied_mask="r")";

    auto a = allowFromEvent(eventFromLine(allowed));
    REQUIRE(a.has_value());
    CHECK(a->profile == "/usr/bin/app");
    CHECK(a->target == "/etc/app.conf");
    CHECK(a->requestedMask == "r");
    CHECK_FALSE(denialFromEvent(eventFromLine(allowed)).has_value());

    const std::string denied =
        R"(type=AVC msg=audit(1.0:2): apparmor="DENIED" operation="open" profile="p")";
    CHECK_FALSE(allowFromEvent(eventFromLine(denied)).has_value());
}

TEST_CASE("denialFromEvent sets owner when fsuid == ouid") {
    // mknod on a file the task owns: fsuid == ouid -> an owner rule applies.
    const std::string owned =
        R"(type=AVC msg=audit(1.0:1): apparmor="DENIED" operation="mknod" )"
        R"(class="file" profile="/usr/bin/app" name="/home/u/.config/x" )"
        R"(pid=42 comm="app" requested_mask="c" denied_mask="c" )"
        R"(fsuid=1000 ouid=1000)";
    auto a = denialFromEvent(eventFromLine(owned));
    REQUIRE(a.has_value());
    CHECK(a->owner);

    // Accessing a file owned by someone else (fsuid != ouid): not owner.
    const std::string other =
        R"(type=AVC msg=audit(1.0:2): apparmor="DENIED" operation="open" )"
        R"(class="file" profile="/usr/bin/app" name="/etc/shadow" pid=42 )"
        R"(comm="app" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0)";
    auto b = denialFromEvent(eventFromLine(other));
    REQUIRE(b.has_value());
    CHECK_FALSE(b->owner);

    // No uid info at all: default to a non-owner rule.
    const std::string none =
        R"(type=AVC msg=audit(1.0:3): apparmor="DENIED" operation="open" )"
        R"(class="file" profile="/usr/bin/app" name="/tmp/x" pid=42 )"
        R"(comm="app" requested_mask="r" denied_mask="r")";
    auto c = denialFromEvent(eventFromLine(none));
    REQUIRE(c.has_value());
    CHECK_FALSE(c->owner);
}

TEST_CASE("correlateAllows distinguishes by-rule, complain-only and unknown") {
    auto profiles = parseText(R"(
profile enforced /usr/bin/enforced {
  /etc/allowed r,
}
profile lax /usr/bin/lax flags=(complain) {
  /etc/known r,
}
)",
                              "p");

    auto mk = [](const char* prof, const char* target, const char* mask) {
        DenialGroup g;
        g.sample.profile = prof;
        g.sample.operation = "open";
        g.sample.klass = "file";
        g.sample.target = target;
        g.sample.requestedMask = mask;
        g.count = 1;
        return g;
    };

    std::vector<DenialGroup> groups = {
        mk("/usr/bin/enforced", "/etc/allowed", "r"),  // matching allow rule
        mk("/usr/bin/lax", "/etc/known", "r"),         // matched -> by rule
        mk("/usr/bin/lax", "/etc/other", "r"),         // complain, no rule
        mk("/usr/bin/enforced", "/etc/x", "r"),        // enforce, no rule -> abstraction
        mk("/usr/bin/missing", "/x", "r"),             // profile not loaded
    };
    correlateAllows(groups, profiles);

    CHECK(groups[0].correlation == Correlation::AllowedByRule);
    CHECK(groups[0].matchedRule == "/etc/allowed r");
    CHECK(groups[1].correlation == Correlation::AllowedByRule);
    CHECK(groups[2].correlation == Correlation::ComplainOnly);
    CHECK(groups[3].correlation == Correlation::AllowedByRule); // via abstraction
    CHECK(groups[3].matchedRule.empty());
    CHECK(groups[4].correlation == Correlation::Unknown);
}

TEST_CASE("countRuleHits credits each rule for the events it mediates") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  /etc/allowed r,
  owner /home/*/data rw,
  deny /etc/secret/** rw,
}
)",
                              "app");
    REQUIRE(profiles.size() == 1);
    const Profile& p = profiles[0];
    REQUIRE(p.rules.size() == 3); // [0] allow /etc/allowed, [1] owner, [2] deny

    auto allow = [](const char* target, const char* mask, bool owner) {
        Denial d;
        d.profile = "/usr/bin/app";
        d.operation = "open";
        d.klass = "file";
        d.target = target;
        d.requestedMask = mask;
        d.owner = owner;
        return d;
    };
    auto deny = [](const char* target, const char* mask, double ts) {
        Denial d;
        d.profile = "/usr/bin/app";
        d.operation = "open";
        d.klass = "file";
        d.target = target;
        d.deniedMask = mask;
        d.timestamp = ts;
        return d;
    };

    std::vector<Denial> allows = {
        allow("/etc/allowed", "r", false),      // -> rule[0]
        allow("/etc/allowed", "r", false),      // -> rule[0]
        allow("/home/u/data", "rw", true),      // -> rule[1] (owner)
        allow("/home/u/data", "rw", false),     // owner rule can't cover -> none
    };
    std::vector<Denial> denials = {
        deny("/etc/secret/key", "r", 100),      // -> rule[2]
        deny("/etc/secret/key", "r", 200),      // -> rule[2]
        deny("/etc/elsewhere", "r", 150),        // implicit, matches no rule
    };

    auto hits = countRuleHits(p, denials, allows);
    REQUIRE(hits.size() == 3);
    CHECK(hits[0].count == 2);  // /etc/allowed r,
    CHECK(hits[1].count == 1);  // owner /home/*/data rw,  (non-owner ignored)
    CHECK(hits[2].count == 2);  // deny /etc/secret/** rw,
    CHECK(hits[2].firstSeen == 100);
    CHECK(hits[2].lastSeen == 200);
}

TEST_CASE("countRuleHits ignores events from other profiles") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  /etc/x r,
}
)",
                              "app");
    const Profile& p = profiles[0];

    auto mk = [](const char* prof) {
        Denial d;
        d.profile = prof;
        d.operation = "open";
        d.klass = "file";
        d.target = "/etc/x";
        d.requestedMask = "r";
        return d;
    };
    std::vector<Denial> allows = {mk("/usr/bin/app"), mk("/usr/bin/other")};
    auto hits = countRuleHits(p, {}, allows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].count == 1); // only the matching-profile event counted
}

TEST_CASE("globMatch handles stars, double-stars and braces") {
    CHECK(globMatch("/usr/bin/foo", "/usr/bin/foo"));
    CHECK_FALSE(globMatch("/usr/bin/foo", "/usr/bin/bar"));

    // '*' matches within a path segment but not across '/'.
    CHECK(globMatch("/usr/*/foo", "/usr/bin/foo"));
    CHECK_FALSE(globMatch("/usr/*/foo", "/usr/local/bin/foo"));

    // '**' crosses '/'.
    CHECK(globMatch("/usr/**", "/usr/a/b/c"));
    CHECK(globMatch("/home/*/.local/**", "/home/sigsegv/.local/share/x"));
    // As in AppArmor, a star right after '/' needs at least one character
    // that is not '/': "/dir/**" and "/dir/*" do not match "/dir/" itself.
    CHECK_FALSE(globMatch("/usr/**", "/usr/"));
    CHECK_FALSE(globMatch("/usr/*", "/usr/"));
    CHECK_FALSE(globMatch("/home/**/.git/**", "/home/u/p/.git/"));
    CHECK(globMatch("/home/**/.git/**", "/home/u/p/.git/objects/"));
    CHECK(globMatch("/home/**/.git/", "/home/u/p/.git/"));
    CHECK_FALSE(globMatch("/usr/*/foo", "/usr//foo"));
    CHECK(globMatch("/usr/lib*", "/usr/lib"));      // not after a '/': may be empty
    CHECK(globMatch("/usr/lib*/x", "/usr/lib64/x"));

    // Brace alternation, including the empty-alternative idiom.
    CHECK(globMatch("/{usr/,}bin/ping", "/usr/bin/ping"));
    CHECK(globMatch("/{usr/,}bin/ping", "/bin/ping"));
    CHECK(globMatch("/usr/lib{,64}/x", "/usr/lib64/x"));
    CHECK(globMatch("/usr/lib{,64}/x", "/usr/lib/x"));
    CHECK_FALSE(globMatch("/usr/lib{,64}/x", "/usr/lib32/x"));
}

TEST_CASE("denialFromEvent extracts AppArmor DENIED fields") {
    const std::string line =
        R"(type=AVC msg=audit(1781438984.083:229713): apparmor="DENIED" )"
        R"(operation="open" class="file" profile="/usr/lib64/thunderbird/glxtest" )"
        R"(name="/sys/devices/system/cpu/cpu3/cpu_capacity" pid=3150201 )"
        R"(comm="glxtest" requested_mask="r" denied_mask="r")";

    auto d = denialFromEvent(eventFromLine(line));
    REQUIRE(d.has_value());
    CHECK(d->profile == "/usr/lib64/thunderbird/glxtest");
    CHECK(d->operation == "open");
    CHECK(d->klass == "file");
    CHECK(d->target == "/sys/devices/system/cpu/cpu3/cpu_capacity");
    CHECK(d->deniedMask == "r");
    CHECK(d->comm == "glxtest");
    CHECK(d->pid == "3150201");
}

TEST_CASE("denialFromEvent ignores non-denials") {
    // An ALLOWED apparmor record is not a denial.
    auto allowed = denialFromEvent(eventFromLine(
        R"(type=AVC msg=audit(1.0:1): apparmor="ALLOWED" operation="open" profile="p")"));
    CHECK_FALSE(allowed.has_value());

    // A plain SYSCALL record is not an AppArmor event at all.
    auto syscall = denialFromEvent(eventFromLine(
        R"(type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=2 success=no)"));
    CHECK_FALSE(syscall.has_value());
}

TEST_CASE("aggregateDenials collapses identical denials and counts them") {
    auto mk = [](const char* prof, const char* op, const char* target,
                 double ts) {
        Denial d;
        d.profile = prof;
        d.operation = op;
        d.target = target;
        d.deniedMask = "r";
        d.timestamp = ts;
        return d;
    };
    std::vector<Denial> denials = {
        mk("/a", "open", "/etc/x", 10),
        mk("/a", "open", "/etc/x", 30),
        mk("/a", "open", "/etc/x", 20),
        mk("/b", "ptrace", "/c", 5),
    };

    auto groups = aggregateDenials(denials);
    REQUIRE(groups.size() == 2);
    // Sorted by descending count: the /etc/x group (3) comes first.
    CHECK(groups[0].sample.profile == "/a");
    CHECK(groups[0].count == 3);
    CHECK(groups[0].firstSeen == 10);
    CHECK(groups[0].lastSeen == 30);
    CHECK(groups[1].count == 1);
}

TEST_CASE("correlate distinguishes explicit, implicit and unknown denials") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  /etc/allowed r,
  deny /etc/secret/** rw,
}
)",
                              "app");

    auto mkGroup = [](const char* prof, const char* target, const char* mask) {
        DenialGroup g;
        g.sample.profile = prof;
        g.sample.operation = "open";
        g.sample.klass = "file";
        g.sample.target = target;
        g.sample.deniedMask = mask;
        g.count = 1;
        return g;
    };

    std::vector<DenialGroup> groups = {
        mkGroup("/usr/bin/app", "/etc/secret/key", "r"),  // explicit deny
        mkGroup("/usr/bin/app", "/etc/other", "r"),       // implicit
        mkGroup("/usr/bin/elsewhere", "/x", "r"),         // unknown profile
    };

    correlate(groups, profiles);

    CHECK(groups[0].correlation == Correlation::ExplicitDeny);
    CHECK(groups[0].matchedRule == "deny /etc/secret/** rw");
    CHECK(groups[1].correlation == Correlation::Implicit);
    CHECK(groups[2].correlation == Correlation::Unknown);
}

TEST_CASE("ptrace/signal correlation matches on peer and access mode") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  deny ptrace readby peer=/opt/zoom/zoom,
  ptrace read peer=/home/\*/app,
}
)",
                              "app");

    auto mk = [](const char* peer, const char* mask) {
        DenialGroup g;
        g.sample.profile = "/usr/bin/app";
        g.sample.operation = "ptrace";
        g.sample.klass = "ptrace";
        g.sample.target = peer;
        g.sample.requestedMask = mask;
        g.sample.deniedMask = mask;
        g.count = 1;
        return g;
    };

    std::vector<DenialGroup> groups = {
        mk("/home/*/rustrover", "readby"), // [0] no deny for this peer -> implicit
        mk("/opt/zoom/zoom", "readby"),    // [1] matches the zoom deny exactly
        mk("/opt/zoom/zoom", "trace"),     // [2] zoom deny is readby-only -> implicit
    };
    correlate(groups, profiles);

    CHECK(groups[0].correlation == Correlation::Implicit);
    CHECK(groups[1].correlation == Correlation::ExplicitDeny);
    CHECK(groups[1].matchedRule == "deny ptrace readby peer=/opt/zoom/zoom");
    CHECK(groups[2].correlation == Correlation::Implicit);

    // The allow rule's escaped-'*' peer glob matches the canonical peer name.
    std::vector<DenialGroup> allows = {mk("/home/*/app", "read")};
    correlateAllows(allows, profiles);
    CHECK(allows[0].correlation == Correlation::AllowedByRule);
    CHECK(allows[0].matchedRule == "ptrace read peer=/home/\\*/app");
}

TEST_CASE("correlation is owner-aware: owner rules don't cover non-owner access") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  owner /data/** rw,
  deny owner /secret/** rw,
}
)",
                              "app");

    auto mkGroup = [](const char* target, const char* mask, bool owner) {
        DenialGroup g;
        g.sample.profile = "/usr/bin/app";
        g.sample.operation = "open";
        g.sample.klass = "file";
        g.sample.target = target;
        g.sample.requestedMask = mask;
        g.sample.deniedMask = mask;
        g.sample.owner = owner;
        g.count = 1;
        return g;
    };

    SECTION("owner allow rule covers an owner access but not a non-owner one") {
        std::vector<DenialGroup> groups = {
            mkGroup("/data/x", "r", /*owner=*/true),   // owner -> covered
            mkGroup("/data/x", "r", /*owner=*/false),  // non-owner -> not covered
        };
        correlateAllows(groups, profiles);
        CHECK(groups[0].correlation == Correlation::AllowedByRule);
        // A non-owner access an owner rule cannot satisfy falls through to the
        // enforcing "must be via an abstraction" branch, never the owner rule.
        CHECK(groups[0].matchedRule == "owner /data/** rw");
        CHECK(groups[1].matchedRule.empty());
    }

    SECTION("owner deny rule only fires for an owner access") {
        std::vector<DenialGroup> groups = {
            mkGroup("/secret/k", "r", /*owner=*/true),   // owner -> explicit deny
            mkGroup("/secret/k", "r", /*owner=*/false),  // non-owner -> implicit
        };
        correlate(groups, profiles);
        CHECK(groups[0].correlation == Correlation::ExplicitDeny);
        CHECK(groups[0].matchedRule == "deny owner /secret/** rw");
        CHECK(groups[1].correlation == Correlation::Implicit);
    }

    SECTION("a plain rule covers both owner and non-owner access") {
        auto plain = parseText(R"(
profile app /usr/bin/app {
  /data/** rw,
}
)",
                               "app");
        std::vector<DenialGroup> groups = {
            mkGroup("/data/x", "r", /*owner=*/true),
            mkGroup("/data/x", "r", /*owner=*/false),
        };
        correlateAllows(groups, plain);
        CHECK(groups[0].matchedRule == "/data/** rw");
        CHECK(groups[1].matchedRule == "/data/** rw");
    }
}

TEST_CASE("a hard-link denial keeps its link target and matches link rules") {
    // What rustc's incremental build produces under a profile that gives
    // deps/* mrix but the incremental files only rw (the link subset check).
    const std::string line =
        R"(type=AVC msg=audit(1.0:7): apparmor="DENIED" operation="link" class="file" )"
        R"(profile="/opt/bin/claude" name="/home/u/RustroverProjects/p/target/debug/deps/p-1.rcgu.o" )"
        R"(pid=9 comm="rustc" requested_mask="xm" denied_mask="xm" fsuid=1000 ouid=1000 )"
        R"(target="/home/u/RustroverProjects/p/target/debug/incremental/p-x/s-y/z.o")";
    auto d = denialFromEvent(eventFromLine(line));
    REQUIRE(d.has_value());
    CHECK(d->target == "/home/u/RustroverProjects/p/target/debug/deps/p-1.rcgu.o");
    CHECK(d->linkTarget == "/home/u/RustroverProjects/p/target/debug/incremental/p-x/s-y/z.o");
    CHECK(d->owner);
    CHECK(isLinkDenial(*d));

    // Other operations do not take a target= as a link target.
    auto open = denialFromEvent(eventFromLine(
        R"(type=AVC msg=audit(1.0:8): apparmor="DENIED" operation="open" class="file" )"
        R"(profile="p" name="/x" requested_mask="r" denied_mask="r" target="/y")"));
    REQUIRE(open.has_value());
    CHECK(open->linkTarget.empty());
    CHECK_FALSE(isLinkDenial(*open));

    auto profiles = parseText(R"(
/opt/bin/claude {
  owner /home/*/RustroverProjects/**/target/*/deps/* mrix,
  audit deny owner link /home/*/RustroverProjects/**/deps/** -> /home/*/RustroverProjects/**/incremental/**,
}
/other {
  owner /home/*/RustroverProjects/**/target/*/deps/* rixm,
}
)");
    std::vector<DenialGroup> groups = aggregateDenials({*d});
    correlate(groups, profiles);
    REQUIRE(groups.size() == 1);
    CHECK(groups[0].correlation == Correlation::ExplicitDeny);
    CHECK(groups[0].matchedRule.find("link") != std::string::npos);

    // In a profile with only file rules for the new name it stays implicit:
    // the deps/* file rule does not cover a link.
    Denial other = *d;
    other.profile = "/other";
    groups = aggregateDenials({other});
    correlate(groups, profiles);
    REQUIRE(groups.size() == 1);
    CHECK(groups[0].correlation == Correlation::Implicit);

    // An allowed link is credited to the link rule that covers it.
    auto allowProfiles = parseText(R"(
/opt/bin/claude flags=(complain) {
  owner link /home/*/RustroverProjects/**/deps/** -> /home/*/RustroverProjects/**/incremental/**,
}
)");
    groups = aggregateDenials({*d});
    correlateAllows(groups, allowProfiles);
    REQUIRE(groups.size() == 1);
    CHECK(groups[0].correlation == Correlation::AllowedByRule);
    CHECK(groups[0].matchedRule.starts_with("owner link"));
}

TEST_CASE("a denial the profile file already allows: process runs an older profile") {
    // Zoom's helpers, read by Discord's process scanner, keep being denied
    // although the profile file has the rule: they run an older version of the
    // profile (no_new_privs tasks keep it while they run).
    const std::string line =
        R"(type=AVC msg=audit(1797787405.896:3626537): apparmor="DENIED" )"
        R"(operation="ptrace" class="ptrace" profile="/opt/zoom/zoom" )"
        R"(pid=1452028 comm="Utils" requested_mask="readby" )"
        R"(denied_mask="readby" peer="/usr/bin/discord")";
    auto d = denialFromEvent(eventFromLine(line));
    REQUIRE(d.has_value());
    CHECK(d->target == "/usr/bin/discord");

    auto correlated = [&](const std::string& profileText) {
        auto profiles = parseText(profileText, "opt.zoom.zoom");
        std::vector<DenialGroup> groups = aggregateDenials({*d});
        correlate(groups, profiles);
        REQUIRE(groups.size() == 1);
        return groups[0];
    };

    SECTION("the allow rule in the file is found and named") {
        auto g = correlated(R"(
/opt/zoom/zoom {
  /opt/zoom/** mr,
  ptrace (readby) peer=/usr/bin/discord,
}
)");
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == "ptrace (readby) peer=/usr/bin/discord");
        CHECK(g.profileFile == "opt.zoom.zoom");
        CHECK(std::string(correlationName(g.correlation)) ==
              "allowed by rule (process runs an older profile)");
    }

    SECTION("an explicit deny rule still wins") {
        auto g = correlated(R"(
/opt/zoom/zoom {
  ptrace (readby) peer=/usr/bin/discord,
  audit deny ptrace (readby) peer=/usr/bin/discord,
}
)");
        CHECK(g.correlation == Correlation::ExplicitDeny);
        CHECK(g.matchedRule == "audit deny ptrace (readby) peer=/usr/bin/discord");
    }

    SECTION("no allow rule, or one for another mode or peer: implicit") {
        auto g = correlated(R"(
/opt/zoom/zoom {
  ptrace (read) peer=/usr/bin/discord,
  ptrace (readby) peer=/usr/bin/slack,
}
)");
        CHECK(g.correlation == Correlation::Implicit);
        CHECK(g.matchedRule.empty());
    }

    SECTION("an escaped peer label in the rule matches the canonical name") {
        Denial esc = *d;
        esc.target = "/home/*/discord";
        auto profiles = parseText(R"(
/opt/zoom/zoom {
  ptrace (readby) peer=/home/\*/discord,
}
)");
        std::vector<DenialGroup> groups = aggregateDenials({esc});
        correlate(groups, profiles);
        REQUIRE(groups.size() == 1);
        CHECK(groups[0].correlation == Correlation::AllowedInFile);
        CHECK(groups[0].matchedRule == "ptrace (readby) peer=/home/\\*/discord");
    }
}

TEST_CASE("allowed-in-file needs the whole denied access covered") {
    auto profiles = parseText(R"(
profile app /usr/bin/app {
  /data/** r,
  /data/log/** w,
  owner /home/*/.cache/** rw,
  signal (receive) set=(term) peer=/usr/bin/other,
  signal (send) peer=/usr/bin/other,
}
/usr/bin/linker {
  /src/** rw,
  link /dst/** -> /src/**,
}
)",
                              "app");

    auto mk = [](const char* prof, const char* op, const char* klass,
                 const char* target, const char* mask, bool owner = false) {
        DenialGroup g;
        g.sample.profile = prof;
        g.sample.operation = op;
        g.sample.klass = klass;
        g.sample.target = target;
        g.sample.requestedMask = mask;
        g.sample.deniedMask = mask;
        g.sample.owner = owner;
        g.count = 1;
        return g;
    };

    std::vector<DenialGroup> groups = {
        mk("/usr/bin/app", "open", "file", "/data/a", "r"),       // [0] covered
        mk("/usr/bin/app", "open", "file", "/data/a", "rw"),      // [1] w missing
        mk("/usr/bin/app", "open", "file", "/data/log/x", "rw"),  // [2] r + w rules
        mk("/usr/bin/app", "open", "file", "/data/log/x", "a"),   // [3] w covers a
        mk("/usr/bin/app", "open", "file", "/home/u/.cache/f", "r", true),  // [4]
        mk("/usr/bin/app", "open", "file", "/home/u/.cache/f", "r", false), // [5]
        mk("/usr/bin/app", "signal", "signal", "/usr/bin/other", "receive"), // [6]
        mk("/usr/bin/app", "signal", "signal", "/usr/bin/other", "send"),    // [7]
        mk("/usr/bin/app", "capable", "cap", "", "net_raw"),     // [8] other class
    };
    correlate(groups, profiles);

    CHECK(groups[0].correlation == Correlation::AllowedInFile);
    CHECK(groups[0].matchedRule == "/data/** r");
    CHECK(groups[1].correlation == Correlation::Implicit);
    CHECK(groups[2].correlation == Correlation::AllowedInFile);
    CHECK(groups[3].correlation == Correlation::AllowedInFile);
    CHECK(groups[3].matchedRule == "/data/log/** w");
    CHECK(groups[4].correlation == Correlation::AllowedInFile); // owner access
    CHECK(groups[5].correlation == Correlation::Implicit);      // owner rule only
    // A signal rule limited to a set may not cover the denied signal.
    CHECK(groups[6].correlation == Correlation::Implicit);
    CHECK(groups[7].correlation == Correlation::AllowedInFile);
    CHECK(groups[8].correlation == Correlation::Implicit);

    // A hard link: file rules for the names do not cover it (the link subset
    // check), an explicit link rule does.
    DenialGroup link = mk("/usr/bin/linker", "link", "file", "/src/new", "rw");
    link.sample.linkTarget = "/src/old";
    DenialGroup linked = mk("/usr/bin/linker", "link", "file", "/dst/new", "rw");
    linked.sample.linkTarget = "/src/old";
    std::vector<DenialGroup> links = {link, linked};
    correlate(links, profiles);
    CHECK(links[0].correlation == Correlation::Implicit);
    CHECK(links[1].correlation == Correlation::AllowedInFile);
    CHECK(links[1].matchedRule == "link /dst/** -> /src/**");
}

TEST_CASE("a mkdir of a directory is not covered by a rule for what is inside it") {
    // git creating .git/ itself, under a profile that only has .git/**.
    const std::string line =
        R"(type=AVC msg=audit(1797791468.949:3634869): apparmor="DENIED" operation="mkdir" )"
        R"(class="file" profile="/usr/libexec/git-core/git" )"
        R"(name="/home/sigsegv/AndroidStudioProjects/ghvisualizerapp/.git/" pid=2728277 )"
        R"(comm="git" requested_mask="c" denied_mask="c" fsuid=1000 ouid=1000)";
    auto d = denialFromEvent(eventFromLine(line));
    REQUIRE(d.has_value());
    auto inside = parseText(R"(
/usr/libexec/git-core/git {
  owner /home/**/.git/** rw,
}
)");
    std::vector<DenialGroup> g = aggregateDenials({*d});
    correlate(g, inside);
    REQUIRE(g.size() == 1);
    CHECK(g[0].correlation == Correlation::Implicit);

    auto itself = parseText(R"(
/usr/libexec/git-core/git {
  owner /home/**/.git/** rw,
  owner /home/**/.git/ w,
}
)");
    g = aggregateDenials({*d});
    correlate(g, itself);
    REQUIRE(g.size() == 1);
    CHECK(g[0].correlation == Correlation::AllowedInFile);
    CHECK(g[0].matchedRule == "owner /home/**/.git/ w");
}
