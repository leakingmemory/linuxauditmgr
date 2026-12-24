#include <catch2/catch_all.hpp>

#include "AppArmorDenials.h"
#include "AppArmorEditor.h"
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

    // A star needs a character only when it is all of a path component, as
    // convert_aaregex_to_pcre in apparmor_parser has it.
    CHECK(globMatch("/usr/*bar", "/usr/bar"));
    CHECK(globMatch("/usr/**bar", "/usr/bar"));
    CHECK(globMatch("/usr/{,**}", "/usr/"));
    CHECK(globMatch("/usr/{*,x}", "/usr/"));

    // Character classes and escapes.
    CHECK(globMatch("/proc/[0-9]*/stat", "/proc/12/stat"));
    CHECK_FALSE(globMatch("/proc/[0-9]*/stat", "/proc/self/stat"));
    CHECK(globMatch("/tmp/[^.]*", "/tmp/x"));
    CHECK_FALSE(globMatch("/tmp/[^.]*", "/tmp/.x"));
    CHECK(globMatch("/a/\\*/\\{b\\}", "/a/*/{b}"));
    CHECK_FALSE(globMatch("/a/\\*/b", "/a/x/b"));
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

    // In a profile with only file rules for the new name it is implicit: no
    // rule allows the link (the deps/* rule has no `l`).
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

TEST_CASE("a denial the profile file already allows") {
    // Zoom's helpers, read by Discord's process scanner, keep being denied
    // although the profile file has the rule: for the process that is read,
    // the kernel uses the version of the profile which that process holds.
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
        CHECK(std::string(correlationName(g.correlation)) == "allowed by rule");
        // Without the file's time nothing is claimed about it.
        CHECK(fileTiming(g) == FileTiming::Unknown);
        CHECK(kindText(g) == "allowed by rule");

        // Denied after the file was last changed: another version was in use,
        // and for `readby` that can be the one the process holds.
        g.fileChanged = g.lastSeen - 60;
        CHECK(fileTiming(g) == FileTiming::UnchangedSince);
        CHECK(kindText(g) == "allowed by rule (older version in use)");
        CHECK(explain(g).find("Restart\nthe program that runs under\n    /opt/zoom/zoom\n") !=
              std::string::npos);
        CHECK(explainShort(g).find("runs under /opt/zoom/zoom still has the older version") !=
              std::string::npos);

        // Changed after the last denial: the rule may simply be newer.
        g.fileChanged = g.lastSeen + 60;
        CHECK(fileTiming(g) == FileTiming::ChangedSince);
        CHECK(kindText(g) == "allowed by rule (file changed since)");
        CHECK(explain(g).find("rule may be newer than they are") != std::string::npos);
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

    SECTION("the direction counts, in all the ways a rule can write it") {
        for (const char* rule :
             {"ptrace peer=/usr/bin/discord", "ptrace (read, readby) peer=/usr/bin/discord",
              "ptrace (read readby) peer=\"/usr/bin/discord\"", "ptrace readby",
              "ptrace (readby, tracedby)",
              "ptrace (readby) peer=/usr/bin/{discord,slack}", "ptrace"}) {
            CAPTURE(rule);
            auto g = correlated("/opt/zoom/zoom {\n  " + std::string(rule) + ",\n}\n");
            CHECK(g.correlation == Correlation::AllowedInFile);
            CHECK(g.matchedRule == rule);
        }
        // Rules for what zoom does to discord, or for another peer.
        for (const char* rule :
             {"ptrace (read) peer=/usr/bin/discord", "ptrace rw peer=/usr/bin/discord",
              "ptrace (trace, tracedby) peer=/usr/bin/discord", "ptrace readby peer=discord",
              // The peer belongs to the whole list, not only to its last item.
              "ptrace (readby, tracedby) peer=/usr/bin/slack",
              "ptrace (readby) peer=/usr/bin/discord-canary", "ptrace (readby) peer=/usr/*"}) {
            CAPTURE(rule);
            auto g = correlated("/opt/zoom/zoom {\n  " + std::string(rule) + ",\n}\n");
            CHECK(g.correlation == Correlation::Implicit);
        }
        // `rw` is short for read and trace.
        Denial read = *d;
        read.deniedMask = "read";
        auto profiles = parseText("/opt/zoom/zoom {\n  ptrace rw peer=/usr/bin/discord,\n}\n");
        std::vector<DenialGroup> groups = aggregateDenials({read});
        correlate(groups, profiles);
        CHECK(groups.at(0).correlation == Correlation::AllowedInFile);
    }

    SECTION("a rule in the peer's profile does not answer for this one") {
        auto g = correlated(R"(
/usr/bin/discord {
  ptrace (read) peer=/opt/zoom/zoom,
  ptrace (readby) peer=/usr/bin/discord,
}
/opt/zoom/zoom {
  /opt/zoom/** mr,
}
)");
        CHECK(g.correlation == Correlation::Implicit);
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

        // So does a quoted one, with a space in it.
        esc.target = "/home/u/my app";
        groups = aggregateDenials({esc});
        correlate(groups, parseText("/opt/zoom/zoom {\n"
                                    "  ptrace (readby) peer=\"/home/u/my app\",\n}\n"));
        CHECK(groups.at(0).correlation == Correlation::AllowedInFile);

        // The escaped star is that character, not a wildcard.
        esc.target = "/home/u/discord";
        groups = aggregateDenials({esc});
        correlate(groups, profiles);
        CHECK(groups.at(0).correlation == Correlation::Implicit);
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

    // A hard link: file rules without `l` do not allow it, a link rule does.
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

TEST_CASE("open of a directory: the trailing slash is part of the path") {
    // `ls /var/cache/distfiles` under /opt/bin/claude.
    const std::string line =
        R"(type=AVC msg=audit(1798088177.100:4100001): apparmor="DENIED" operation="open" )"
        R"(class="file" profile="/opt/bin/claude" name="/var/cache/distfiles/" pid=272001 )"
        R"(comm="ls" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0)";
    auto d = denialFromEvent(eventFromLine(line));
    REQUIRE(d.has_value());
    CHECK_FALSE(d->owner);

    auto correlated = [&](const std::string& rule) {
        auto profiles = parseText("/opt/bin/claude {\n  " + rule + ",\n}\n");
        std::vector<DenialGroup> groups = aggregateDenials({*d});
        correlate(groups, profiles);
        REQUIRE(groups.size() == 1);
        return groups[0];
    };
    for (const char* rule :
         {"/var/cache/distfiles/ r", "/var/cache/distfiles/{,**} r", "/var/cache/** r",
          "/var/cache/*/ r", "/{var,srv}/cache/distfiles/ rw", "r /var/cache/distfiles/",
          "file /var/cache/distfiles/ r", "\"/var/cache/distfiles/\" r", "file"}) {
        CAPTURE(rule);
        auto g = correlated(rule);
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == rule);
        // Restarting is not the answer here: opens use the newest profile.
        g.fileChanged = g.lastSeen + 440;
        CHECK(kindText(g) == "allowed by rule (file changed since)");
        g.fileChanged = g.lastSeen - 440;
        CHECK(explain(g).find("was not reloaded") != std::string::npos);
        CHECK(explain(g).find("still has an older version") == std::string::npos);
    }
    for (const char* rule :
         {"/var/cache/distfiles/** r", "/var/cache/distfiles/* r", "/var/cache/distfiles r",
          "/var/cache/* r", "owner /var/cache/distfiles/ r", "/var/cache/distfiles/ w",
          "file /var/cache/distfiles/ w"}) {
        CAPTURE(rule);
        CHECK(correlated(rule).correlation == Correlation::Implicit);
    }
}

namespace {
// rustc hard-linking an object file from incremental/ into deps/, refused.
const std::string kLinkName =
    "/home/sigsegv/RustroverProjects/ghvisualize/target/debug/deps/"
    "ghvisualize-e09d380c8b27d7ba.2dq1uw4syl4khi4vv4tm4iawz.0wys44p.rcgu.o";
const std::string kLinkTarget =
    "/home/sigsegv/RustroverProjects/ghvisualize/target/debug/incremental/"
    "ghvisualize-39cri2x0t9tz0/s-hpd9lp2xi2-0p2x5sp-working/2dq1uw4syl4khi4vv4tm4iawz.o";

std::string linkRecord(const std::string& mask, const std::string& extra = "",
                       const std::string& verdict = "DENIED") {
    return "type=AVC msg=audit(1798086651.200:4099001): apparmor=\"" + verdict +
           "\" operation=\"link\" class=\"file\" " + extra +
           "profile=\"/opt/bin/claude\" name=\"" + kLinkName +
           "\" pid=273185 comm=\"cpy 2dq1uw4syl4\" requested_mask=\"" + mask +
           "\" denied_mask=\"" + mask + "\" fsuid=1000 ouid=1000 target=\"" + kLinkTarget + "\"";
}

const std::string kLinkRule =
    "owner link /home/*/RustroverProjects/*/target/debug/deps/* -> "
    "/home/*/RustroverProjects/*/target/debug/incremental/**";
const std::string kDeps = "owner /home/*/RustroverProjects/*/target/debug/deps/* ";
const std::string kIncremental = "owner /home/*/RustroverProjects/*/target/debug/incremental/** ";

DenialGroup correlatedLink(const std::string& record, const std::vector<std::string>& rules,
                           const std::string& flags = "") {
    std::string text = "/opt/bin/claude " + flags + "{\n";
    for (const auto& r : rules)
        text += "  " + r + (r.starts_with("include") ? "\n" : ",\n");
    auto profiles = parseText(text + "}\n", "opt.bin.claude");
    auto d = flags.empty() ? denialFromEvent(eventFromLine(record))
                           : allowFromEvent(eventFromLine(record));
    REQUIRE(d.has_value());
    std::vector<DenialGroup> groups = aggregateDenials({*d});
    if (flags.empty())
        correlate(groups, profiles);
    else
        correlateAllows(groups, profiles);
    REQUIRE(groups.size() == 1);
    return groups[0];
}

std::string allowRule(const DenialGroup& g) {
    return buildRule(g, Decision::Allow).value_or("none");
}
} // namespace

TEST_CASE("a hard link refused by the link subset check is not 'allowed by rule'") {
    const std::string xm = linkRecord("xm");
    using Rules = std::vector<std::string>;

    SECTION("the link rule matches, but `l` in a broad rule asks for the check") {
        auto g = correlatedLink(xm, {kLinkRule, kDeps + "rwlmix", kIncremental + "rwl"});
        CHECK(isLinkSubsetDenial(g.sample));
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(kindText(g) == "link subset check (target lacks mix)");
        REQUIRE(g.linkSubset.has_value());
        CHECK(g.linkSubset->missing == "mix");
        CHECK(g.linkSubset->nameRules == Rules{kDeps + "rwlmix"});
        CHECK(g.linkSubset->testRules == Rules{kDeps + "rwlmix"});
        CHECK(g.linkSubset->targetDenyRules.empty());
        CHECK(g.matchedRule == kIncremental + "rwl"); // where they could be added

        // The rule for the target, not one for the name or the pair.
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mrix,");
        CHECK(*buildRule(g, Decision::Deny) ==
              "deny owner link " + kLinkName + " -> " + kLinkTarget + ",");

        const std::string why = explain(g);
        CHECK(why.find("The target lacks: mix") != std::string::npos);
        CHECK(why.find("    " + kDeps + "rwlmix,\n") != std::string::npos);
        CHECK(why.find("older") == std::string::npos);
        CHECK(why.find("neither does restarting") != std::string::npos);
    }

    SECTION("the suggested rule makes the file allow the link") {
        Rules rules = {kLinkRule, kDeps + "rwlmix", kIncremental + "rw"};
        std::string rule = allowRule(correlatedLink(xm, rules));
        REQUIRE(rule.ends_with(" mrix,"));
        rule.pop_back();
        rules.push_back(rule);
        auto g = correlatedLink(xm, rules);
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == rule);
        CHECK_FALSE(g.linkSubset.has_value());
    }

    SECTION("the check passes in the file now: another version was in use") {
        auto g = correlatedLink(xm, {kLinkRule, kDeps + "rwlmix", kIncremental + "mrwix"});
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == kIncremental + "mrwix");
        g.fileChanged = g.lastSeen - 60;
        CHECK(kindText(g) == "allowed by rule (older version in use)");
        CHECK(explain(g).find("was not reloaded") != std::string::npos);
        g.fileChanged = g.lastSeen + 60;
        CHECK(kindText(g) == "allowed by rule (file changed since)");
    }

    SECTION("only the link rule is left: no check, whatever the permissions") {
        auto g = correlatedLink(xm, {kLinkRule, kDeps + "mrwix", kIncremental + "rw"});
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == kLinkRule);
        // `link subset` asks for it too.
        std::string subset = kLinkRule;
        subset.replace(subset.find("link"), 4, "link subset");
        g = correlatedLink(xm, {subset, kDeps + "mrwix", kIncremental + "rw"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(g.linkSubset->testRules == Rules{subset});
    }

    SECTION("ix gives m, and the target may have it from another rule") {
        auto g = correlatedLink(linkRecord("x"),
                                {kDeps + "rwlix", kIncremental + "rw", kIncremental + "m"});
        REQUIRE(g.linkSubset.has_value());
        CHECK(g.linkSubset->missing == "ix");
        CHECK(allowRule(g) == "owner " + kLinkTarget + " rix,");
    }

    SECTION("other permissions, and no more than what is missing") {
        auto g = correlatedLink(linkRecord("wacd"), {kDeps + "rwl", kIncremental + "r"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(allowRule(g) == "owner " + kLinkTarget + " w,");
        g = correlatedLink(linkRecord("k"), {kDeps + "rwkl", kIncremental + "rw"});
        CHECK(allowRule(g) == "owner " + kLinkTarget + " k,");
    }

    SECTION("an owner rule only counts for the task's own files") {
        std::string other = xm;
        other.replace(other.find("ouid=1000"), 9, "ouid=0");
        const std::string deps = kDeps.substr(6), incremental = kIncremental.substr(6);
        auto g = correlatedLink(other, {deps + "rwlmix", incremental + "rw",
                                        kIncremental + "mrix"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(allowRule(g) == kLinkTarget + " mrix,");
        g = correlatedLink(xm, {deps + "rwlmix", incremental + "rw", kIncremental + "mrix"});
        CHECK(g.correlation == Correlation::AllowedInFile);
    }

    SECTION("the exec mode is the new name's, never another one") {
        auto g = correlatedLink(xm, {kDeps + "rwlmPx", kIncremental + "rw"});
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mrPx,");
        g = correlatedLink(xm, {kDeps + "rlmPx -> tool", kIncremental + "rw"});
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mrPx -> tool,");

        // Executable in another mode: a second exec rule for the target would
        // conflict with the one it has, so none is suggested.
        const std::string differs =
            linkRecord("x", "info=\"link not subset of target\" error=-13 ");
        g = correlatedLink(differs, {kDeps + "mrwlix", kIncremental + "mrwPx"});
        CHECK(g.sample.info == "link not subset of target");
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(g.linkSubset->execDiffers);
        CHECK(kindText(g) == "link subset check (exec modes differ)");
        CHECK(allowRule(g) == "none");
        CHECK(buildRule(g, Decision::Deny).has_value());
        // Px scrubs the environment and px does not: a Px name may link to a
        // px target, not the other way round.
        g = correlatedLink(differs, {kDeps + "mrwlPx", kIncremental + "mrwpx"});
        CHECK(g.correlation == Correlation::AllowedInFile);
        g = correlatedLink(differs, {kDeps + "mrwlpx", kIncremental + "mrwPx"});
        CHECK(g.correlation == Correlation::LinkSubset);
        // A rule for the exact path decides over one with wildcards.
        g = correlatedLink(differs, {kDeps + "mrwlix", kIncremental + "mrwPx",
                                     "owner " + kLinkTarget + " ix"});
        CHECK(g.correlation == Correlation::AllowedInFile);
    }

    SECTION("a deny rule on the target cannot be fixed by an allow rule") {
        const std::string deny = "deny /home/**/incremental/** m";
        auto g = correlatedLink(xm, {kDeps + "rwlmix", kIncremental + "mrwix", deny});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(g.linkSubset->missing == "m");
        CHECK(g.linkSubset->targetDenyRules == Rules{deny});
        CHECK(allowRule(g) == "none");
        // One on the new name takes away what the target would have to match.
        g = correlatedLink(xm, {kDeps + "rwlmix", kIncremental + "rw",
                                "deny /home/**/deps/* mx"});
        CHECK(g.correlation == Correlation::AllowedInFile);
    }

    SECTION("rules in included files are not known, the kernel's word is") {
        const std::string include = "include <abstractions/rust>";
        auto g = correlatedLink(xm, {include, kLinkRule, kIncremental + "rw"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(g.linkSubset->missing == "mx");
        CHECK(g.linkSubset->nameRules.empty());
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mix,");
        CHECK(explain(g).find("files it includes") != std::string::npos);
        g = correlatedLink(xm, {include, kLinkRule, kIncremental + "mrwix"});
        CHECK(g.correlation == Correlation::AllowedInFile);
        // The modes differ, but the name's is not known: nothing to suggest.
        g = correlatedLink(linkRecord("x", "info=\"link not subset of target\" error=-13 "),
                           {include, kLinkRule, kIncremental + "mrwix"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(allowRule(g) == "none");
    }

    SECTION("no rule for the link: mask l, and a link rule is suggested") {
        const std::string pair = "owner link " + kLinkName + " -> " + kLinkTarget + ",";
        auto g = correlatedLink(linkRecord("l"), {kDeps + "mrwix", kIncremental + "rw"});
        CHECK_FALSE(isLinkSubsetDenial(g.sample));
        CHECK(g.correlation == Correlation::Implicit);
        CHECK(allowRule(g) == pair);
        // Also when the file lost the rule that the kernel still had.
        g = correlatedLink(xm, {kDeps + "mrwix", kIncremental + "rw"});
        CHECK(g.correlation == Correlation::Implicit);
        CHECK(allowRule(g) == pair);
        // The file has the rule by now: allowed, or not, by the subset check.
        g = correlatedLink(linkRecord("l"), {kLinkRule, kDeps + "mrwix", kIncremental + "rw"});
        CHECK(g.correlation == Correlation::AllowedInFile);
        CHECK(g.matchedRule == kLinkRule);
        g = correlatedLink(linkRecord("l"), {kLinkRule, kDeps + "mrwlix", kIncremental + "rw"});
        CHECK(g.correlation == Correlation::LinkSubset);
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mrix,");
        // `file,` allows every link: the permissions are the same everywhere.
        g = correlatedLink(linkRecord("l"), {"file"});
        CHECK(g.correlation == Correlation::AllowedInFile);
    }

    SECTION("in complain mode it is logged as allowed, but would be denied") {
        const std::string allowed = linkRecord("xm", "", "ALLOWED");
        auto g = correlatedLink(allowed, {kLinkRule, kDeps + "rwlmix", kIncremental + "rw"},
                                "flags=(complain) ");
        CHECK(g.correlation == Correlation::ComplainOnly);
        CHECK(allowRule(g) == "owner " + kLinkTarget + " mrix,");
        g = correlatedLink(allowed, {kLinkRule, kDeps + "mrwix", kIncremental + "rw"},
                           "flags=(complain) ");
        CHECK(g.correlation == Correlation::AllowedByRule);
        CHECK(g.matchedRule == kLinkRule);
    }
}

TEST_CASE("rule hits: no deny rule is credited for the link subset check") {
    auto profiles = parseText("/opt/bin/claude {\n  " + kDeps + "rwlmix,\n" +
                              "  audit deny /home/**/deps/* x,\n}\n");
    REQUIRE(profiles.size() == 1);
    auto d = denialFromEvent(eventFromLine(linkRecord("xm")));
    REQUIRE(d.has_value());
    auto hits = countRuleHits(profiles[0], {*d}, {});
    REQUIRE(hits.size() == 2);
    CHECK(hits[0].count == 0);
    CHECK(hits[1].count == 0);
}
