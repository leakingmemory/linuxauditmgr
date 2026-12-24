#include <catch2/catch_all.hpp>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>

#include "AppArmorDenials.h"
#include "AppArmorEditor.h"
#include "AppArmorParser.h"

using namespace apparmor;

namespace {
Denial fileDenial(const char* profile, const char* target, const char* mask) {
    Denial d;
    d.profile = profile;
    d.operation = "open";
    d.klass = "file";
    d.target = target;
    d.deniedMask = mask;
    return d;
}

std::filesystem::path writeTemp(const std::string& name,
                                const std::string& content) {
    auto dir = std::filesystem::temp_directory_path() /
               ("aaedit_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    auto path = dir / name;
    std::ofstream(path) << content;
    return path;
}

std::string slurp(const std::filesystem::path& p) {
    std::ifstream in(p);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}
} // namespace

TEST_CASE("buildRule renders allow and deny rules per class") {
    CHECK(*buildRule(fileDenial("p", "/etc/foo", "r"), Decision::Allow) ==
          "/etc/foo r,");
    CHECK(*buildRule(fileDenial("p", "/etc/foo", "wr"), Decision::Deny) ==
          "deny /etc/foo wr,");

    Denial ptrace;
    ptrace.operation = "ptrace";
    ptrace.klass = "ptrace";
    ptrace.target = "/usr/bin/peer";
    ptrace.deniedMask = "readby";
    CHECK(*buildRule(ptrace, Decision::Allow) ==
          "ptrace (readby) peer=/usr/bin/peer,");
    CHECK(*buildRule(ptrace, Decision::Deny) ==
          "deny ptrace (readby) peer=/usr/bin/peer,");

    Denial sig;
    sig.operation = "signal";
    sig.klass = "signal";
    sig.target = "unconfined"; // the special keyword is not quoted
    sig.deniedMask = "receive";
    CHECK(*buildRule(sig, Decision::Allow) == "signal (receive) peer=unconfined,");

    Denial dbus;
    dbus.klass = "dbus";
    CHECK_FALSE(buildRule(dbus, Decision::Allow).has_value());
}

TEST_CASE("buildRule emits an owner rule when the access is owner-conditional") {
    Denial d = fileDenial("p", "/home/sigsegv/.config/x", "rc");
    d.owner = true;
    // owner sits after the (absent/deny) decision qualifier, before the path.
    CHECK(*buildRule(d, Decision::Allow) ==
          "owner /home/sigsegv/.config/x rw,");
    CHECK(*buildRule(d, Decision::Deny) ==
          "deny owner /home/sigsegv/.config/x rw,");
    d.owner = false;
    CHECK(*buildRule(d, Decision::Allow) == "/home/sigsegv/.config/x rw,");
}

TEST_CASE("isLivePolicyDir recognises the live kernel policy directory") {
    CHECK(isLivePolicyDir("/etc/apparmor.d"));
    CHECK(isLivePolicyDir("/etc/apparmor.d/"));      // trailing slash
    CHECK(isLivePolicyDir("/etc/apparmor.d/../apparmor.d")); // normalised
    CHECK_FALSE(isLivePolicyDir("/home/user/apparmor.d"));
    CHECK_FALSE(isLivePolicyDir("/etc/apparmor.d/abstractions"));
    CHECK_FALSE(isLivePolicyDir(""));
}

TEST_CASE("ptrace peer with a glob profile name is escaped, not wildcarded") {
    // The peer is a profile NAME containing a literal '*' (from its attachment
    // glob). It must be escaped (\*) so the kernel matches that literal '*';
    // an unescaped '*' is a wildcard the kernel will not match against it.
    Denial d;
    d.operation = "ptrace";
    d.klass = "ptrace";
    d.profile = "/home/*/.local/share/app/jspawnhelper";
    d.target = "/home/*/.local/share/app/rustrover";
    d.deniedMask = "readby";
    CHECK(*buildRule(d, Decision::Allow) ==
          R"(ptrace (readby) peer=/home/\*/.local/share/app/rustrover,)");
    // The complementary peer rule escapes our own (globbed) profile name too.
    CHECK(*buildPeerRule(d, Decision::Allow) ==
          R"(ptrace (read) peer=/home/\*/.local/share/app/jspawnhelper,)");
}

TEST_CASE("buildPeerRule builds the complementary rule for the peer profile") {
    Denial d;
    d.operation = "ptrace";
    d.klass = "ptrace";
    d.profile = "/usr/bin/jspawnhelper";              // our profile
    d.target = "/usr/bin/rustrover";                  // the peer
    d.deniedMask = "readby";

    // The peer profile needs the inverse mode (readby -> read) with peer = us.
    CHECK(*buildPeerRule(d, Decision::Allow) ==
          "ptrace (read) peer=/usr/bin/jspawnhelper,");
    CHECK(*buildPeerRule(d, Decision::Deny) ==
          "deny ptrace (read) peer=/usr/bin/jspawnhelper,");

    // The other ptrace directions and signals invert too.
    d.deniedMask = "tracedby";
    CHECK(*buildPeerRule(d, Decision::Allow) ==
          "ptrace (trace) peer=/usr/bin/jspawnhelper,");

    Denial sig;
    sig.operation = "signal";
    sig.klass = "signal";
    sig.profile = "/usr/bin/a";
    sig.target = "/usr/bin/b";
    sig.deniedMask = "receive";
    CHECK(*buildPeerRule(sig, Decision::Allow) ==
          "signal (send) peer=/usr/bin/a,");

    // No peer rule for unconfined peers or non-peer-mediated classes.
    Denial unconf = d;
    unconf.target = "unconfined";
    CHECK_FALSE(buildPeerRule(unconf, Decision::Allow).has_value());
    Denial file;
    file.klass = "file";
    file.profile = "/p";
    file.target = "/etc/x";
    file.deniedMask = "r";
    CHECK_FALSE(buildPeerRule(file, Decision::Allow).has_value());
}

TEST_CASE("setOwnerQualifier adds/removes owner, preserving qualifier order") {
    // Add owner.
    CHECK(setOwnerQualifier("/home/u/x rw,", true) == "owner /home/u/x rw,");
    CHECK(setOwnerQualifier("deny /home/u/x rw,", true) ==
          "deny owner /home/u/x rw,");
    CHECK(setOwnerQualifier("audit deny /x r,", true) ==
          "audit deny owner /x r,");
    // Remove owner.
    CHECK(setOwnerQualifier("owner /home/u/x rw,", false) == "/home/u/x rw,");
    CHECK(setOwnerQualifier("deny owner /x r,", false) == "deny /x r,");
    // Idempotent: adding when present / removing when absent is a no-op.
    CHECK(setOwnerQualifier("owner /x r,", true) == "owner /x r,");
    CHECK(setOwnerQualifier("/x r,", false) == "/x r,");
    // The path/perms (the body) are left untouched, including embedded spaces.
    CHECK(setOwnerQualifier("\"/home/u/a b\" rw,", true) ==
          "owner \"/home/u/a b\" rw,");
}

TEST_CASE("ruleSupportsOwner is true only for file and link rules") {
    CHECK(ruleSupportsOwner("/etc/x r,"));
    CHECK(ruleSupportsOwner("owner /home/u/x rw,"));
    CHECK(ruleSupportsOwner("link /a/** -> /b/**,"));
    CHECK_FALSE(ruleSupportsOwner("signal (receive) peer=unconfined,"));
    CHECK_FALSE(ruleSupportsOwner("capability net_raw,"));
}

TEST_CASE("buildRule maps audit-mask create/delete letters to valid perms") {
    // 'c' (create) and 'd' (delete) are not rule permissions; they map to 'w'.
    CHECK(*buildRule(fileDenial("p", "/dev/shm/R*", "c"), Decision::Allow) ==
          "/dev/shm/R* w,");
    CHECK(*buildRule(fileDenial("p", "/tmp/x", "d"), Decision::Allow) ==
          "/tmp/x w,");
    CHECK(*buildRule(fileDenial("p", "/tmp/x", "rc"), Decision::Allow) ==
          "/tmp/x rw,");
    // 'w' already covers append, and duplicates collapse.
    CHECK(*buildRule(fileDenial("p", "/tmp/x", "wc"), Decision::Allow) ==
          "/tmp/x w,");

    CHECK(normalizeFilePerms("c") == "w");
    CHECK(normalizeFilePerms("wr") == "wr"); // order preserved
    CHECK(normalizeFilePerms("rwcd") == "rw");
}

TEST_CASE("addRuleToProfile inserts the rule inside the profile body") {
    const std::string before =
        "profile demo /usr/bin/demo {\n"
        "  /etc/a r,\n"
        "  include if exists <local/demo>\n"
        "}\n";
    auto path = writeTemp("demo", before);

    auto res = addRuleToProfile(path.string(), "demo", "/etc/secret rw,");
    CHECK(res.ok);

    const std::string after = slurp(path);
    // The new rule is present, inside the block, and the old rule survives.
    CHECK(after.find("/etc/secret rw,") != std::string::npos);
    CHECK(after.find("/etc/a r,") != std::string::npos);
    CHECK(after.find("/etc/secret") < after.rfind('}'));

    auto profiles = parseText(after, "demo");
    REQUIRE(profiles.size() == 1);
    CHECK(profiles[0].rules.size() == 2);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("addRuleToProfile subsumes covered rules: trims perms, deletes empties") {
    const std::string before =
        "profile demo /usr/bin/demo {\n"
        "  /etc/keep r,\n"                  // not covered by /var/** -> untouched
        "  /var/log/app.log r,\n"           // fully covered (r) -> deleted
        "  /var/lib/app/db rwk,\n"          // partially covered (rw) -> becomes k
        "  deny /var/secret w,\n"           // different decision -> untouched
        "  /var/glob/* rw,\n"               // glob target -> untouched (not concrete)
        "}\n";
    auto path = writeTemp("demo_sub", before);

    auto res = addRuleToProfile(path.string(), "demo", "/var/** rw,");
    CHECK(res.ok);

    const std::string after = slurp(path);
    auto profiles = parseText(after, "demo");
    REQUIRE(profiles.size() == 1);
    const auto& rules = profiles[0].rules;

    auto find = [&](const std::string& target) -> const apparmor::Rule* {
        for (const auto& r : rules)
            if (r.target == target)
                return &r;
        return nullptr;
    };

    // Unrelated and non-concrete and cross-decision rules are preserved.
    CHECK(find("/etc/keep") != nullptr);
    CHECK(find("/var/glob/*") != nullptr);
    const apparmor::Rule* secret = nullptr;
    for (const auto& r : rules)
        if (r.target == "/var/secret" && r.decision == Decision::Deny)
            secret = &r;
    CHECK(secret != nullptr);

    // Fully-covered rule removed; partially-covered rule keeps only "k".
    CHECK(find("/var/log/app.log") == nullptr);
    REQUIRE(find("/var/lib/app/db") != nullptr);
    CHECK(find("/var/lib/app/db")->perms == "k");

    // The new rule is present.
    REQUIRE(find("/var/**") != nullptr);
    CHECK(find("/var/**")->perms == "rw");

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("addRuleToProfile only subsumes same owner/audit qualifier") {
    const std::string before =
        "profile demo {\n"
        "  owner /data/x r,\n"   // owner-conditional -> not covered by plain rule
        "  /data/y r,\n"         // plain -> covered and removed
        "}\n";
    auto path = writeTemp("demo_qual", before);

    auto res = addRuleToProfile(path.string(), "demo", "/data/** r,");
    CHECK(res.ok);
    const std::string after = slurp(path);
    CHECK(after.find("owner /data/x r,") != std::string::npos); // kept
    CHECK(after.find("/data/y r,") == std::string::npos);       // removed

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("a capability rule from a denial is added once") {
    Denial d;
    d.profile = "/usr/bin/demo";
    d.operation = "capable";
    d.klass = "cap";
    d.target = "sys_ptrace";
    auto path = writeTemp("demo_cap", "profile demo /usr/bin/demo {\n"
                                      "  capability net_admin,\n"
                                      "  /etc/a r,\n"
                                      "}\n");

    const std::string rule = *buildRule(d, Decision::Deny);
    CHECK_FALSE(ruleSupportsOwner(rule));
    CHECK_FALSE(checkEditedRule(rule).has_value());
    auto res = addRuleToProfile(path.string(), d.profile, rule);
    CHECK(res.ok);
    CHECK(res.added == 1);
    const std::string after = slurp(path);
    CHECK(after == "profile demo /usr/bin/demo {\n"
                   "  capability net_admin,\n"
                   "  /etc/a r,\n"
                   "  deny capability sys_ptrace,\n"
                   "}\n");

    res = addRuleToProfile(path.string(), d.profile, rule);
    CHECK(res.ok);
    CHECK(res.unchanged);
    CHECK(slurp(path) == after);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("reverseDenyRule turns a deny rule into an allow in place") {
    const std::string before =
        "profile demo /usr/bin/demo {\n"
        "  /etc/a r,\n"
        "  deny /usr/bin/apt-cache x,\n"
        "  audit deny /tmp/log w,\n"
        "}\n";
    auto path = writeTemp("demo3", before);

    auto res = reverseDenyRule(path.string(), "demo", "deny /usr/bin/apt-cache x");
    CHECK(res.ok);

    const std::string after = slurp(path);
    // The deny became a plain allow; the other rules are untouched.
    CHECK(after.find("/usr/bin/apt-cache x,") != std::string::npos);
    CHECK(after.find("deny /usr/bin/apt-cache") == std::string::npos);
    CHECK(after.find("audit deny /tmp/log w,") != std::string::npos);

    auto profiles = parseText(after, "demo");
    REQUIRE(profiles.size() == 1);
    CHECK(profiles[0].rules.size() == 3); // count unchanged
    std::size_t denies = 0;
    for (const auto& r : profiles[0].rules)
        if (r.decision == Decision::Deny)
            ++denies;
    CHECK(denies == 1); // one fewer deny than before

    // "audit deny" keeps the audit qualifier when reversed.
    auto res2 = reverseDenyRule(path.string(), "demo", "audit deny /tmp/log w");
    CHECK(res2.ok);
    const std::string after2 = slurp(path);
    CHECK(after2.find("audit /tmp/log w,") != std::string::npos);
    CHECK(after2.find("deny /tmp/log") == std::string::npos);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("reverseDenyRule leaves the file untouched when the rule is gone") {
    const std::string before = "profile demo {\n  /etc/a r,\n}\n";
    auto path = writeTemp("demo4", before);

    auto res = reverseDenyRule(path.string(), "demo", "deny /etc/secret w");
    CHECK_FALSE(res.ok);
    CHECK(slurp(path) == before); // byte-for-byte unchanged

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("replaceRuleInProfile rewrites exactly that rule in place") {
    const std::string oldRule =
        "owner /home/*/.local/share/JetBrains/Toolbox/apps/x/lib/a.so mr";
    const std::string before =
        "# demo profile\n"
        "profile demo /usr/bin/demo {\n"
        "  include <abstractions/base>\n"
        "  /etc/a r,\n"
        "  " + oldRule + ",   # the one\n"
        "  deny /etc/shadow r,\n"
        "  dbus send\n"
        "       bus=session\n"
        "       member=Hello,\n"
        "\n"
        "  profile child {\n"
        "    /etc/a r,\n"
        "  }\n"
        "}\n";
    auto path = writeTemp("replace.profile", before);

    const std::string newRule = "owner /home/*/.local/share/JetBrains/Toolbox/** mr,";
    auto res = replaceRuleInProfile(path.string(), "demo", oldRule, "  " + newRule + " ");
    REQUIRE(res.ok);
    CHECK_FALSE(res.unchanged);
    CHECK(res.rule == newRule);
    CHECK(res.message.starts_with("Replaced a rule in "));
    // Only the rule's text changed; its comma, comment and the rest are kept.
    std::string expected = before;
    expected.replace(expected.find(oldRule), oldRule.size(),
                     newRule.substr(0, newRule.size() - 1));
    CHECK(slurp(path) == expected);

    // A rule of a child profile, named as the kernel does; the parent's rule
    // with the same text stays.
    REQUIRE(replaceRuleInProfile(path.string(), "demo//child", "/etc/a r",
                                 "/etc/{a,b} r,")
                .ok);
    // A rule spanning lines is found by its parsed text and becomes one line.
    REQUIRE(replaceRuleInProfile(path.string(), "demo",
                                 "dbus send        bus=session        member=Hello",
                                 "dbus send bus=session member=Hello{,World},")
                .ok);
    expected.replace(expected.find("    /etc/a r,"), 13, "    /etc/{a,b} r,");
    const std::string dbus = "dbus send\n       bus=session\n       member=Hello";
    expected.replace(expected.find(dbus), dbus.size(),
                     "dbus send bus=session member=Hello{,World}");
    CHECK(slurp(path) == expected);

    auto profs = parseText(slurp(path));
    REQUIRE(profs.size() == 1);
    CHECK(profs[0].rules.size() == 4);
    REQUIRE(profs[0].children.size() == 1);
    CHECK(profs[0].children[0].rules.at(0).raw == "/etc/{a,b} r");

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("replaceRuleInProfile refuses when the rule changed or the new one is bad") {
    const std::string before = "profile demo {\n"
                               "  /etc/a r,\n"
                               "  /opt/app/** mr,\n"
                               "  deny /etc/shadow r,\n"
                               "}\n";
    auto path = writeTemp("replace_refuse.profile", before);

    // The rule is no longer there as it was parsed: the file changed since.
    auto res = replaceRuleInProfile(path.string(), "demo", "/opt/app/** r", "/opt/** mr,");
    CHECK_FALSE(res.ok);
    CHECK(res.message.find("no longer in the profile") != std::string::npos);
    CHECK_FALSE(replaceRuleInProfile(path.string(), "other", "/etc/a r", "/etc/b r,").ok);
    CHECK(slurp(path) == before);

    // Not exactly one rule, or not one line, or a block brace.
    for (const char* bad : {"/etc/x r, /etc/y w,", "/etc/x r, # note",
                            "/etc/x r,\n/etc/y w,", "/etc/x r} profile evil {",
                            "/etc/x { r,", "signal (send, receive),", " , "}) {
        INFO(bad);
        CHECK(checkEditedRule(bad).has_value());
        res = replaceRuleInProfile(path.string(), "demo", "/opt/app/** mr", bad);
        CHECK_FALSE(res.ok);
        CHECK(res.message.starts_with("The new rule cannot be written: "));
        CHECK(slurp(path) == before);
    }
    CHECK_FALSE(checkEditedRule("/usr/{bin,lib}/x mr,").has_value());
    CHECK_FALSE(checkEditedRule("  owner /home/*/** rw  ").has_value());

    // The same rule up to whitespace: nothing to write.
    res = replaceRuleInProfile(path.string(), "demo", "/opt/app/** mr", "/opt/app/**   mr");
    CHECK(res.ok);
    CHECK(res.unchanged);
    CHECK(slurp(path) == before);

    // Another rule the profile already has: it would only be duplicated.
    res = replaceRuleInProfile(path.string(), "demo", "/opt/app/** mr", "/etc/a  r,");
    CHECK_FALSE(res.ok);
    CHECK(res.message.starts_with("The profile already has this rule (line 2)"));
    CHECK(slurp(path) == before);

    // An explicit deny rule can be edited too.
    REQUIRE(replaceRuleInProfile(path.string(), "demo", "deny /etc/shadow r",
                                 "deny /etc/shadow rw,")
                .ok);
    CHECK(slurp(path) == "profile demo {\n"
                         "  /etc/a r,\n"
                         "  /opt/app/** mr,\n"
                         "  deny /etc/shadow rw,\n"
                         "}\n");

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("reloadProfile is gated on root and refuses cleanly otherwise") {
    // The test suite does not run as root, so reapplying must refuse without
    // attempting to spawn apparmor_parser.
    if (!canReloadProfiles()) {
        auto rr = reloadProfile("/etc/apparmor.d/does-not-matter");
        CHECK_FALSE(rr.ok);
        CHECK(rr.message.find("root") != std::string::npos);
    }
}

TEST_CASE("addRuleToProfile leaves the file untouched on error") {
    const std::string before = "profile demo {\n  /etc/a r,\n}\n";
    auto path = writeTemp("demo2", before);

    auto res = addRuleToProfile(path.string(), "nonexistent", "/etc/x r,");
    CHECK_FALSE(res.ok);
    CHECK(slurp(path) == before); // byte-for-byte unchanged

    // No stray temp files left behind in the directory.
    int leftovers = 0;
    for (auto& e : std::filesystem::directory_iterator(path.parent_path()))
        if (e.path().filename().string().find(".aatmp") != std::string::npos)
            ++leftovers;
    CHECK(leftovers == 0);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("setComplainInHeader adds and removes the complain flag") {
    // Flagless header gains a flags=(complain) clause, trailing space preserved.
    CHECK(setComplainInHeader("profile foo /usr/bin/foo ", true) ==
          "profile foo /usr/bin/foo flags=(complain) ");

    // Removing the only flag drops the whole clause (and one adjacent space).
    CHECK(setComplainInHeader("profile foo flags=(complain) ", false) ==
          "profile foo ");

    // Other flags are preserved on both add and remove.
    CHECK(setComplainInHeader("profile foo flags=(attach_disconnected) ", true) ==
          "profile foo flags=(attach_disconnected,complain) ");
    CHECK(setComplainInHeader(
              "profile foo flags=(complain,attach_disconnected) ", false) ==
          "profile foo flags=(attach_disconnected) ");

    // Idempotent: asking for the state it is already in changes nothing.
    CHECK(setComplainInHeader("profile foo flags=(complain) ", true) ==
          "profile foo flags=(complain) ");
    CHECK(setComplainInHeader("profile foo /usr/bin/foo ", false) ==
          "profile foo /usr/bin/foo ");
}

TEST_CASE("setComplainMode flips a profile between enforce and complain") {
    const std::string before =
        "profile myapp /usr/bin/myapp {\n  /etc/myapp/** r,\n}\n";
    auto path = writeTemp("mode_named", before);

    auto toComplain = setComplainMode(path.string(), "myapp", true);
    REQUIRE(toComplain.ok);
    {
        auto profs = parseText(slurp(path), path.string());
        REQUIRE(profs.size() == 1);
        CHECK(profs.front().complain());
        CHECK(profs.front().rules.size() == 1); // rule body untouched
    }

    auto toEnforce = setComplainMode(path.string(), "myapp", false);
    REQUIRE(toEnforce.ok);
    {
        auto profs = parseText(slurp(path), path.string());
        REQUIRE(profs.size() == 1);
        CHECK_FALSE(profs.front().complain());
    }

    // Idempotent: already enforce -> ok, file unchanged.
    const std::string now = slurp(path);
    auto again = setComplainMode(path.string(), "myapp", false);
    CHECK(again.ok);
    CHECK(slurp(path) == now);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("setComplainMode works on a bare-path profile and reports errors") {
    const std::string before = "/usr/bin/bare {\n  /tmp/** rw,\n}\n";
    auto path = writeTemp("mode_bare", before);

    auto r = setComplainMode(path.string(), "/usr/bin/bare", true);
    REQUIRE(r.ok);
    CHECK(parseText(slurp(path), path.string()).front().complain());

    // Unknown profile name: left untouched, not ok.
    const std::string after = slurp(path);
    auto miss = setComplainMode(path.string(), "nope", true);
    CHECK_FALSE(miss.ok);
    CHECK(slurp(path) == after);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("disableLinkPath places the symlink under <dir>/disable") {
    CHECK(disableLinkPath("/etc/apparmor.d",
                          "/etc/apparmor.d/usr.bin.foo") ==
          "/etc/apparmor.d/disable/usr.bin.foo");
}

TEST_CASE("removeDisableLink clears the disable symlink and is a no-op otherwise") {
    namespace fs = std::filesystem;
    auto path = writeTemp("re_enable", "profile p {\n}\n");
    const std::string dir = path.parent_path().string();
    const std::string link = disableLinkPath(dir, path.string());

    // No link yet: succeeds and reports the file as enabled.
    std::string err;
    CHECK(removeDisableLink(dir, path.string(), err));
    CHECK_FALSE(isProfileFileDisabled(dir, path.string()));

    // Create a disable symlink by hand, then remove it via the helper.
    fs::create_directories(fs::path(link).parent_path());
    fs::create_symlink(path, link);
    CHECK(isProfileFileDisabled(dir, path.string()));
    CHECK(removeDisableLink(dir, path.string(), err));
    CHECK_FALSE(isProfileFileDisabled(dir, path.string()));

    fs::remove_all(path.parent_path());
}

TEST_CASE("buildRule for a hard-link denial") {
    Denial d;
    d.profile = "/opt/bin/claude";
    d.operation = "link";
    d.klass = "file";
    d.target = "/home/u/p/target/debug/deps/p-1.rcgu.o";
    d.linkTarget = "/home/u/p/target/debug/incremental/p-x/z.o";
    d.owner = true;
    // No rule for the link (mask l): an explicit link rule.
    d.deniedMask = "l";
    CHECK(*buildRule(d, Decision::Allow) ==
          "owner link /home/u/p/target/debug/deps/p-1.rcgu.o -> "
          "/home/u/p/target/debug/incremental/p-x/z.o,");
    // The owner checkbox works on it.
    CHECK(setOwnerQualifier(*buildRule(d, Decision::Allow), false).starts_with("link "));

    // Refused by the link subset check: a link rule matched already, and the
    // target lacks the denied permissions.
    d.deniedMask = "xm";
    CHECK(*buildRule(d, Decision::Allow) ==
          "owner /home/u/p/target/debug/incremental/p-x/z.o mix,");
    CHECK_FALSE(checkSuggestedRule(*buildRule(d, Decision::Allow)).has_value());
    d.owner = false;
    CHECK(*buildRule(d, Decision::Deny) ==
          "deny link /home/u/p/target/debug/deps/p-1.rcgu.o -> "
          "/home/u/p/target/debug/incremental/p-x/z.o,");
    // Paths with spaces are quoted.
    d.target = "/home/u/my dir/a";
    d.deniedMask = "l";
    CHECK(*buildRule(d, Decision::Allow) ==
          "link \"/home/u/my dir/a\" -> /home/u/p/target/debug/incremental/p-x/z.o,");
    // Without a known link target it stays a file rule.
    d.linkTarget.clear();
    d.target = "/home/u/x";
    d.deniedMask = "xm";
    CHECK(*buildRule(d, Decision::Allow) == "/home/u/x mrix,");
}

TEST_CASE("buildRule gives exec allow rules an exec mode, read and mmap") {
    Denial d;
    d.profile = "/usr/bin/app";
    d.operation = "exec";
    d.klass = "file";
    d.target = "/usr/bin/tool";
    d.deniedMask = "x";
    CHECK(*buildRule(d, Decision::Allow) == "/usr/bin/tool mrix,");
    CHECK(*buildRule(d, Decision::Deny) == "deny /usr/bin/tool x,");
    d.deniedMask = "rx";
    CHECK(*buildRule(d, Decision::Allow) == "/usr/bin/tool mrix,");
    d.deniedMask = "xm";
    CHECK(*buildRule(d, Decision::Allow) == "/usr/bin/tool mrix,");
    d.deniedMask = "wx";
    CHECK(*buildRule(d, Decision::Allow) == "/usr/bin/tool mrwix,");
    d.deniedMask = "r"; // no exec: unchanged
    CHECK(*buildRule(d, Decision::Allow) == "/usr/bin/tool r,");
}

TEST_CASE("normalizeRule trims and leaves exactly one trailing comma") {
    CHECK(normalizeRule("  /etc/foo r,, ") == "/etc/foo r,");
    CHECK(normalizeRule("/etc/foo r") == "/etc/foo r,");
    CHECK(normalizeRule(" , ,").empty());
}

TEST_CASE("checkSuggestedRule accepts one plain rule of the kinds a program may suggest") {
    for (const char* rule : {
             "/etc/foo r,",
             "  /usr/bin/git mrix,  ",
             "owner @{HOME}/.cache/foo/** rw,",
             "audit deny /etc/shadow r,",
             "allow /var/log/foo.log a,",
             "/usr/{bin,lib}/foo{,.so} mr,",
             "\"/home/a, b/{x}\" r,",
             "/home/*/.config/#308732 r,",
             "/usr/bin/foo Px -> other,",
             "file,",
             "owner link /a/** -> /b/**,",
             "capability net_raw,",
             "capability,",
             "network inet stream,",
             "signal (send receive) set=(term kill) peer=/usr/bin/foo,",
             "ptrace (read) peer=unconfined,",
             "dbus send bus=session path=/org/freedesktop/{a,b},",
             "unix (send receive) type=stream peer=(label=foo),",
             "set rlimit nofile <= 1024,",
         }) {
        INFO(rule);
        const auto error = checkSuggestedRule(rule);
        CHECK(error.value_or("") == "");
    }
}

TEST_CASE("checkSuggestedRule refuses structure, other kinds and malformed rules") {
    struct Case {
        std::string rule;
        std::string why; // part of the error
    };
    const std::vector<Case> cases{
        {"include <abstractions/base>", "include statements cannot be suggested"},
        {"#include <abstractions/base>", "include statements cannot be suggested"},
        {"include if exists <local/foo>,", "include statements cannot be suggested"},
        {"profile evil /** {", "profiles and hats cannot be suggested"},
        {"hat foo {", "profiles and hats cannot be suggested"},
        {"^hat {", "profiles and hats cannot be suggested"},
        {"deny profile x,", "profiles and hats cannot be suggested"},
        {"change_profile -> **,", "change_profile rules cannot be suggested"},
        {"mount,", "mount, umount, remount and pivot_root"},
        {"umount /mnt/,", "mount, umount, remount and pivot_root"},
        {"remount /,", "mount, umount, remount and pivot_root"},
        {"pivot_root,", "mount, umount, remount and pivot_root"},
        {"abi <abi/3.0>,", "abi statements cannot be suggested"},
        {"alias /usr/ -> /mnt/usr/,", "alias statements cannot be suggested"},
        {"@{HOME} = /tmp,", "variable definitions cannot be suggested"},
        {"@{HOME}+=/tmp,", "variable definitions cannot be suggested"},
        {"userns,", "not a rule that may be suggested"},
        {"io_uring,", "not a rule that may be suggested"},
        {"/etc/foo r", "must end with a comma"},
        {"/etc/foo r, # why", "must end with a comma"},
        {"/etc/foo r # why,", "exactly one rule"},
        {"/etc/foo r, /etc/bar r,", "exactly one rule"},
        {"deny,", "exactly one rule"},
        {"/etc/foo r, } profile evil { /** rwx,", "cannot close a block"},
        {"} /** rwx,", "cannot close a block"},
        {"/etc/foo {", "cannot open a block"},
        {"{ /** rwx, }", "cannot open a block"},
        {"/etc/{foo r,", "unbalanced"},
        {"\"/etc/foo r,", "unbalanced"},
        {"/etc/foo,", "a file rule needs its permissions"},
        {"/etc/foo = ,", "a file rule needs its permissions"},
        {"/etc/foo\tr,", "printable ASCII"},
        {"/etc/f\xc3\xb6o r,", "printable ASCII"},
        {"/" + std::string(1100, 'a') + " r,", "longer than 1024 bytes"},
        {"signal (send, receive) peer=foo,", "not commas"},
        {"   ", "empty rule"},
    };
    for (const auto& c : cases) {
        INFO(c.rule);
        const auto error = checkSuggestedRule(c.rule);
        REQUIRE(error);
        CHECK_THAT(*error, Catch::Matchers::ContainsSubstring(c.why));
    }
}

TEST_CASE("checkSuggestedRules splits lines, skips comments and names the bad line") {
    auto r = checkSuggestedRules("# from the build\n\n  /etc/foo r,  \ncapability net_raw,\n");
    CHECK(r.error.empty());
    CHECK(r.rules == std::vector<std::string>{"/etc/foo r,", "capability net_raw,"});

    r = checkSuggestedRules("/etc/foo r,\n\n#include <abstractions/base>\n");
    CHECK(r.error == "line 3: include statements cannot be suggested");
    CHECK(r.rules.empty());
    CHECK(checkSuggestedRules("/etc/foo r,\nmount,").error ==
          "line 2: mount, umount, remount and pivot_root rules cannot be suggested");

    CHECK(checkSuggestedRules("# nothing\n\n").error.starts_with("no rules"));
    CHECK(checkSuggestedRules("").error.starts_with("no rules"));

    std::string many;
    for (std::size_t i = 0; i < kMaxSuggestedRules; ++i)
        many += "/srv/f" + std::to_string(i) + " r,\n";
    CHECK(checkSuggestedRules(many).rules.size() == kMaxSuggestedRules);
    many += "/srv/one-too-many r,\n";
    r = checkSuggestedRules(many);
    CHECK(r.error == "more than 50 rules; suggest fewer at a time");
    CHECK(r.rules.empty());
}

TEST_CASE("addRulesToProfile adds several rules with one write, or none") {
    const std::string original = "profile demo /usr/bin/demo {\n"
                                 "  /etc/x r,\n"
                                 "  /var/lib/demo/a r,\n"
                                 "}\n";
    auto path = writeTemp("multi.profile", original);
    auto res = addRulesToProfile(path.string(), "demo",
                                 {"/var/lib/demo/** r,", "capability net_raw,"});
    REQUIRE(res.ok);
    CHECK(res.added == 2);
    CHECK(res.message.starts_with("Added 2 rule(s) to "));
    const std::string after = slurp(path);
    CHECK(after.find("  /var/lib/demo/** r,\n") != std::string::npos);
    CHECK(after.find("  capability net_raw,\n") != std::string::npos);
    CHECK(after.find("/var/lib/demo/a r,") == std::string::npos); // covered: removed
    auto profs = parseText(after);
    REQUIRE(profs.size() == 1);
    CHECK(profs[0].rules.size() == 3);

    // All or none: the profile must exist; nothing to add is an error.
    res = addRulesToProfile(path.string(), "nope", {"/etc/y r,"});
    CHECK_FALSE(res.ok);
    CHECK(res.message.find("not found") != std::string::npos);
    CHECK(slurp(path) == after);
    CHECK_FALSE(addRulesToProfile(path.string(), "demo", {}).ok);
    CHECK(slurp(path) == after);
}

TEST_CASE("profile edits find child profiles and hats by their kernel names") {
    auto path = writeTemp("children.profile", "/usr/bin/foo {\n"
                                              "  /etc/foo r,\n"
                                              "  ^hat {\n"
                                              "    /tmp/x rw,\n"
                                              "  }\n"
                                              "  profile child {\n"
                                              "    /tmp/y r,\n"
                                              "  }\n"
                                              "}\n");
    REQUIRE(addRuleToProfile(path.string(), "/usr/bin/foo//hat", "/tmp/z r,").ok);
    REQUIRE(addRulesToProfile(path.string(), "/usr/bin/foo//child",
                              {"/tmp/w r,", "capability chown,"})
                .ok);
    CHECK_FALSE(addRuleToProfile(path.string(), "/usr/bin/foo//nope", "/x r,").ok);
    CHECK_FALSE(addRuleToProfile(path.string(), "other//hat", "/x r,").ok);

    auto profs = parseText(slurp(path));
    REQUIRE(profs.size() == 1);
    CHECK(profs[0].rules.size() == 1);
    REQUIRE(profs[0].children.size() == 2);
    CHECK(profs[0].children[0].name == "^hat");
    CHECK(profs[0].children[0].rules.size() == 2);
    CHECK(profs[0].children[1].name == "child");
    CHECK(profs[0].children[1].rules.size() == 3);
}

TEST_CASE("addRuleToProfile does not add a rule the profile already has") {
    const std::string before = "/opt/zoom/zoom {\n"
                               "  /opt/zoom/** mr,\n"
                               "  ptrace (readby) peer=/usr/bin/discord,\n"
                               "  owner /home/*/.zoom/** rw,\n"
                               "}\n";
    auto path = writeTemp("zoom_dup", before);

    // Allow for the logged denial generates exactly the rule that is there.
    Denial d;
    d.profile = "/opt/zoom/zoom";
    d.operation = "ptrace";
    d.klass = "ptrace";
    d.target = "/usr/bin/discord";
    d.requestedMask = "readby";
    d.deniedMask = "readby";
    const auto rule = buildRule(d, Decision::Allow);
    REQUIRE(rule);
    auto res = addRuleToProfile(path.string(), "/opt/zoom/zoom", *rule);
    CHECK(res.ok);
    CHECK(res.unchanged);
    CHECK(res.added == 0);
    CHECK(res.message.starts_with(
        "The rule is already in the profile; nothing was added."));
    CHECK(slurp(path) == before);

    // Whitespace and a redundant `allow` do not make it another rule.
    CHECK(addRuleToProfile(path.string(), "/opt/zoom/zoom",
                           "allow  ptrace (readby)   peer=/usr/bin/discord,")
              .unchanged);
    CHECK(addRuleToProfile(path.string(), "/opt/zoom/zoom",
                           "allow owner /home/*/.zoom/**  rw,")
              .unchanged);
    // An exact file rule is not re-added either (it used to be moved).
    CHECK(addRuleToProfile(path.string(), "/opt/zoom/zoom", "/opt/zoom/** mr,")
              .unchanged);
    CHECK(slurp(path) == before);

    // Other qualifiers or another text make it a different rule.
    for (const char* other : {"audit ptrace (readby) peer=/usr/bin/discord,",
                              "deny ptrace (readby) peer=/usr/bin/discord,",
                              "ptrace (read) peer=/usr/bin/discord,",
                              "/home/*/.zoom/** rw,"}) {
        res = addRuleToProfile(path.string(), "/opt/zoom/zoom", other);
        CHECK(res.ok);
        CHECK_FALSE(res.unchanged);
        CHECK(res.added == 1);
    }
    auto profs = parseText(slurp(path));
    REQUIRE(profs.size() == 1);
    CHECK(profs[0].rules.size() == 7);

    std::filesystem::remove_all(path.parent_path());
}

TEST_CASE("addRulesToProfile skips rules the profile already has") {
    const std::string before = "profile demo /usr/bin/demo {\n"
                               "  /etc/x r,\n"
                               "  capability chown,\n"
                               "}\n";
    auto path = writeTemp("multi_dup.profile", before);

    auto res = addRulesToProfile(path.string(), "demo",
                                 {"capability chown,", "/etc/y r,", "/etc/y r,"});
    REQUIRE(res.ok);
    CHECK_FALSE(res.unchanged);
    CHECK(res.added == 1);
    CHECK(res.message.starts_with("Added 1 rule(s) to "));
    CHECK(res.message.find("Already in the profile, so not added again:\n"
                           "    capability chown,\n    /etc/y r,") !=
          std::string::npos);
    const std::string after = slurp(path);
    auto profs = parseText(after);
    REQUIRE(profs.size() == 1);
    CHECK(profs[0].rules.size() == 3);

    // All of them there already: the file is not written.
    res = addRulesToProfile(path.string(), "demo", {"/etc/x  r,", "capability chown,"});
    REQUIRE(res.ok);
    CHECK(res.unchanged);
    CHECK(res.added == 0);
    CHECK(res.message.starts_with(
        "All 2 rules are already in the profile; nothing was added."));
    CHECK(slurp(path) == after);

    std::filesystem::remove_all(path.parent_path());
}
