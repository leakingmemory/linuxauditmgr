#include <catch2/catch_all.hpp>

#include "AppArmorParser.h"

using namespace apparmor;

namespace {
const Rule* findFile(const Profile& p, const std::string& path,
                     Decision decision = Decision::Allow) {
    for (const auto& r : p.rules)
        if (r.kind == RuleKind::File && r.target == path &&
            r.decision == decision)
            return &r;
    return nullptr;
}
} // namespace

TEST_CASE("parseText reads a basic profile with attachment and rules") {
    const std::string text = R"(
abi <abi/3.0>,
include <tunables/global>
profile ping /{usr/,}bin/{,iputils-}ping {
  include <abstractions/base>
  include <abstractions/nameservice>

  capability net_raw,
  network inet raw,

  /{,usr/}bin/{,iputils-}ping mixr,
  /etc/modules.conf r,

  include if exists <local/bin.ping>
}
)";
    auto profiles = parseText(text, "bin.ping");
    REQUIRE(profiles.size() == 1);
    const Profile& p = profiles[0];

    CHECK(p.name == "ping");
    CHECK(p.attachment == "/{usr/,}bin/{,iputils-}ping");
    CHECK(p.sourceFile == "bin.ping");
    CHECK_FALSE(p.complain());

    // Profile-level includes are captured; global/tunable ones are not.
    CHECK(p.includes.size() == 3);
    CHECK(p.includes[0] == "abstractions/base");
    CHECK(p.includes[2] == "local/bin.ping");

    const Rule* ping = findFile(p, "/{,usr/}bin/{,iputils-}ping");
    REQUIRE(ping != nullptr);
    CHECK(ping->perms == "mixr");

    bool hasCap = false, hasNet = false;
    for (const auto& r : p.rules) {
        if (r.kind == RuleKind::Capability && r.target == "net_raw")
            hasCap = true;
        if (r.kind == RuleKind::Network && r.target == "inet raw")
            hasNet = true;
    }
    CHECK(hasCap);
    CHECK(hasNet);
}

TEST_CASE("deny rules are classified as taken access, not given") {
    const std::string text = R"(
profile lsb_release {
  owner @{PROC}/@{pid}/fd/ r,
  /usr/bin/lsb_release r,
  deny /usr/bin/apt-cache x,
  deny /tmp/gtalkplugin.log w,
}
)";
    auto profiles = parseText(text, "lsb_release");
    REQUIRE(profiles.size() == 1);
    const Profile& p = profiles[0];

    CHECK(p.denyCount() == 2);
    CHECK(p.allowCount() == 2);

    const Rule* deny = findFile(p, "/usr/bin/apt-cache", Decision::Deny);
    REQUIRE(deny != nullptr);
    CHECK(deny->perms == "x");
    CHECK(deny->decision == Decision::Deny);

    // The "owner" qualifier is recorded and does not swallow the path.
    const Rule* fd = findFile(p, "@{PROC}/@{pid}/fd/");
    REQUIRE(fd != nullptr);
    CHECK(fd->owner);
    CHECK(fd->perms == "r");
}

TEST_CASE("flags=(complain) marks a profile as log-only") {
    auto profiles = parseText("profile demo /usr/bin/demo flags=(complain) {\n"
                              "  /etc/demo.conf r,\n"
                              "}\n");
    REQUIRE(profiles.size() == 1);
    CHECK(profiles[0].complain());
    CHECK(profiles[0].attachment == "/usr/bin/demo");
}

TEST_CASE("nested child profiles are parsed as children") {
    const std::string text = R"(
profile dnsmasq /usr/{bin,sbin}/dnsmasq flags=(attach_disconnected) {
  /usr/{bin,sbin}/dnsmasq mr,
  /usr/lib/libvirt/libvirt_leaseshelper Cx -> libvirt_leaseshelper,

  profile libvirt_leaseshelper {
    /etc/libnl-3/classid r,
    @{run}/leaseshelper.pid rwk,
  }
}
)";
    auto profiles = parseText(text, "usr.sbin.dnsmasq");
    REQUIRE(profiles.size() == 1);
    const Profile& parent = profiles[0];

    CHECK(parent.name == "dnsmasq");
    REQUIRE(parent.children.size() == 1);

    const Profile& child = parent.children[0];
    CHECK(child.name == "libvirt_leaseshelper");
    CHECK(child.sourceFile == "usr.sbin.dnsmasq");
    const Rule* lock = findFile(child, "@{run}/leaseshelper.pid");
    REQUIRE(lock != nullptr);
    CHECK(lock->perms == "rwk");

    // The parent's exec transition keeps its path and perms separate.
    const Rule* exec = findFile(parent, "/usr/lib/libvirt/libvirt_leaseshelper");
    REQUIRE(exec != nullptr);
    CHECK(exec->perms == "Cx");
}

TEST_CASE("comments are stripped but #include directives survive") {
    const std::string text = R"(
profile demo {
  # this is a comment, ignore it
  /etc/demo.conf r, # trailing comment
  #include <abstractions/base>
}
)";
    auto profiles = parseText(text);
    REQUIRE(profiles.size() == 1);
    const Profile& p = profiles[0];
    REQUIRE(p.rules.size() == 1);
    CHECK(p.rules[0].target == "/etc/demo.conf");
    REQUIRE(p.includes.size() == 1);
    CHECK(p.includes[0] == "abstractions/base");
}

TEST_CASE("describePerms expands permission letters") {
    CHECK(describePerms("r") == "read");
    CHECK(describePerms("rw") == "read, write");
    CHECK(describePerms("mixr") == "mmap-exec, inherit-exec, read");
    CHECK(describePerms("") == "");
}

TEST_CASE("escapePeerLabel escapes AARE metacharacters, quotes only for space") {
    CHECK(escapePeerLabel("/home/*/app/x") == R"(/home/\*/app/x)");
    CHECK(escapePeerLabel("/usr/bin/x") == "/usr/bin/x"); // nothing to escape
    CHECK(escapePeerLabel("/a/b?[c]{d}") == R"(/a/b\?\[c\]\{d\})");
    CHECK(escapePeerLabel("/has space/x") == "\"/has space/x\""); // quoted
}

TEST_CASE("commas in a parenthesized list do not end the rule") {
    const std::string text = R"(
profile demo /usr/bin/demo flags=(attach_disconnected,complain) {
  ptrace (read, readby) peer=/usr/bin/other,
  signal (send, receive) set=(term,
    kill) peer=/usr/bin/other,
  /srv/(a)/b r,
  /srv/(c r,
  profile child /usr/bin/child flags=(attach_disconnected, complain) {
    unix (send, receive) type=stream peer=(label=@{profile_name}, addr=none),
    /etc/x r,
  }
}
)";
    auto profiles = parseText(text);
    REQUIRE(profiles.size() == 1);
    const Profile& p = profiles[0];
    CHECK(p.name == "demo");
    CHECK(p.attachment == "/usr/bin/demo");
    CHECK(p.flags == std::vector<std::string>{"attach_disconnected", "complain"});
    CHECK(p.complain());

    REQUIRE(p.rules.size() == 4);
    CHECK(p.rules[0].kind == RuleKind::Ptrace);
    CHECK(p.rules[0].raw == "ptrace (read, readby) peer=/usr/bin/other");
    CHECK(p.rules[0].target == "(read, readby) peer=/usr/bin/other");
    CHECK(p.rules[0].line == 3);
    // The recorded range is the whole rule in the file.
    CHECK(text.substr(p.rules[0].startOffset,
                      p.rules[0].endOffset - p.rules[0].startOffset) == p.rules[0].raw);
    CHECK(p.rules[1].kind == RuleKind::Signal);
    CHECK(p.rules[1].line == 4);
    // Parentheses in a path are part of it.
    CHECK(p.rules[2].target == "/srv/(a)/b");
    CHECK(p.rules[2].line == 6);
    CHECK(p.rules[3].target == "/srv/(c");

    REQUIRE(p.children.size() == 1);
    CHECK(p.children[0].name == "child");
    CHECK(p.children[0].attachment == "/usr/bin/child");
    CHECK(p.children[0].complain());
    REQUIRE(p.children[0].rules.size() == 2);
    CHECK(p.children[0].rules[0].raw ==
          "unix (send, receive) type=stream peer=(label=@{profile_name}, addr=none)");
}
