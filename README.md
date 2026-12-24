# linuxauditmgr

A small **CMake + wxWidgets (C++26)** desktop tool for reading Linux audit
(`auditd`) logs in a human-readable way, with live monitoring.

## Why this exists

This project started for two reasons:

1. **The Linux audit log is hard to read.** The raw log is awkward: fields like
   `proctitle` are hex-encoded, identities are numeric (`uid=1000`), syscalls
   are numbers, and a single logical event is split across several `type=`
   lines. This tool parses and groups those records, decodes the encoded
   fields, and prefers the kernel's *enriched* resolved values (`SYSCALL=read`,
   `AUID="sigsegv"`, …) when present.

2. **Maintaining complex AppArmor profiles by log profiling is painful.** The
   usual workflow is to run the Python `aa-` userspace tools (`aa-logprof` /
   `aa-genprof`) against the audit log, but in practice a multitude of bugs and
   rough edges in those tools makes that difficult and unreliable on large,
   complex profiles. So the AppArmor tab grew up alongside the log viewer: it
   correlates the audit log's `DENIED`/`ALLOWED` events directly with the
   profiles, and lets you edit, validate and normalize profiles from the same
   place — using the audit log you can already read clearly in the other tab.

## Features

- **Read Current Logs** — parse an entire log file at once.
- **Start Live / Stop Live** — follow a log as it grows (handles rotation /
  truncation by reloading).
- One row per *logical event* (grouped by audit serial), with a decoded
  one-line summary. AppArmor `DENIED`/`ALLOWED` events are summarised with the
  operation, profile, and requested permission.
- Detail pane showing every record fully decoded, including resolved
  identities and a decoded `proctitle`/`EXECVE` command line.
- Substring filter and per-record-type filter for cutting through volume.
- Virtual list control, so tens of thousands of events stay responsive.

### AppArmor profile viewer

A second tab has five sub-tabs: **Profiles**, **Denials**, **Allows**, **Rule
hits** and **Validation**. The
**Profiles** sub-tab parses a directory of
AppArmor profiles (e.g. `/etc/apparmor.d`) and shows, per profile, what access
it **gives** (allow rules) versus **takes** (explicit `deny` rules):

- One row per profile (nested child profiles / hats are shown indented), with
  its enforcement **mode** (enforce / complain) and a count of gives vs takes.
- Detail pane grouping the allowed and denied access by kind — files (with the
  permission string decoded, e.g. `rwk → read, write, lock`), capabilities,
  network, signal, ptrace, D-Bus, mount, etc. — plus the inherited abstraction
  includes and the source file:line.
- Substring filter over profile name, attachment path and rule text.
- Defaults to `/etc/apparmor.d` — the profiles the kernel actually loads — so
  reads, edits and reapplies all act on the real policy. Use **Browse…** to
  point it elsewhere, or set the `LINUXAUDITMGR_APPARMOR_DIR` environment
  variable to override the default (handy for testing against a copy).

> Most of `/etc/apparmor.d` is only readable by root, and writing/reapplying
> needs root too, so run the tool as root for real edits. To just inspect as a
> normal user, point it at a readable copy — e.g.
> `LINUXAUDITMGR_APPARMOR_DIR=~/apparmor.d` after
> `cp -a /etc/apparmor.d ~/apparmor.d` and making it readable.

The **Denials** sub-tab cross-references the two: it pulls the AppArmor
`DENIED` events out of the audit log loaded in the Audit Log tab, aggregates
identical denials (by profile / operation / target / denied mask, and link
target) with a count and time span, and classifies each against the loaded
profiles. The target is the path of a file access, the peer of a `ptrace` or
`signal`, and for the operation `capable` the name of the capability, as rules
write it (`sys_ptrace`), so each capability of a profile has a row of its own:

- **explicit deny rule** — an `audit deny` rule in the profile matches (the
  matching rule is shown in the detail pane);
- **implicit (no allow)** — nothing in the profile allowed the access, so it
  was denied by default. Most logged denials are implicit, because a plain
  `deny` rule is silent (only `audit deny` is logged);
- **link subset check** — a hard link that a rule allows, but whose new name
  would get permissions that its target does not have. AppArmor makes this check
  when one of the matching rules asks for it, which `l` in a file rule and
  `link subset` do, and permissions of all matching rules add up: with
  `/deps/* rwlmix,` next to `link /deps/* -> /src/**,` the target in `/src/`
  must have `m` and `ix` too. The sign is a denied mask without `l` (such as
  `xm`): it lists what the target lacks. The detail pane shows the rules
  involved. Neither another link rule nor a restart helps; giving the target the
  missing permissions does (which **Allow** suggests, in the exec mode of the
  new name), as does taking `l` out of the file rule;
- **allowed by rule** — the profile *file* allows the whole access (the rule is
  shown in the detail pane), yet the kernel denied it. What is known about why
  is added in parentheses, from the time the file was last changed:
  - **(file changed since)** — the file was changed after the last of these
    denials, so the rule may simply be newer than they are;
  - **(older version in use)** — the file has not been changed since, so the
    kernel used another version of the profile. Usually the profile was not
    reloaded (`apparmor_parser -r`). For ptrace `readby` and `tracedby` it can
    also be the process that is read or traced: the kernel checks it against the
    version that process holds, which can be older until the process does
    something itself that AppArmor checks, so it may need a restart. All other
    checks use the newest loaded version at once, also for running programs.

  Adding the same rule again does not help, but the actions still let you add a
  different rule (e.g. with a wider path) or edit the rule that allows it, for
  when that rule was a mistake. `deny` rules in included files are not read;
- **profile not loaded** — the denied profile is not in the loaded directory.

Load a log in the Audit Log tab, then open the Denials sub-tab (it refreshes on
display, or use **Refresh**). Path matching understands AppArmor globs
(`*`, `**`, `?`, `[a-z]`, `{a,b}` and `\` escapes). The filter matches the
profile, operation, target, process name and kind.

Select a denial and use the **Actions...** menu (or right-click the row) to
edit the profile's source file, after a confirmation dialog showing the exact
change and file:

- for an **implicit** denial, **Allow** or **Deny** the access (adds a
  file/ptrace/signal/capability allow or `deny` rule, e.g.
  `deny capability sys_ptrace,`). The generated rule is shown in an
  editable field first, so you can adjust it — most usefully to widen the exact
  denied path into a glob (e.g. `/home/*/.cache/**`) before writing. For file
  rules an **Owner only** checkbox toggles the `owner` qualifier (it starts on
  when the logged access was to a file the user owns, i.e. `fsuid == ouid`): on
  means the rule matches only files owned by the running user; off makes it
  apply to any user. When the
  new rule is a file rule, any existing file rules it covers are tidied up:
  overlapping permissions are removed from them, and a rule left with no
  permissions is deleted. This is done conservatively (same decision / `audit`
  / `owner` qualifier, and only existing rules with a concrete, glob-free path)
  so the effective policy is unchanged — the new, broader rule still covers
  whatever was trimmed away. A rule the profile already has (same qualifiers,
  same text up to whitespace) is not added a second time: the file is left as
  it is and the result says so;
  For **ptrace** and **signal** denials — which AppArmor mediates on *both*
  ends — allowing in the denial's own profile is not enough: the peer profile
  needs the complementary rule too (the access mode inverted, `read`↔`readby` /
  `trace`↔`tracedby` / `send`↔`receive`, with the peer pointing back). After you
  add the rule, the tool finds the peer profile among the loaded ones and offers
  to add that matching rule there as well (or, if the peer profile isn't loaded,
  tells you exactly which rule to add where). Without both halves the access
  stays denied;
- for a **link subset check** denial, **Allow** suggests a rule that gives the
  link's target what it lacks (not offered when that cannot work: a `deny` rule
  takes it away, or the target has another exec mode), and **Edit the rule that
  covers the link's target...** opens the rule where it could be added instead;
- for an **allowed by rule** denial, **Allow** and **Deny** work as for an
  implicit one (the dialog names the rule that
  already allows the access, so you know a new rule is only needed when you
  want a different one), and **Edit the rule that allows this...** opens that
  rule in the same editable field; on OK it is replaced in place in the
  profile file, the rest of the file byte-for-byte unchanged. The edit must
  stay exactly one rule (an empty one cancels). Nothing is written if the rule
  is no longer in the file as it was loaded (the file changed since), or if
  the edit would only duplicate another rule of the profile;
- for an **explicit-deny** denial, **Reverse this deny rule to allow** — the
  matched `deny` rule is rewritten in place with its `deny` qualifier removed
  (other qualifiers like `audit` are kept; for a rule that covers other
  capabilities too, the dialog names them) — or **Edit this deny rule...**,
  which replaces it in place like the edit above.

Writes are crash-safe — the new contents are
written to a temp file in the same directory, fsync'd, re-parsed for validity,
and only then atomically `rename()`d over the original, so a crash mid-write
cannot corrupt or lose the profile.

By default the change is written to the file only; reload it into the kernel
with `apparmor_parser -r` for it to take effect. When the tool runs as **root**,
the **Reapply profile (apparmor_parser -r)** toggle (enabled and on by default
only for uid 0) makes it reload the edited profile into the kernel immediately
after writing, reporting the parser's output if it fails. Run as a normal user
the toggle is disabled and labelled *(needs root)*.

Two things the confirmation/result dialogs warn about, because both produce the
confusing "I allowed it but it's still denied" symptom:

- **Editing a non-live directory.** If the loaded profiles directory is not the
  live policy (`/etc/apparmor.d`) — e.g. a readable copy, or one set via
  `LINUXAUDITMGR_APPARMOR_DIR` — the confirmation prompt says so up front: the
  edit will not affect the running kernel until the file is copied into
  `/etc/apparmor.d` and reloaded.
- **Restarting the confined program.** A reloaded profile applies to running
  programs at once. After a more-permissive change (an allow, or reversing a
  deny) the result dialog names the two cases where a restart is still needed:
  the program gave up after the denial, or it is denied being read or traced by
  another (ptrace `readby` / `tracedby`, see above).

The **Allows** sub-tab is the mirror image of Denials: it shows the AppArmor
`ALLOWED` events from the loaded log (logged in complain mode, or by an `audit`
allow rule), aggregated and correlated with the profiles' allow rules:

- **allowed by rule** — an allow rule in the profile matches (shown in the
  detail pane; if it's not in the profile file it comes from an abstraction);
- **complain-mode only** — nothing permits this, so it is allowed *only* because
  the profile is in complain mode and **would be denied once it enforces**.

The complain-mode-only entries are the actionable ones: select one and use the
**Actions...** menu to add the allow rule (same editable dialog and crash-safe
write as Denials), so the access keeps working after you switch the profile back
to enforce.

The **Rule hits** sub-tab is the inverse of Denials/Allows: instead of starting
from events and finding the rule, it starts from a profile's rules and counts
how often the loaded log exercised each one. Pick a profile (child profiles /
hats are listed too) and it shows every rule of that profile with a **hit
count** and the **last hit** time, sorted most-hit first:

- a **deny** rule is credited for each `DENIED` record it explains; an **allow**
  rule for each `ALLOWED` record it matches (those are only logged in complain
  mode or for an `audit` rule, so an enforcing allow that is never logged shows
  0);
- matching uses the same logic as the correlation views — only the first
  matching rule of a kind is credited, exactly as the kernel applies policy, and
  `owner` rules are only credited for accesses to files the running user owns.

This makes it easy to spot rules that nothing in the log uses (candidates for
tightening) and the hot rules a profile leans on. Select a rule for its details
(permissions decoded, owner/audit flags, first/last hit).

The **Validation** sub-tab checks the profile files with the real
`apparmor_parser` tool — `apparmor_parser -Q --skip-cache <file>` compiles each
profile (resolving its includes) without loading it into the kernel or touching
the policy cache, so it works as a normal user. Press **Validate profiles** and
it lists the files that fail, with the parser's error message; select one for
the full output. Validation spawns one parser per file, so it runs on a
background thread with a live progress count and never freezes the UI.

For the files that *pass*, it also flags any whose rules are not in canonical
form (status **needs normalization**). Normalizing a profile:

- sorts rules the way the apparmor utils' `get_clean()` does — by kind, then
  deny rules before allow rules, then by the rendered rule text, which keeps
  all `owner` rules grouped together (after the non-owner ones), with blank
  lines between groups;
- merges plain file rules for the same path (combining their permissions) —
  exec-transition rules and quoted paths are kept verbatim rather than rebuilt,
  so a path is never re-quoted or re-escaped;
- **repairs a `ptrace`/`signal` `peer=` label that won't match** because its glob
  metacharacters were left unescaped (e.g. `peer=/home/*/app` where the peer is a
  real profile literally named `/home/*/app`): a peer is matched *literally*, not
  as a glob, so the unescaped form is a dead rule the kernel silently ignores.
  When the peer's literal form names a loaded profile, it is rewritten to the
  escaped, matching form (`peer=/home/\*/app`) — which also makes the now-
  identical dead duplicates collapse. Peers that don't name a loaded profile (a
  possibly-intentional wildcard) and `@{...}` variable peers are left alone; and
- removes exact-duplicate rules.

The normalized output is re-checked with `apparmor_parser` before it replaces
the file. It aims to match the apparmor utils' formatting but is best-effort,
which is why the diff is always shown first.

Select a normalizable profile to see the exact **diff** in the detail pane, then
**Normalize selected...** writes it (crash-safely). When the tool runs as
**root** it then reapplies the profile into the kernel with `apparmor_parser -r`
(reporting the parser's output if that fails), so the change takes effect
immediately; as a normal user it tells you to reload it yourself. Either way the
profiles are re-read from disk so the other sub-tabs reflect the change. The file
preamble, each
profile's header, its `include` statements (with `local/` overrides kept last)
and any nested child profiles are preserved verbatim; only the rule lines are
rewritten, so **comments inside a profile body are dropped** — which is why the
diff is shown first. The normalized text is re-checked with `apparmor_parser`
before it replaces the file, and normalization never changes the effective
policy.

> As a normal user the root-only (`0600`) profiles under `/etc/apparmor.d`
> cannot be read, so they show up as read errors; run as root (or validate a
> readable copy) to check the whole set.

## Build

Requires a C++26 compiler (GCC 15+/Clang 19+), CMake ≥ 3.28, and
wxWidgets 3.2 (`core`, `base`).

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/linuxauditmgr
```

The heavy `std` / wxWidgets / Catch2 headers are precompiled once per target
(via `target_precompile_headers`) so they are not re-parsed in every translation
unit — a noticeable build-time saving, most of it on the wx-heavy GUI files.
Disable with `-DLINUXAUDITMGR_ENABLE_PCH=OFF` if your toolchain dislikes it.

## Install

Install rules follow the GNU conventions (via `GNUInstallDirs`) and honour
`CMAKE_INSTALL_PREFIX` (default `/usr/local`) and `DESTDIR`:

```sh
cmake --install build                 # -> $prefix/bin, share/applications, …
cmake --install build --prefix /usr   # override the prefix
DESTDIR=/tmp/pkg cmake --install build --prefix /usr   # staged/packaged install
```

It installs the `linuxauditmgr` binary to `${CMAKE_INSTALL_BINDIR}`, a desktop
entry to `${CMAKE_INSTALL_DATADIR}/applications`, a PolicyKit action to
`${CMAKE_INSTALL_DATADIR}/polkit-1/actions`, and this README to
`${CMAKE_INSTALL_DOCDIR}`.

### Running as root

Editing, validating and reapplying profiles under `/etc/apparmor.d` needs root.
The install ships a PolicyKit action (`org.radiotube.linuxauditmgr.run`) bound
to the installed binary, so you can launch it as root via `pkexec` with a normal
authentication dialog:

```sh
pkexec /usr/local/bin/linuxauditmgr   # path must match the installed prefix
```

The desktop entry also exposes this as a **Run as administrator (root)** action
(right-click the launcher). The action sets
`org.freedesktop.policykit.exec.allow_gui`, so `$DISPLAY`/`$XAUTHORITY` are
retained and the GUI works as root (via Xwayland on a Wayland session). The
`exec.path` annotation binds the action to the installed binary's absolute path,
so `pkexec` must be given that same path.

### Control socket and `linuxauditmgr-ctl`

Running as root (not from a snap), linuxauditmgr listens on
`/run/linuxauditmgr/control.sock`. Any local user may connect; a forked,
unprivileged and sandboxed worker checks every request before it reaches the
privileged process. `linuxauditmgr-ctl` (installed next to the GUI) sends one
command and prints the reply:

```sh
linuxauditmgr-ctl ping          # is it running? prints its version
linuxauditmgr-ctl whoami --json # your uid, gid, pid and AppArmor label as seen
linuxauditmgr-ctl help all      # every command, option and exit status
linuxauditmgr-ctl request profiles --wait && linuxauditmgr-ctl profiles
```

Some commands need your approval. `request <what>` makes linuxauditmgr show a
dialog (plus a desktop notification) naming the caller by uid, pid and
AppArmor label, as the kernel reports them; callers cannot add text of their
own. You choose **Deny**, **Allow once** or **Allow until linuxauditmgr
exits**. A grant is for that user *and* that AppArmor label only. The dialog
has no time limit, since an agent may ask while you are away; after a denial
the same caller is told "denied" for 30 seconds before it can ask again.

These dialogs, and the ones for rule suggestions below, come one at a time, in
the order they were asked for, and never while another window waits for an
answer (a message box, a rule editor, a file dialog): the next one opens when
that is closed. One that is open already is hidden meanwhile. The desktop
notification always comes at once. Requests still waiting when linuxauditmgr is
closed are dropped, not answered.

`profiles` lists the AppArmor profiles with DENIED or ALLOWED messages in the
log loaded in the window, with message counts. `logs <profile>` prints the raw
audit records of one profile's messages (every record of each event, as in
the log). It needs its own permission per profile (`request logs <profile>`),
and only profiles with messages in the loaded log can be asked for, so a
caller cannot put arbitrary text in the dialog. **Allow once** covers one
complete read (paged, within 10 minutes).

```sh
linuxauditmgr-ctl request logs /opt/bin/claude --wait && linuxauditmgr-ctl logs /opt/bin/claude
```

`loaded` lists every AppArmor profile loaded in the kernel with its mode
(enforce, complain, ...), from `/sys/kernel/security/apparmor/profiles`,
which only root can read. It needs its own permission (`request loaded`) and
does not depend on the log loaded in the window.

```sh
linuxauditmgr-ctl request loaded --wait && linuxauditmgr-ctl loaded
```

`profile <profile>` prints the file under `/etc/apparmor.d` that defines a
profile (by its name as `loaded` prints it; child profiles as
`parent//child`), exactly as on disk, so a caller can read profiles that are
root-only. It needs its own permission per profile (`request profile
<profile>`), and only profiles a file defines can be asked for.

```sh
linuxauditmgr-ctl request profile /opt/bin/claude --wait && linuxauditmgr-ctl profile /opt/bin/claude
```

`suggest <profile>` lets a program (an AI agent, say) suggest rules for a
profile; you decide which, if any, are added. The rules come one per line on
standard input (or from `--rules-file`), with an optional `--reason` of at
most 500 characters. No permission is needed first, since you approve every
rule:

```sh
printf '%s\n' 'owner @{HOME}/.cache/foo/** rw,' '/usr/bin/git mrix,' |
  linuxauditmgr-ctl suggest /opt/bin/claude --reason "cargo build needs these" --wait
```

Before you see anything, linuxauditmgr checks that a file in
`/etc/apparmor.d` defines the profile and that every line is exactly one rule
of a kind a program may suggest: file (with permissions), link, capability,
network, signal, ptrace, dbus, unix or `set rlimit`, at most 50 rules of at
most 1024 bytes each. Includes, profiles and hats, `abi`, `alias`, variable
definitions, `change_profile`, mount rules, anything else, trailing comments
and braces that would open or close a block are refused (braces inside a path
or variable, like `/usr/{bin,lib}/foo` or `@{HOME}`, are fine), and the error
names the line. A caller (user and AppArmor label) may have one suggestion
waiting, and at most eight wait in all.

The dialog (plus a desktop notification; no time limit) names the caller as
the permission dialog does, shows the profile and its file, the program's
reason in a box marked as the program's own words, and the rules, each with a
checkbox. Double-click a rule (or use **Edit...**) to change it; the edit must
pass the same checks. **Add selected rules** writes the checked rules into the
file in one crash-safe step, as Allow does (skipping rules the profile already
has), and reapplies the profile with `apparmor_parser -r` when **Reapply
profile** is checked (as root).
**Dismiss**, the default button, drops them, as does closing the window; the
same caller must then wait 30 seconds before suggesting again. The program
learns the outcome with `--wait`, or later with `suggestion <id>`:
`accepted <added> <suggested> reloaded|not-reloaded|reload-failed`,
`dismissed` or `failed <why>`. `<added>` does not count rules that were
already in the profile.

Exit status: 0 OK, 1 error, 2 refused (or denied, or dismissed), 3 not
running, 4 timeout, 5 permission required, 6 request or suggestion still
pending. `--socket PATH` (or `$LINUXAUDITMGR_SOCKET`) picks another socket;
`--json` prints one JSON object. The help is written so an agent can learn the
tool from `--help` alone.

## Tests

The non-GUI core (parser + tailer + AppArmor logic) is covered by a Catch2
suite. Tests build by default (the standard CTest `BUILD_TESTING` option); run
them with CTest:

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

For a lean build with no Catch2 dependency and no test binary, configure with
`-DBUILD_TESTING=OFF`.

Fixtures in `tests/fixtures.h` are **anonymized** fragments from a real
enriched audit log (username, host paths, and kernel string scrubbed) that
preserve the structural quirks the parser must handle: the `0x1d` enriched
separator, quoted values, and hex-encoded `proctitle`/`exe` fields.

## Usage

On launch the tool defaults to `/var/log/audit/audit.log` if readable
(usually needs root), otherwise a local `audit.log` if present. Use
**Browse…** to pick any audit log file, then **Read Current Logs** or
**Start Live**.

> Reading `/var/log/audit/audit.log` live normally requires root. To follow it
> without running the GUI as root you can grant read access to the file, or run
> the tool against a copy.

## Layout

| File | Responsibility |
|------|----------------|
| `src/AuditParser.*`  | Record/Event model, line parsing, hex decoding, summaries |
| `src/LogTailer.*`    | Background read-all and live-follow with rotation handling |
| `src/AppArmorParser.*` | AppArmor profile model + parser (gives/takes, child profiles) |
| `src/AppArmorDenials.*` | Denial/allow extraction, aggregation, glob match + rule correlation |
| `src/AppArmorEditor.*` | Rule generation + crash-safe insertion into profile files |
| `src/AppArmorValidator.*` | Validate profile files via `apparmor_parser -Q --skip-cache` |
| `src/AppArmorNormalizer.*` | Canonicalize a profile (sort/merge/dedupe rules) + line diff |
| `src/MainFrame.*`    | wxWidgets UI: notebook hosting the audit + AppArmor tabs |
| `src/AppArmorTab.*`  | AppArmor tab: inner notebook with the five sub-tabs |
| `src/AppArmorPanel.*` | wxWidgets UI for the AppArmor profile (gives/takes) sub-tab |
| `src/AppArmorEventsPanel.*` | wxWidgets UI for the Denials and Allows sub-tabs (by mode) |
| `src/RuleHitsPanel.*` | wxWidgets UI for the Rule hits sub-tab (per-rule hit counts) |
| `src/AppArmorValidationPanel.*` | wxWidgets UI for the Validation sub-tab (background-threaded) |
| `src/App.cpp`        | `wxApp` entry point |

## Notes

- Sample/local logs (`audit.log*`) are git-ignored — they can contain sensitive
  host data and are large.
- The parser works on plain (`type=… msg=audit(…): …`) and ENRICHED-format
  logs (resolved fields after a `0x1d` separator); it does not require the
  `auditd` userspace libraries to be installed.
