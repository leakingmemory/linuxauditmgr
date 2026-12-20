#pragma once

// The control socket's protocols.
//
// External (clients <-> unprivileged worker): text lines over a UNIX stream
// socket. A request is one line of at most kMaxLine bytes (kMaxSuggestLine for
// SUGGEST), made of ASCII letters, digits and spaces; the reply is one line
// starting with "OK " or "ERR ".
//
// Internal (worker <-> privileged process): fixed-size binary records over a
// SOCK_SEQPACKET socketpair. The worker only ever forwards commands it has
// parsed itself, re-encoded into these records, so no byte a client sent
// reaches the privileged process. Both sides validate every record.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace control {

// Longest request line accepted from a client, without the newline.
inline constexpr std::size_t kMaxLine = 1024;
// The same for SUGGEST, which carries rules (hex-encoded).
inline constexpr std::size_t kMaxSuggestLine = 32 * 1024;

// The longest line allowed for a request starting with `line` (complete or
// not): kMaxSuggestLine if its first word is SUGGEST, kMaxLine otherwise.
std::size_t maxLineFor(std::string_view line);

// Commands. Whoami is answered by the worker itself; the others are forwarded
// to the privileged process.
enum class Command : std::uint32_t {
    Ping = 1,
    Whoami = 2,
    // Ask the user for permission to list the profiles ("REQUEST PROFILES").
    RequestProfiles = 3,
    // The AppArmor profiles with messages in the loaded log; needs permission.
    Profiles = 4,
    // Ask for permission to read one profile's raw log messages
    // ("REQUEST LOGS <hex profile>").
    RequestLogs = 5,
    // One page of a profile's raw log messages ("LOGS <hex profile> [start]");
    // needs that profile's permission.
    Logs = 6,
    // Ask for permission to list the profiles loaded in the kernel
    // ("REQUEST LOADED").
    RequestLoaded = 7,
    // One page of the loaded profiles ("LOADED [start]"); needs permission.
    Loaded = 8,
    // Ask for permission to read one profile's source
    // ("REQUEST PROFILE <hex profile>").
    RequestProfile = 9,
    // One page of the source file that defines a profile
    // ("PROFILE <hex profile> [start]"); needs that profile's permission.
    Profile = 10,
    // Suggest rules for a profile; the user accepts or dismisses them
    // ("SUGGEST <hex profile> <hex rules> [<hex reason>]").
    Suggest = 11,
    // The state of the caller's suggestion ("SUGGESTION <id>").
    Suggestion = 12,
};

// Longest profile name a request may carry (bytes, before hex encoding).
inline constexpr std::size_t kMaxArg = 255;
// Longest SUGGEST rules text (bytes, before hex encoding; one rule per line)
// and reason. A SUGGEST line with all three at their longest still fits
// kMaxSuggestLine.
inline constexpr std::size_t kMaxSuggestText = 15 * 1024;
inline constexpr std::size_t kMaxReason = 500;
static_assert(8 + 2 * kMaxArg + 1 + 2 * kMaxSuggestText + 1 + 2 * kMaxReason <= kMaxSuggestLine);

// Does the privileged process handle this command?
bool forwarded(Command c);

// The connecting process, as the kernel reports it (SO_PEERCRED, SO_PEERSEC).
struct Peer {
    std::uint32_t uid = 0;
    std::uint32_t gid = 0;
    std::int32_t pid = 0;
    // The peer's LSM label (its AppArmor profile, e.g. "unconfined" or
    // "/usr/bin/foo (enforce)"); empty when the kernel gives none.
    std::string label;
};

struct ParsedLine {
    std::optional<Command> command;
    std::string error; // set when command is empty
    // REQUEST LOGS / LOGS / REQUEST PROFILE / PROFILE / SUGGEST: the profile
    // name, decoded from hex: printable ASCII, 1 to kMaxArg bytes.
    std::string arg;
    // LOGS / LOADED: the first entry to return; PROFILE: the first byte;
    // SUGGESTION: the suggestion's id.
    std::uint32_t start = 0;
    // SUGGEST: the rules, decoded from hex: printable ASCII and newlines, 1 to
    // kMaxSuggestText bytes.
    std::string text;
    // SUGGEST: the caller's reason, decoded from hex: printable ASCII, at most
    // kMaxReason bytes; empty when not given.
    std::string reason;
};

// Parse one client line (without the line ending).
ParsedLine parseLine(std::string_view line);

// Keep printable ASCII only (other bytes become '?'), at most `max` bytes.
std::string sanitize(std::string_view s, std::size_t max);

// Standard base64 (with padding), for replies carrying raw log text.
std::string base64Encode(std::string_view data);
// Decoding; nullopt on anything that is not valid base64.
std::optional<std::string> base64Decode(std::string_view text);

// Hex for request arguments (lower case out; either case in).
std::string hexEncode(std::string_view data);

// --- Internal records -------------------------------------------------------

inline constexpr std::uint32_t kRequestMagic = 0x4c414d51;  // "LAMQ"
inline constexpr std::uint32_t kResponseMagic = 0x4c414d52; // "LAMR"
inline constexpr std::uint32_t kVersion = 4;
inline constexpr std::size_t kLabelSize = 256;
inline constexpr std::size_t kTextSize = 32768;

struct RequestRecord {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t clientId;
    std::uint32_t command;
    std::uint32_t uid;
    std::uint32_t gid;
    std::int32_t pid;
    char label[kLabelSize]; // NUL-terminated, printable ASCII
    char arg[kMaxArg + 1];  // NUL-terminated, printable ASCII
    std::uint32_t start;
    // SUGGEST only (empty otherwise), NUL-terminated: the rules (printable
    // ASCII and '\n') and the reason (printable ASCII).
    char text[kMaxSuggestText + 1];
    char reason[kMaxReason + 1];
};

struct ResponseRecord {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t clientId;
    std::uint32_t ok;          // 1 = OK, 0 = ERR
    char text[kTextSize];      // NUL-terminated, printable ASCII
};

struct Request {
    std::uint32_t clientId = 0;
    Command command = Command::Ping;
    Peer peer;
    std::string arg;
    std::uint32_t start = 0;
    std::string text;   // SUGGEST: the rules
    std::string reason; // SUGGEST: the reason
};

struct Response {
    std::uint32_t clientId = 0;
    bool ok = false;
    std::string text;
};

RequestRecord encodeRequest(const Request& r);
// Validates size, magic, version, the command and the characters of every
// text field (text and reason must be empty except for SUGGEST).
std::optional<Request> decodeRequest(const void* data, std::size_t len);

ResponseRecord encodeResponse(const Response& r);
std::optional<Response> decodeResponse(const void* data, std::size_t len);

// The reply line sent to a client, with its newline.
std::string replyLine(bool ok, std::string_view text);

} // namespace control
