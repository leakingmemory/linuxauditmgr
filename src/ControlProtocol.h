#pragma once

// The control socket's protocols.
//
// External (clients <-> unprivileged worker): text lines over a UNIX stream
// socket. A request is one line of at most kMaxLine bytes, made of ASCII
// letters, digits and spaces; the reply is one line starting with "OK " or
// "ERR ".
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

// Commands. Whoami is answered by the worker itself; the others are forwarded
// to the privileged process.
enum class Command : std::uint32_t {
    Ping = 1,
    Whoami = 2,
    // Ask the user for permission to list the profiles ("REQUEST PROFILES").
    RequestProfiles = 3,
    // The AppArmor profiles with messages in the loaded log; needs permission.
    Profiles = 4,
};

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
};

// Parse one client line (without the line ending).
ParsedLine parseLine(std::string_view line);

// Keep printable ASCII only (other bytes become '?'), at most `max` bytes.
std::string sanitize(std::string_view s, std::size_t max);

// --- Internal records -------------------------------------------------------

inline constexpr std::uint32_t kRequestMagic = 0x4c414d51;  // "LAMQ"
inline constexpr std::uint32_t kResponseMagic = 0x4c414d52; // "LAMR"
inline constexpr std::uint32_t kVersion = 2;
inline constexpr std::size_t kLabelSize = 256;
inline constexpr std::size_t kTextSize = 4096;

struct RequestRecord {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t clientId;
    std::uint32_t command;
    std::uint32_t uid;
    std::uint32_t gid;
    std::int32_t pid;
    char label[kLabelSize]; // NUL-terminated, printable ASCII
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
};

struct Response {
    std::uint32_t clientId = 0;
    bool ok = false;
    std::string text;
};

RequestRecord encodeRequest(const Request& r);
// Validates size, magic, version, the command and the label's characters.
std::optional<Request> decodeRequest(const void* data, std::size_t len);

ResponseRecord encodeResponse(const Response& r);
std::optional<Response> decodeResponse(const void* data, std::size_t len);

// The reply line sent to a client, with its newline.
std::string replyLine(bool ok, std::string_view text);

} // namespace control
