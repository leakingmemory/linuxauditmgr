#include "ControlProtocol.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace control {

namespace {

bool printable(char c) {
    return c >= 0x20 && c <= 0x7e;
}

// Copy into a fixed buffer, NUL-terminated, sanitized.
template <std::size_t N>
void fill(char (&dst)[N], std::string_view src) {
    const std::string clean = sanitize(src, N - 1);
    std::memset(dst, 0, N);
    std::memcpy(dst, clean.data(), clean.size());
}

// A fixed buffer must hold a NUL and only printable characters before it.
template <std::size_t N>
std::optional<std::string> read(const char (&src)[N]) {
    const void* nul = std::memchr(src, '\0', N);
    if (!nul)
        return std::nullopt;
    const std::size_t len = static_cast<const char*>(nul) - src;
    for (std::size_t i = 0; i < len; ++i)
        if (!printable(src[i]))
            return std::nullopt;
    return std::string(src, len);
}

bool validCommand(std::uint32_t c) {
    return c >= static_cast<std::uint32_t>(Command::Ping) &&
           c <= static_cast<std::uint32_t>(Command::Profiles);
}

} // namespace

bool forwarded(Command c) {
    return c != Command::Whoami;
}

std::string sanitize(std::string_view s, std::size_t max) {
    std::string out;
    out.reserve(std::min(s.size(), max));
    for (char c : s) {
        if (out.size() >= max)
            break;
        out.push_back(printable(c) ? c : '?');
    }
    return out;
}

ParsedLine parseLine(std::string_view line) {
    if (!line.empty() && line.back() == '\r')
        line.remove_suffix(1);
    if (line.size() > kMaxLine)
        return {std::nullopt, "line too long"};
    // Words of letters and digits, upper-cased, separated by spaces.
    std::vector<std::string> words;
    std::string word;
    for (char c : line) {
        const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9');
        if (!alnum && c != ' ')
            return {std::nullopt, "invalid characters"};
        if (c != ' ') {
            word.push_back(static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c));
        } else if (!word.empty()) {
            words.push_back(std::move(word));
            word.clear();
        }
    }
    if (!word.empty())
        words.push_back(std::move(word));
    if (words.empty())
        return {std::nullopt, "empty request"};

    // Every command is a fixed phrase; none takes free arguments.
    struct Phrase {
        std::string_view text;
        Command command;
    };
    static constexpr Phrase kPhrases[] = {
        {"PING", Command::Ping},
        {"WHOAMI", Command::Whoami},
        {"PROFILES", Command::Profiles},
        {"REQUEST PROFILES", Command::RequestProfiles},
    };
    std::string joined;
    for (const auto& w : words) {
        if (!joined.empty())
            joined += ' ';
        joined += w;
    }
    for (const auto& p : kPhrases)
        if (joined == p.text)
            return {p.command, {}};
    for (const auto& p : kPhrases)
        if (joined.starts_with(std::string(p.text) + ' '))
            return {std::nullopt, "unexpected arguments"};
    if (words[0] == "REQUEST")
        return {std::nullopt, words.size() == 1 ? "REQUEST needs what to request (PROFILES)"
                                                : "unknown permission"};
    return {std::nullopt, "unknown command"};
}

RequestRecord encodeRequest(const Request& r) {
    RequestRecord rec{};
    rec.magic = kRequestMagic;
    rec.version = kVersion;
    rec.clientId = r.clientId;
    rec.command = static_cast<std::uint32_t>(r.command);
    rec.uid = r.peer.uid;
    rec.gid = r.peer.gid;
    rec.pid = r.peer.pid;
    fill(rec.label, r.peer.label);
    return rec;
}

std::optional<Request> decodeRequest(const void* data, std::size_t len) {
    if (len != sizeof(RequestRecord))
        return std::nullopt;
    RequestRecord rec;
    std::memcpy(&rec, data, sizeof rec);
    if (rec.magic != kRequestMagic || rec.version != kVersion ||
        !validCommand(rec.command))
        return std::nullopt;
    auto label = read(rec.label);
    if (!label)
        return std::nullopt;
    Request r;
    r.clientId = rec.clientId;
    r.command = static_cast<Command>(rec.command);
    r.peer.uid = rec.uid;
    r.peer.gid = rec.gid;
    r.peer.pid = rec.pid;
    r.peer.label = std::move(*label);
    return r;
}

ResponseRecord encodeResponse(const Response& r) {
    ResponseRecord rec{};
    rec.magic = kResponseMagic;
    rec.version = kVersion;
    rec.clientId = r.clientId;
    rec.ok = r.ok ? 1 : 0;
    fill(rec.text, r.text);
    return rec;
}

std::optional<Response> decodeResponse(const void* data, std::size_t len) {
    if (len != sizeof(ResponseRecord))
        return std::nullopt;
    ResponseRecord rec;
    std::memcpy(&rec, data, sizeof rec);
    if (rec.magic != kResponseMagic || rec.version != kVersion || rec.ok > 1)
        return std::nullopt;
    auto text = read(rec.text);
    if (!text)
        return std::nullopt;
    return Response{rec.clientId, rec.ok == 1, std::move(*text)};
}

std::string replyLine(bool ok, std::string_view text) {
    std::string line = ok ? "OK " : "ERR ";
    line += sanitize(text, kTextSize);
    line += '\n';
    return line;
}

} // namespace control
