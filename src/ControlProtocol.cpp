#include "ControlProtocol.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace control {

namespace {

bool printable(char c) {
    return c >= 0x20 && c <= 0x7e;
}

// Copy into a fixed buffer, NUL-terminated, sanitized (keeping newlines when
// `lines`).
template <std::size_t N>
void fill(char (&dst)[N], std::string_view src, bool lines = false) {
    std::memset(dst, 0, N);
    const std::size_t n = std::min(src.size(), N - 1);
    for (std::size_t i = 0; i < n; ++i)
        dst[i] = printable(src[i]) || (lines && src[i] == '\n') ? src[i] : '?';
}

// A fixed buffer must hold a NUL and only printable characters (and newlines
// when `lines`) before it.
template <std::size_t N>
std::optional<std::string> read(const char (&src)[N], bool lines = false) {
    const void* nul = std::memchr(src, '\0', N);
    if (!nul)
        return std::nullopt;
    const std::size_t len = static_cast<const char*>(nul) - src;
    for (std::size_t i = 0; i < len; ++i)
        if (!printable(src[i]) && !(lines && src[i] == '\n'))
            return std::nullopt;
    return std::string(src, len);
}

bool validCommand(std::uint32_t c) {
    return c >= static_cast<std::uint32_t>(Command::Ping) &&
           c <= static_cast<std::uint32_t>(Command::Suggestion);
}

enum class Hex { Ok, NotHex, NotPrintable };

// Decode an upper-case hex word (parseLine upper-cases words) of at most `max`
// bytes into `out`: printable ASCII, and newlines when `lines`.
Hex decodeHex(const std::string& hex, std::size_t max, bool lines, std::string& out) {
    out.clear();
    if (hex.size() % 2 != 0 || hex.size() > 2 * max)
        return Hex::NotHex;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return Hex::NotHex;
        const char c = static_cast<char>(hi * 16 + lo);
        if (!printable(c) && !(lines && c == '\n'))
            return Hex::NotPrintable;
        out.push_back(c);
    }
    return Hex::Ok;
}

// A decimal number of at most 9 digits.
std::optional<std::uint32_t> number(const std::string& n) {
    if (n.empty() || n.size() > 9 || n.find_first_not_of("0123456789") != std::string::npos)
        return std::nullopt;
    return static_cast<std::uint32_t>(std::stoul(n));
}

} // namespace

bool forwarded(Command c) {
    return c != Command::Whoami;
}

std::size_t maxLineFor(std::string_view line) {
    const auto first = line.find_first_not_of(' ');
    if (first == std::string_view::npos)
        return kMaxLine;
    constexpr std::string_view kSuggest = "SUGGEST ";
    const std::string_view head = line.substr(first, kSuggest.size());
    if (head.size() != kSuggest.size())
        return kMaxLine;
    for (std::size_t i = 0; i < kSuggest.size(); ++i) {
        const char c = head[i];
        if ((c >= 'a' && c <= 'z' ? c - 32 : c) != kSuggest[i])
            return kMaxLine;
    }
    return kMaxSuggestLine;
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

static ParsedLine failed(std::string error) {
    ParsedLine p;
    p.error = std::move(error);
    return p;
}

ParsedLine parseLine(std::string_view line) {
    if (!line.empty() && line.back() == '\r')
        line.remove_suffix(1);
    if (line.size() > maxLineFor(line))
        return failed("line too long");
    // Words of letters and digits, upper-cased, separated by spaces.
    std::vector<std::string> words;
    std::string word;
    for (char c : line) {
        const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9');
        if (!alnum && c != ' ')
            return failed("invalid characters");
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
        return failed("empty request");

    // Commands with arguments: a hex-encoded profile name, and for LOGS and
    // PROFILE an optional start. The name must decode to printable ASCII.
    const bool isRequest = words.size() >= 2 && words[0] == "REQUEST";
    const std::string& verb = isRequest ? words[1] : words[0];
    if (verb == "LOGS" || verb == "PROFILE") {
        // REQUEST LOGS <hex>; LOGS <hex> [start]; the same for PROFILE
        const std::size_t at = isRequest ? 2 : 1;
        if (words.size() <= at)
            return failed(verb + " needs the profile name, hex-encoded");
        if (words.size() > 3)
            return failed("unexpected arguments");
        std::string name;
        switch (decodeHex(words[at], kMaxArg, false, name)) {
        case Hex::Ok: break;
        case Hex::NotHex: return failed("the profile name must be hex, at most 255 bytes");
        case Hex::NotPrintable: return failed("the profile name must be printable ASCII");
        }
        const bool profile = verb == "PROFILE";
        const Command command = isRequest ? (profile ? Command::RequestProfile : Command::RequestLogs)
                                          : (profile ? Command::Profile : Command::Logs);
        ParsedLine out{command, {}, name, 0, {}, {}};
        if (!isRequest && words.size() == 3) {
            const auto n = number(words[2]);
            if (!n)
                return failed("the start must be a number");
            out.start = *n;
        }
        return out;
    }

    // SUGGEST <hex profile> <hex rules> [<hex reason>]
    if (words[0] == "SUGGEST") {
        if (words.size() < 3)
            return failed("SUGGEST needs the profile name and the rules, hex-encoded");
        if (words.size() > 4)
            return failed("unexpected arguments");
        ParsedLine out{Command::Suggest, {}, {}, 0, {}, {}};
        switch (decodeHex(words[1], kMaxArg, false, out.arg)) {
        case Hex::Ok: break;
        case Hex::NotHex: return failed("the profile name must be hex, at most 255 bytes");
        case Hex::NotPrintable: return failed("the profile name must be printable ASCII");
        }
        switch (decodeHex(words[2], kMaxSuggestText, true, out.text)) {
        case Hex::Ok: break;
        case Hex::NotHex:
            return failed("the rules must be hex, at most " + std::to_string(kMaxSuggestText) +
                          " bytes");
        case Hex::NotPrintable:
            return failed("the rules must be printable ASCII, one rule per line");
        }
        if (words.size() == 4) {
            switch (decodeHex(words[3], kMaxReason, false, out.reason)) {
            case Hex::Ok: break;
            case Hex::NotHex:
                return failed("the reason must be hex, at most " + std::to_string(kMaxReason) +
                              " bytes");
            case Hex::NotPrintable: return failed("the reason must be printable ASCII");
            }
        }
        return out;
    }

    // SUGGESTION <id>
    if (words[0] == "SUGGESTION") {
        if (words.size() < 2)
            return failed("SUGGESTION needs the suggestion's id");
        if (words.size() > 2)
            return failed("unexpected arguments");
        const auto id = number(words[1]);
        if (!id)
            return failed("the id must be a number");
        return {Command::Suggestion, {}, {}, *id, {}, {}};
    }

    // LOADED [start]
    if (words[0] == "LOADED" && words.size() > 1) {
        if (words.size() > 2)
            return failed("unexpected arguments");
        const auto n = number(words[1]);
        if (!n)
            return failed("the start must be a number");
        return {Command::Loaded, {}, {}, *n, {}, {}};
    }

    // Every other command is a fixed phrase without arguments.
    struct Phrase {
        std::string_view text;
        Command command;
    };
    static constexpr Phrase kPhrases[] = {
        {"PING", Command::Ping},
        {"WHOAMI", Command::Whoami},
        {"PROFILES", Command::Profiles},
        {"REQUEST PROFILES", Command::RequestProfiles},
        {"LOADED", Command::Loaded},
        {"REQUEST LOADED", Command::RequestLoaded},
    };
    std::string joined;
    for (const auto& w : words) {
        if (!joined.empty())
            joined += ' ';
        joined += w;
    }
    for (const auto& p : kPhrases)
        if (joined == p.text)
            return {p.command, {}, {}, 0, {}, {}};
    for (const auto& p : kPhrases)
        if (joined.starts_with(std::string(p.text) + ' '))
            return failed("unexpected arguments");
    if (words[0] == "REQUEST")
        return failed(words.size() == 1 ? "REQUEST needs what to request (PROFILES, LOGS, LOADED, PROFILE)"
                                                : "unknown permission");
    return failed("unknown command");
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
    fill(rec.arg, r.arg);
    rec.start = r.start;
    fill(rec.text, r.text, true);
    fill(rec.reason, r.reason);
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
    auto arg = read(rec.arg);
    auto text = read(rec.text, true);
    auto reason = read(rec.reason);
    if (!label || !arg || !text || !reason)
        return std::nullopt;
    if (rec.command != static_cast<std::uint32_t>(Command::Suggest) &&
        (!text->empty() || !reason->empty()))
        return std::nullopt;
    Request r;
    r.clientId = rec.clientId;
    r.command = static_cast<Command>(rec.command);
    r.peer.uid = rec.uid;
    r.peer.gid = rec.gid;
    r.peer.pid = rec.pid;
    r.peer.label = std::move(*label);
    r.arg = std::move(*arg);
    r.start = rec.start;
    r.text = std::move(*text);
    r.reason = std::move(*reason);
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

std::string base64Encode(std::string_view data) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 2 < data.size(); i += 3) {
        const std::uint32_t v = (std::uint8_t(data[i]) << 16) | (std::uint8_t(data[i + 1]) << 8) |
                                std::uint8_t(data[i + 2]);
        out += kAlphabet[v >> 18];
        out += kAlphabet[(v >> 12) & 63];
        out += kAlphabet[(v >> 6) & 63];
        out += kAlphabet[v & 63];
    }
    if (i < data.size()) {
        std::uint32_t v = std::uint8_t(data[i]) << 16;
        if (i + 1 < data.size())
            v |= std::uint8_t(data[i + 1]) << 8;
        out += kAlphabet[v >> 18];
        out += kAlphabet[(v >> 12) & 63];
        out += i + 1 < data.size() ? kAlphabet[(v >> 6) & 63] : '=';
        out += '=';
    }
    return out;
}

std::optional<std::string> base64Decode(std::string_view text) {
    if (text.size() % 4 != 0)
        return std::nullopt;
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z')
            return c - 'A';
        if (c >= 'a' && c <= 'z')
            return c - 'a' + 26;
        if (c >= '0' && c <= '9')
            return c - '0' + 52;
        if (c == '+')
            return 62;
        if (c == '/')
            return 63;
        return -1;
    };
    std::string out;
    out.reserve(text.size() / 4 * 3);
    for (std::size_t i = 0; i < text.size(); i += 4) {
        const bool last = i + 4 == text.size();
        const int pad = last ? (text[i + 3] == '=') + (text[i + 2] == '=') : 0;
        if (pad == 1 && text[i + 2] == '=')
            return std::nullopt;
        std::uint32_t v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = text[i + k];
            int d = 0;
            if (c == '=' && k >= 4 - pad) {
                d = 0;
            } else {
                d = value(c);
                if (d < 0)
                    return std::nullopt;
            }
            v = (v << 6) | static_cast<std::uint32_t>(d);
        }
        out += static_cast<char>(v >> 16);
        if (pad < 2)
            out += static_cast<char>((v >> 8) & 0xff);
        if (pad < 1)
            out += static_cast<char>(v & 0xff);
    }
    return out;
}

std::string hexEncode(std::string_view data) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (char c : data) {
        out += kDigits[std::uint8_t(c) >> 4];
        out += kDigits[std::uint8_t(c) & 15];
    }
    return out;
}

std::string replyLine(bool ok, std::string_view text) {
    std::string line = ok ? "OK " : "ERR ";
    line += sanitize(text, kTextSize);
    line += '\n';
    return line;
}

} // namespace control
