#pragma once

// The privileged side of the control socket: reads validated request records
// from the worker (see ControlWorker.h) on its own thread, answers them, and
// sends the replies back. It never sees what clients sent, only records the
// worker built from commands it parsed.

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "ControlProtocol.h"
#include "ControlWorker.h"

namespace control {

class ControlServer {
public:
    // Answers a request. Called on the server's thread.
    using Handler = std::function<Response(const Request&)>;

    ControlServer() = default;
    ~ControlServer();

    ControlServer(const ControlServer&) = delete;
    ControlServer& operator=(const ControlServer&) = delete;

    // Take over the handle from startControl() and serve until stop().
    void start(ControlHandle handle, Handler handler);

    // Close the channel (the worker then exits), wait for the worker and
    // remove the socket file.
    void stop();

    bool running() const { return m_thread.joinable(); }

private:
    void serve(std::stop_token st);
    // Collect the worker if it has exited, and log how it ended.
    void reapWorker();

    ControlHandle m_handle;
    Handler m_handler;
    std::jthread m_thread;
};

// The default answers: PING replies with the program and its version.
Response defaultHandler(const Request& r);

} // namespace control

namespace apparmor {
class ProfileIndex;
}

namespace control {

class Permissions;
class Suggestions;

// The full answers: the defaults, plus REQUEST PROFILES (asks the user
// through `perms`) and PROFILES (needs a grant; lists `index`).
//   REQUEST PROFILES -> "OK granted" | "OK pending" | "ERR denied"
//                       | "ERR too many pending requests"
//   PROFILES         -> "OK <total>|<messages> <profile>|..." (most messages
//                       first; fewer entries than <total> when cut to fit)
//                       | "ERR permission required"
//   REQUEST LOADED   -> as REQUEST PROFILES, for the profiles loaded in the
//                       kernel
//   LOADED [start]   -> "OK <total> <next>|<mode> <profile>|..." (sorted by
//                       name; one page from `start`) | ERR
//
// `loaded` reads the kernel's list of loaded profiles (the text of
// kLoadedProfilesPath); nullopt when it cannot be read.
//
//   REQUEST PROFILE <p> -> as REQUEST PROFILES, for profile <p>'s source;
//                       "ERR no such profile ..." if no file in the profile
//                       directory defines it (then nobody is asked)
//   PROFILE <p> [start] -> "OK <size> <next> <file> <text>": bytes
//                       [start, next) of the file that defines <p>, out of
//                       <size>; <file> and <text> base64 | ERR
//
// `profiles` finds the file that defines a profile; by default
// findProfileSource(profileDirectory(), name).
//
//   SUGGEST <p> <rules> [<reason>]
//                    -> "OK pending <id>": the rules wait for the user in
//                       `suggestions` | "ERR no such profile ..." if no file in
//                       the profile directory defines <p> | "ERR line <n>:
//                       <why>" (or another reason) if the rules do not pass
//                       apparmor::checkSuggestedRules | "ERR you already have
//                       a suggestion waiting ..." and the other refusals of
//                       Suggestions::submit. Refused suggestions reach nobody.
//   SUGGESTION <id>  -> suggestionReply() for the caller's suggestion <id> |
//                       "ERR no such suggestion"
// Without `suggestions` both answer "ERR suggestions are not available".
using LoadedSource = std::function<std::optional<std::string>()>;
struct ProfileText {
    std::string file; // the file that defines the profile
    std::string text; // its contents
};
using ProfileSource = std::function<std::optional<ProfileText>(const std::string& name)>;
ControlServer::Handler makeHandler(Permissions& perms, const apparmor::ProfileIndex& index,
                                   LoadedSource loaded = {}, ProfileSource profiles = {},
                                   Suggestions* suggestions = nullptr);

// The profile directory: /etc/apparmor.d, or $LINUXAUDITMGR_APPARMOR_DIR.
std::string profileDirectory();

// The file in `dir` that defines profile `name` (a top-level profile, or a
// child as "parent//child"), and its text; nullopt if none does.
std::optional<ProfileText> findProfileSource(const std::string& dir, const std::string& name);

// One PROFILE page of `p` from byte `start`, cut to fit a reply.
std::string formatProfilePage(const ProfileText& p, std::size_t start);

// The kernel's list of loaded AppArmor profiles, one "<name> (<mode>)" per
// line. Only root can read it.
inline constexpr const char* kLoadedProfilesPath = "/sys/kernel/security/apparmor/profiles";

// Read kLoadedProfilesPath; nullopt if that fails.
std::optional<std::string> readLoadedProfiles();

// Parse that text into (name, mode) pairs, sorted by name. Lines that are not
// "<name> (<mode>)" are skipped.
std::vector<std::pair<std::string, std::string>> parseLoadedProfiles(const std::string& text);

// One LOADED page of `profiles` from `start`, cut to fit a reply.
std::string formatLoadedPage(const std::vector<std::pair<std::string, std::string>>& profiles,
                             std::size_t start);

//   REQUEST LOGS <p> -> as REQUEST PROFILES, for profile <p>'s raw messages;
//                       "ERR no messages for that profile ..." if the loaded
//                       log has none (then nobody is asked)
//   LOGS <p> [start] -> "OK <total> <next> <entry> ..." (each entry one
//                       event's raw records, base64) | ERR
// One LOGS page of entries from `start`, cut to fit a reply.
std::string formatLogsPage(std::size_t total, std::size_t start,
                           const std::vector<std::string>& entries);

// The PROFILES reply text, cut to fit a reply.
std::string formatProfiles(const std::vector<std::pair<std::string, std::size_t>>& profiles);

} // namespace control
