#include <catch2/catch_all.hpp>

#include <map>
#include <string>
#include <vector>

#include "ControlDialogQueue.h"
#include "ControlPermissions.h"
#include "ControlSuggestions.h"

using namespace control;

namespace {

// The part of the program around the queue: an event loop that runs what was
// scheduled, modal windows, and the dialogs on the screen.
struct Gui {
    int scheduled = 0;
    int modals = 0;
    std::vector<std::string> opened;        // in this order
    std::string onScreen;                   // the open dialog, if any
    bool visible = false;                   // it is not hidden
    std::map<std::string, DialogQueue::Id> ids;
    DialogQueue queue{[this] { ++scheduled; },
                      [this](bool show) {
                          REQUIRE_FALSE(onScreen.empty());
                          CHECK(visible != show);
                          visible = show;
                      }};

    void request(const std::string& name) {
        ids[name] = queue.add([this, name](DialogQueue::Id id) {
            CHECK(id == ids.at(name));
            CHECK(modals == 0); // it would get no input
            CHECK(onScreen.empty());
            opened.push_back(name);
            onScreen = name;
            visible = true;
        });
    }
    // The user answers the open dialog; it goes away.
    void answer(const std::string& name) {
        REQUIRE(onScreen == name);
        CHECK(visible);
        onScreen.clear();
        visible = false;
        queue.remove(ids.at(name));
    }
    void openModal(bool ofDialog = false) {
        ++modals;
        queue.modalBegins(ofDialog);
        // What lies on top of a modal window and is not its child is dead.
        CHECK((ofDialog || !visible));
    }
    void closeModal() {
        --modals;
        queue.modalEnds();
    }
    void loop() {
        for (; scheduled > 0; --scheduled)
            queue.update();
    }
};

} // namespace

TEST_CASE("dialog queue: a request that comes during a message box waits for it",
          "[control]") {
    // Two suggestions, the second sent as soon as the first was accepted.
    Gui gui;
    Suggestions suggestions(
        [&](const Suggestions::Pending& s) { gui.request(s.profile); });
    const Peer peer{1000, 1000, 42, "/opt/bin/claude (enforce)"};
    const auto first = suggestions.submit(peer, "discord", "/f1", {"/a r,"}, "");
    REQUIRE(first.id != 0);
    CHECK(gui.opened.empty()); // only from the event loop
    gui.loop();
    CHECK(gui.onScreen == "discord");

    // Add selected rules: the program is told first, then the result is shown
    // in a message box, which waits for the user.
    Suggestions::State accepted;
    accepted.status = Suggestions::Status::Accepted;
    accepted.added = 1;
    suggestions.finish(first.id, accepted);
    gui.answer("discord");
    gui.openModal();
    gui.loop();
    const auto second = suggestions.submit(peer, "claude", "/f2", {"/b r,"}, "");
    REQUIRE(second.id != 0); // accepting has no cooldown
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"discord"});
    CHECK(suggestions.state(peer, second.id)->status == Suggestions::Status::Pending);

    gui.closeModal();
    CHECK(gui.opened.size() == 1); // not while the box is still being closed
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"discord", "claude"});
    CHECK(gui.visible);
    gui.answer("claude");
    gui.loop();
    CHECK(gui.queue.size() == 0);
}

TEST_CASE("dialog queue: one dialog at a time, in the order they came", "[control]") {
    Gui gui;
    for (const char* name : {"a", "b", "c", "d"})
        gui.request(name);
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"a"});
    CHECK(gui.queue.size() == 4);

    // One that needs no answer any more is not shown.
    gui.queue.remove(gui.ids.at("c"));
    gui.queue.remove(gui.ids.at("c"));
    gui.queue.remove(12345);
    gui.loop();
    CHECK(gui.onScreen == "a");

    gui.answer("a");
    CHECK(gui.onScreen.empty());
    gui.loop();
    CHECK(gui.onScreen == "b");
    gui.answer("b");
    gui.loop();
    gui.answer("d");
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"a", "b", "d"});
    CHECK(gui.queue.size() == 0);

    gui.request("e");
    gui.loop();
    CHECK(gui.onScreen == "e");
}

TEST_CASE("dialog queue: nested modal windows, and one right after another", "[control]") {
    Gui gui;
    gui.openModal(); // a file dialog
    gui.request("a");
    gui.openModal(); // that asks something
    gui.loop();
    gui.closeModal();
    gui.loop();
    CHECK(gui.opened.empty());
    gui.closeModal();
    gui.openModal(); // the next one opens before the event loop runs again
    gui.loop();
    CHECK(gui.opened.empty());
    gui.closeModal();
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"a"});
    gui.queue.modalEnds(); // one too many does no harm
    gui.openModal();
    CHECK_FALSE(gui.visible);
}

TEST_CASE("dialog queue: the open dialog makes way for other modal windows", "[control]") {
    Gui gui;
    gui.request("a");
    gui.request("b");
    gui.loop();
    REQUIRE(gui.onScreen == "a");

    gui.openModal(); // a rule editor of the main window
    CHECK_FALSE(gui.visible);
    gui.openModal();
    gui.closeModal();
    gui.loop();
    CHECK_FALSE(gui.visible);
    gui.closeModal();
    gui.loop();
    CHECK(gui.visible); // back, and not opened a second time
    CHECK(gui.opened == std::vector<std::string>{"a"});

    // Its own rule editor and message boxes leave it where it is.
    gui.openModal(/*ofDialog=*/true);
    CHECK(gui.visible);
    gui.loop();
    gui.closeModal();
    gui.loop();
    CHECK(gui.visible);
    gui.answer("a");
    gui.loop();
    CHECK(gui.onScreen == "b");
}

TEST_CASE("dialog queue: nothing opens after the program began to close", "[control]") {
    Gui gui;
    gui.request("a");
    gui.request("b");
    gui.loop();
    gui.request("c");
    gui.queue.close();
    gui.loop();
    gui.queue.remove(gui.ids.at("a")); // its dialog is closed too
    gui.loop();
    CHECK(gui.opened == std::vector<std::string>{"a"});
    CHECK(gui.queue.size() == 0);
    CHECK(gui.queue.add([](DialogQueue::Id) { FAIL("opened"); }) == 0);
    gui.loop();
}

TEST_CASE("dialog queue: the cooldown runs from the answer, not from the request",
          "[control]") {
    Gui gui;
    std::map<std::string, std::uint64_t> asked;
    Permissions perms([&](const Permissions::Pending& p) {
        asked[p.what] = p.id;
        gui.request(p.what);
    });
    const Peer peer{1000, 1000, 42, "/opt/bin/claude (enforce)"};
    CHECK(perms.request(peer, "profiles") == Permissions::State::Pending);
    CHECK(perms.request(peer, "loaded") == Permissions::State::Pending);
    CHECK(perms.request(peer, "loaded") == Permissions::State::Pending); // not queued twice
    CHECK(gui.queue.size() == 2);
    gui.loop();

    // Denying the first leaves the second, which the user has yet to see.
    perms.decide(asked.at("profiles"), std::nullopt);
    gui.answer("profiles");
    gui.loop();
    CHECK(gui.onScreen == "loaded");
    CHECK(perms.request(peer, "profiles") == Permissions::State::Denied);
    CHECK(perms.request(peer, "loaded") == Permissions::State::Pending);
    perms.decide(asked.at("loaded"), Grant::Once);
    gui.answer("loaded");
    CHECK(perms.use(peer, "loaded"));
    CHECK(gui.queue.size() == 0);
}
