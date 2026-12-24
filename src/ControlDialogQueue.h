#pragma once

// Decides when the dialogs for control-socket requests (permission requests,
// rule suggestions) are on the screen. They are modeless and can arrive at any
// time, also while a modal window (a message box, a rule editor, a file
// dialog) is open. A modal window takes the input of all windows that are not
// its own children, so a dialog opened then would look alive, and lie on top,
// but take no click or key until the modal window under it is closed.
//
// So: one dialog at a time, in the order the requests came, and none while a
// modal window is open. A dialog that is already open when a modal window of
// another part of the program opens is hidden until that is closed. (Modal
// windows of the dialog itself leave it where it is.)
//
// No wxWidgets here, so that it can be tested; App.cpp connects the two. Not
// thread-safe: for the GUI thread only.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>

namespace control {

class DialogQueue {
public:
    using Id = std::uint64_t;
    // Creates the request's dialog and shows it.
    using Open = std::function<void(Id)>;

    // `schedule` asks for a call of update() soon, from the event loop (not
    // from inside the call): it may run while a modal window is open.
    // `setVisible` hides the open dialog (false) or shows it again (true).
    DialogQueue(std::function<void()> schedule, std::function<void(bool)> setVisible);

    // A request arrived: `open` is called when it is its turn. 0 when the
    // queue is closed; the request is then never shown.
    Id add(Open open);

    // The request was answered (or need not be any more), whether its dialog
    // was opened or not. The dialog itself may go away later, for example
    // after a message box with the result.
    void remove(Id id);

    // A modal window opens / was closed. They can be nested. `ofDialog`: it
    // belongs to the open dialog.
    void modalBegins(bool ofDialog);
    void modalEnds();

    // Show what is due, if anything.
    void update();

    // The program ends: forget everything and show nothing more.
    void close();

    // Requests that are not answered yet, the one on the screen included.
    std::size_t size() const { return m_requests.size(); }

private:
    enum class State { Waiting, Shown, Hidden };
    struct Request {
        Id id = 0;
        Open open;
        State state = State::Waiting; // others than the first are Waiting
    };

    std::function<void()> m_schedule;
    std::function<void(bool)> m_setVisible;
    std::deque<Request> m_requests; // in the order they came
    std::size_t m_modals = 0;       // modal windows open now
    Id m_nextId = 1;
    bool m_closed = false;
};

} // namespace control
