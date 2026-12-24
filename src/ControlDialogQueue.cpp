#include "ControlDialogQueue.h"

#include <utility>

namespace control {

DialogQueue::DialogQueue(std::function<void()> schedule, std::function<void(bool)> setVisible)
    : m_schedule(std::move(schedule)), m_setVisible(std::move(setVisible)) {}

DialogQueue::Id DialogQueue::add(Open open) {
    if (m_closed)
        return 0;
    const Id id = m_nextId++;
    m_requests.push_back({id, std::move(open), State::Waiting});
    m_schedule();
    return id;
}

void DialogQueue::remove(Id id) {
    if (std::erase_if(m_requests, [&](const Request& r) { return r.id == id; }) > 0)
        m_schedule();
}

void DialogQueue::modalBegins(bool ofDialog) {
    ++m_modals;
    if (ofDialog || m_requests.empty() || m_requests.front().state != State::Shown)
        return;
    m_requests.front().state = State::Hidden;
    m_setVisible(false);
}

void DialogQueue::modalEnds() {
    if (m_modals == 0)
        return;
    if (--m_modals == 0)
        m_schedule();
}

void DialogQueue::update() {
    if (m_modals > 0 || m_requests.empty())
        return;
    Request& first = m_requests.front();
    const State was = std::exchange(first.state, State::Shown);
    if (was == State::Waiting) {
        // A copy: the call may change the queue.
        const Open open = first.open;
        open(first.id);
    } else if (was == State::Hidden) {
        m_setVisible(true);
    }
}

void DialogQueue::close() {
    m_closed = true;
    m_requests.clear();
}

} // namespace control
