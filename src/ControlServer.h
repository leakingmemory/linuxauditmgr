#pragma once

// The privileged side of the control socket: reads validated request records
// from the worker (see ControlWorker.h) on its own thread, answers them, and
// sends the replies back. It never sees what clients sent, only records the
// worker built from commands it parsed.

#include <functional>
#include <thread>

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
