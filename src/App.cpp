#include <wx/wx.h>
#include <wx/filename.h>

#include <cstdio>
#include <optional>
#include <string>

#include "ControlServer.h"
#include "ControlWorker.h"
#include "MainFrame.h"

namespace {
// Set up in main() before wxWidgets starts (the worker must be forked while
// the process is still single-threaded); served once the app runs.
std::optional<control::ControlHandle> g_control;
} // namespace

// Entry point. Picks a sensible default log path: the system audit log if it
// is readable, otherwise a sample audit.log in the working directory.
class AuditMgrApp : public wxApp {
public:
    bool OnInit() override {
        wxString path = "/var/log/audit/audit.log";
        if (!wxFileName::IsFileReadable(path)) {
            if (wxFileName::IsFileReadable("audit.log"))
                path = wxFileName("audit.log").GetAbsolutePath();
        }

        auto* frame = new MainFrame(path);
        frame->Show(true);
        if (g_control) {
            m_control.start(std::move(*g_control), control::defaultHandler);
            g_control.reset();
        }
        return true;
    }

    int OnExit() override {
        m_control.stop();
        return wxApp::OnExit();
    }

private:
    control::ControlServer m_control;
};

wxIMPLEMENT_APP_NO_MAIN(AuditMgrApp);

int main(int argc, char** argv) {
    // As root, open the control socket (see ControlWorker.h) first thing.
    std::string note;
    g_control = control::startControl(note);
    if (!note.empty())
        std::fprintf(stderr, "linuxauditmgr: %s\n", note.c_str());
    const int rc = wxEntry(argc, argv);
    // If the app never got as far as serving it, close it down here.
    if (g_control) {
        control::ControlServer cleanup;
        cleanup.start(std::move(*g_control), nullptr);
        cleanup.stop();
    }
    return rc;
}
