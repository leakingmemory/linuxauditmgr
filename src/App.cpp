#include <wx/wx.h>
#include <wx/filename.h>
#if wxUSE_NOTIFICATION_MESSAGE
#include <wx/notifmsg.h>
#endif

#include <cstdio>
#include <memory>
#include <optional>
#include <string>

#include "ControlPermissions.h"
#include "ControlServer.h"
#include "ControlSuggestions.h"
#include "ControlWorker.h"
#include "MainFrame.h"
#include "PermissionDialog.h"
#include "ProfileIndex.h"
#include "SuggestionDialog.h"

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
        m_frame = frame;
        frame->Show(true);
        if (g_control) {
            frame->setProfileIndex(&m_profiles);
            // New permission requests arrive on the control server's thread;
            // show them on the GUI thread.
            m_permissions = std::make_unique<control::Permissions>(
                [this](const control::Permissions::Pending& p) {
                    CallAfter([this, p] { askPermission(p); });
                });
            // Rule suggestions likewise.
            m_suggestions = std::make_unique<control::Suggestions>(
                [this](const control::Suggestions::Pending& s) {
                    CallAfter([this, s] { showSuggestion(s); });
                });
            m_control.start(std::move(*g_control),
                            control::makeHandler(*m_permissions, m_profiles, {}, {},
                                                 m_suggestions.get()));
            g_control.reset();
        }
        return true;
    }

    int OnExit() override {
        m_control.stop();
        return wxApp::OnExit();
    }

private:
    // A dialog without a time limit, plus a desktop notification and an
    // attention request, since the user may be away from the window.
    void askPermission(const control::Permissions::Pending& p) {
        if (!m_permissions)
            return;
        const std::uint64_t id = p.id;
        auto* dlg = new PermissionDialog(
            m_frame, p, [this, id](std::optional<control::Grant> grant) {
                if (m_permissions)
                    m_permissions->decide(id, grant);
            });
        dlg->Show();
        dlg->Raise();
        if (m_frame)
            m_frame->RequestUserAttention(wxUSER_ATTENTION_ERROR);
#if wxUSE_NOTIFICATION_MESSAGE
        wxNotificationMessage note(
            "linuxauditmgr: permission request",
            PermissionDialog::describeCaller(p.peer) + " wants to " +
                PermissionDialog::describePermission(p.what) + ".",
            m_frame);
        note.Show(wxNotificationMessage::Timeout_Never);
#endif
    }

    // The same for a rule suggestion: the user adds some or all of the rules
    // to the profile, or dismisses them.
    void showSuggestion(const control::Suggestions::Pending& s) {
        if (!m_suggestions)
            return;
        const std::uint32_t id = s.id;
        auto* dlg = new SuggestionDialog(
            m_frame, s,
            [this, id](const control::Suggestions::State& answer) {
                if (m_suggestions)
                    m_suggestions->finish(id, answer);
            },
            [this] {
                if (m_frame)
                    m_frame->profilesChanged();
            });
        dlg->Show();
        dlg->Raise();
        if (m_frame)
            m_frame->RequestUserAttention(wxUSER_ATTENTION_ERROR);
#if wxUSE_NOTIFICATION_MESSAGE
        wxNotificationMessage note("linuxauditmgr: rule suggestion",
                                   SuggestionDialog::describe(s), m_frame);
        note.Show(wxNotificationMessage::Timeout_Never);
#endif
    }

    MainFrame* m_frame = nullptr;
    apparmor::ProfileIndex m_profiles;
    std::unique_ptr<control::Permissions> m_permissions;
    std::unique_ptr<control::Suggestions> m_suggestions;
    // Last: stopped (and destroyed) before what its handler uses.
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
