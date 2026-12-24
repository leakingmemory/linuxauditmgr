#include <wx/wx.h>
#include <wx/filename.h>
#include <wx/modalhook.h>
#include <wx/weakref.h>
#if wxUSE_NOTIFICATION_MESSAGE
#include <wx/notifmsg.h>
#endif

#include <cstdio>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "ControlDialogQueue.h"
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

// Reports every modal window of the program (dialogs, message boxes, file
// dialogs) when it opens and when it is closed.
class ModalWatch : public wxModalDialogHook {
public:
    using Begins = std::function<void(const wxDialog*)>;
    ModalWatch(Begins begins, std::function<void()> ends)
        : m_begins(std::move(begins)), m_ends(std::move(ends)) {}

protected:
    int Enter(wxDialog* dialog) override {
        m_begins(dialog);
        return wxID_NONE; // show it as usual
    }
    void Exit(wxDialog*) override { m_ends(); }

private:
    Begins m_begins;
    std::function<void()> m_ends;
};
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
            m_modalWatch.Register();
            // Closing the window ends the program: requests that wait are not
            // answered, and no dialog opens any more.
            frame->Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent& e) {
                m_dialogs.close();
                m_frame = nullptr;
                e.Skip();
            });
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
    // attention request, since the user may be away from the window. The
    // dialog may have to wait for its turn (see DialogQueue); the other two
    // come at once.
    void askPermission(const control::Permissions::Pending& p) {
        if (!m_permissions || !m_frame)
            return;
        m_dialogs.add([this, p](control::DialogQueue::Id request) {
            showDialog(new PermissionDialog(
                m_frame, p, [this, request, id = p.id](std::optional<control::Grant> grant) {
                    if (m_permissions)
                        m_permissions->decide(id, grant);
                    m_dialogs.remove(request);
                }));
        });
        notify("linuxauditmgr: permission request",
               PermissionDialog::describeCaller(p.peer) + " wants to " +
                   PermissionDialog::describePermission(p.what) + ".");
    }

    // The same for a rule suggestion: the user adds some or all of the rules
    // to the profile, or dismisses them.
    void showSuggestion(const control::Suggestions::Pending& s) {
        if (!m_suggestions || !m_frame)
            return;
        m_dialogs.add([this, s](control::DialogQueue::Id request) {
            showDialog(new SuggestionDialog(
                m_frame, s,
                [this, request, id = s.id](const control::Suggestions::State& answer) {
                    if (m_suggestions)
                        m_suggestions->finish(id, answer);
                    m_dialogs.remove(request);
                },
                [this] {
                    if (m_frame)
                        m_frame->profilesChanged();
                }));
        });
        notify("linuxauditmgr: rule suggestion", SuggestionDialog::describe(s));
    }

    void showDialog(wxDialog* dialog) {
        m_dialog = dialog;
        dialog->Show();
        dialog->Raise();
    }

    void notify(const wxString& title, const wxString& text) {
        m_frame->RequestUserAttention(wxUSER_ATTENTION_ERROR);
#if wxUSE_NOTIFICATION_MESSAGE
        wxNotificationMessage note(title, text, m_frame);
        note.Show(wxNotificationMessage::Timeout_Never);
#endif
    }

    // Is `window` the dialog for the current request, or does it belong to it?
    bool ofDialog(const wxWindow* window) const {
        for (; window && m_dialog; window = window->GetParent())
            if (window == m_dialog.get())
                return true;
        return false;
    }

    MainFrame* m_frame = nullptr; // null once it is being closed
    // The dialog for the request on the screen (or the last one).
    wxWeakRef<wxDialog> m_dialog;
    control::DialogQueue m_dialogs{
        [this] { CallAfter([this] { m_dialogs.update(); }); },
        [this](bool visible) {
            if (!m_dialog)
                return;
            m_dialog->Show(visible);
            if (visible)
                m_dialog->Raise();
        }};
    ModalWatch m_modalWatch{[this](const wxDialog* d) { m_dialogs.modalBegins(ofDialog(d)); },
                            [this] { m_dialogs.modalEnds(); }};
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
