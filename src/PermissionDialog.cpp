#include "PermissionDialog.h"

#include <pwd.h>
#include <unistd.h>

#include <string>
#include <vector>

namespace {

wxString userName(std::uint32_t uid) {
    std::vector<char> buf(4096);
    passwd pw{};
    passwd* found = nullptr;
    if (::getpwuid_r(uid, &pw, buf.data(), buf.size(), &found) == 0 && found)
        return wxString::FromUTF8(found->pw_name);
    return "unknown user";
}

} // namespace

wxString PermissionDialog::describeCaller(const control::Peer& peer) {
    const wxString label = peer.label.empty() ? wxString("no AppArmor label")
                                              : "AppArmor " + wxString::FromUTF8(peer.label);
    return wxString::Format("uid %u (%s), pid %d, %s", peer.uid, userName(peer.uid), peer.pid,
                            label);
}

wxString PermissionDialog::describePermission(const std::string& what) {
    if (what == "profiles")
        return "see which AppArmor profiles have messages in the audit log you have loaded "
               "(profile names and message counts)";
    if (what == "loaded")
        return "see which AppArmor profiles are loaded in the kernel, with their modes "
               "(enforce, complain, ...)";
    // The profile name is one a profile file defines (the server checks).
    if (what.starts_with("profile:"))
        return "read the AppArmor profile \"" + wxString::FromUTF8(what.substr(8)) +
               "\" (the whole file that defines it, under /etc/apparmor.d)";
    // The profile name is one from the loaded log (the server checks that).
    if (what.starts_with("logs:"))
        return "read the raw audit log messages of the AppArmor profile \"" +
               wxString::FromUTF8(what.substr(5)) +
               "\" in the log you have loaded (every record of those events, "
               "including paths, process names and command lines)";
    return wxString::FromUTF8(what);
}

PermissionDialog::PermissionDialog(wxWindow* parent,
                                   const control::Permissions::Pending& request, Decide decide)
    : wxDialog(parent, wxID_ANY, "Permission request", wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxSTAY_ON_TOP),
      m_decide(std::move(decide)) {
    auto* top = new wxBoxSizer(wxVERTICAL);
    auto* heading = new wxStaticText(this, wxID_ANY, "A program asks for permission");
    heading->SetFont(heading->GetFont().Bold().Larger());
    top->Add(heading, 0, wxALL, 12);

    auto* who = new wxStaticText(this, wxID_ANY, describeCaller(request.peer));
    top->Add(who, 0, wxLEFT | wxRIGHT, 12);
    auto* what = new wxStaticText(this, wxID_ANY,
                                  "wants to " + describePermission(request.what) + ".");
    what->Wrap(FromDIP(460));
    top->Add(what, 0, wxALL, 12);
    auto* note = new wxStaticText(
        this, wxID_ANY,
        "The permission applies to this user running under this AppArmor label only. "
        "Closing this window denies it.");
    note->Wrap(FromDIP(460));
    note->SetForegroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
    top->Add(note, 0, wxLEFT | wxRIGHT | wxBOTTOM, 12);

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* deny = new wxButton(this, wxID_ANY, "Deny");
    auto* once = new wxButton(this, wxID_ANY, "Allow once");
    auto* session = new wxButton(this, wxID_ANY, "Allow until linuxauditmgr exits");
    buttons->Add(deny, 0, wxRIGHT, 8);
    buttons->AddStretchSpacer();
    buttons->Add(once, 0, wxRIGHT, 8);
    buttons->Add(session, 0);
    top->Add(buttons, 0, wxEXPAND | wxALL, 12);
    deny->SetDefault(); // Enter must not grant anything
    deny->SetFocus();

    deny->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { finish(std::nullopt); });
    once->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { finish(control::Grant::Once); });
    session->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { finish(control::Grant::Session); });
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { finish(std::nullopt); });

    SetSizerAndFit(top);
    CentreOnParent();
}

void PermissionDialog::finish(std::optional<control::Grant> grant) {
    if (m_done)
        return;
    m_done = true;
    if (m_decide)
        m_decide(grant);
    Destroy();
}
