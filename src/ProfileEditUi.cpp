#include "ProfileEditUi.h"

#include <sstream>

wxString nonLiveDirWarning(const std::string& dir) {
    if (apparmor::isLivePolicyDir(dir))
        return {};
    return "NOTE: " + wxString::FromUTF8(dir) +
           " is not the live policy directory (/etc/apparmor.d). This edit will "
           "NOT affect the running kernel until the file is copied there and "
           "reloaded.\n\n";
}

bool ruleHasQualifier(const std::string& rule, std::string_view which) {
    std::istringstream words(rule);
    std::string w;
    while (words >> w) {
        if (w == which)
            return true;
        if (w != "audit" && w != "deny" && w != "allow" && w != "owner")
            return false;
    }
    return false;
}

wxCheckBox* makeReapplyCheckBox(wxWindow* parent) {
    // Reapply the edited profile into the kernel after writing. Only possible
    // as root (apparmor_parser needs privilege), so disable it otherwise.
    const bool root = apparmor::canReloadProfiles();
    auto* chk = new wxCheckBox(parent, wxID_ANY,
                               root ? "Reapply profile (apparmor_parser -r)"
                                    : "Reapply profile (needs root)");
    chk->SetValue(root);
    chk->Enable(root);
    chk->SetToolTip(root ? "After writing the rule, reload the profile into the kernel so "
                           "the change takes effect immediately."
                         : "Run the tool as root to reapply profiles into the kernel.");
    return chk;
}

EditOutcome reapplyAfterEdit(const apparmor::EditResult& r, const wxString& file,
                             bool reapply, bool morePermissive) {
    EditOutcome out;
    out.text = wxString::FromUTF8(r.message);
    if (reapply) {
        // Also when the file was unchanged: reloading is harmless, and loads
        // the rule if the file was edited but never reloaded.
        const apparmor::ReloadResult rr = apparmor::reloadProfile(file.ToStdString());
        out.text += "\n\n" + wxString::FromUTF8(rr.message);
        out.reloaded = rr.ok;
        out.reloadFailed = !rr.ok; // the change was written, but reload failed
    } else if (r.unchanged) {
        out.text += "\n\nIf the profile was not reloaded since the rule was "
                    "added, reload it (apparmor_parser -r).";
    } else {
        out.text += "\n\nReload AppArmor (apparmor_parser -r) to apply it.";
    }
    if (morePermissive) {
        out.text += "\n\nA reloaded profile applies to running programs at once. "
                    "Restart the program only if it gave up after the denial, or "
                    "if it is still denied being read or traced (ptrace readby, "
                    "tracedby): for that the kernel uses the version of the "
                    "profile that the process holds, which can be older.";
    }
    return out;
}

RuleEditDialog::RuleEditDialog(wxWindow* parent, const wxString& prompt,
                               const wxString& rule, bool showOwner, bool ownerInitial,
                               const wxString& title)
    : wxDialog(parent, wxID_ANY, title, wxDefaultPosition, wxSize(720, -1)) {
    auto* sizer = new wxBoxSizer(wxVERTICAL);
    // Literal text: names and paths may contain '&'.
    auto* text = new wxStaticText(this, wxID_ANY, wxControl::EscapeMnemonics(prompt));
    text->Wrap(FromDIP(900));
    sizer->Add(text, 0, wxALL | wxEXPAND, 12);

    m_text = new wxTextCtrl(this, wxID_ANY, rule);
    sizer->Add(m_text, 0, wxLEFT | wxRIGHT | wxEXPAND, 12);

    if (showOwner) {
        m_owner = new wxCheckBox(
            this, wxID_ANY,
            "Owner only - match only when the file is owned by the user "
            "running the program (otherwise it applies to any user)");
        m_owner->SetValue(ownerInitial);
        m_owner->Bind(wxEVT_CHECKBOX, &RuleEditDialog::onOwnerToggled, this);
        sizer->Add(m_owner, 0, wxALL, 12);
    }

    if (auto* btns = CreateButtonSizer(wxOK | wxCANCEL))
        sizer->Add(btns, 0, wxALL | wxEXPAND, 12);

    SetSizerAndFit(sizer);
    CentreOnParent();
    m_text->SetInsertionPointEnd();
    m_text->SetFocus();
}

void RuleEditDialog::onOwnerToggled(wxCommandEvent&) {
    m_text->ChangeValue(wxString::FromUTF8(apparmor::setOwnerQualifier(
        m_text->GetValue().ToStdString(), m_owner->GetValue())));
}
