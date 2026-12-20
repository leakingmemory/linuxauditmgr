#pragma once

// Pieces the GUI's profile edits share: the Denials/Allows views (Allow,
// Deny, Reverse, Edit rule) and the rule-suggestion dialog.

#include <string>
#include <string_view>

#include <wx/wx.h>

#include "AppArmorEditor.h"

// A heads-up for confirmation prompts when `dir` is not the live kernel
// policy directory (/etc/apparmor.d). Empty when it is live.
wxString nonLiveDirWarning(const std::string& dir);

// True if one of the qualifiers in front of `rule` ("audit deny owner ...")
// is `which`.
bool ruleHasQualifier(const std::string& rule, std::string_view which);

// The "Reapply profile (apparmor_parser -r)" checkbox: checked and enabled
// when running as root (apparmor_parser needs it), disabled otherwise.
wxCheckBox* makeReapplyCheckBox(wxWindow* parent);

// After a profile file was edited successfully: reapply it into the kernel
// when `reapply` is set, and describe what happened for a message box.
struct EditOutcome {
    wxString text;             // the edit's message plus the reload's
    bool reloaded = false;     // apparmor_parser -r succeeded
    bool reloadFailed = false; // apparmor_parser -r failed (the file was written)
};
// morePermissive: the edit grants access. Such a change is not picked up by
// an already-running process that has no_new_privs set, so the text then
// suggests restarting it.
EditOutcome reapplyAfterEdit(const apparmor::EditResult& r, const wxString& file,
                             bool reapply, bool morePermissive);

// Confirmation dialog for adding or editing a rule: an editable rule field
// plus, for file rules, an "Owner only" checkbox that flips the `owner`
// qualifier in place so the user can choose between matching only their own
// files and any user's.
class RuleEditDialog : public wxDialog {
public:
    RuleEditDialog(wxWindow* parent, const wxString& prompt, const wxString& rule,
                   bool showOwner, bool ownerInitial,
                   const wxString& title = "Confirm AppArmor edit");

    wxString rule() const { return m_text->GetValue(); }

private:
    void onOwnerToggled(wxCommandEvent&);

    wxTextCtrl* m_text = nullptr;
    wxCheckBox* m_owner = nullptr;
};
