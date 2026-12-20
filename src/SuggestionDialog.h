#pragma once

#include <functional>
#include <string>
#include <vector>

#include <wx/wx.h>

#include "ControlSuggestions.h"

class wxCheckListBox;

// Shows rules a control-socket client suggests for an AppArmor profile: who
// suggests them (what the kernel reported), the profile and its file, the
// program's own reason (labelled as such), and the rules, each with a checkbox
// (all checked) and editable. "Add selected rules" writes the checked rules
// into the profile with one crash-safe write and reapplies it if asked, like
// Allow in the Denials view; "Dismiss" (the default button; closing does the
// same) drops them. Modeless and without a time limit: the user may be away.
class SuggestionDialog : public wxDialog {
public:
    // Called once with the user's answer: Accepted, Dismissed or Failed.
    using Finish = std::function<void(const control::Suggestions::State&)>;
    // Called after rules were written, so the views can re-read the profiles.
    using Edited = std::function<void()>;

    SuggestionDialog(wxWindow* parent, const control::Suggestions::Pending& suggestion,
                     Finish finish, Edited edited);

    // One line describing the suggestion, for notifications.
    static wxString describe(const control::Suggestions::Pending& suggestion);

private:
    void onAdd(wxCommandEvent&);
    void onEdit(wxCommandEvent&);
    void updateButtons();
    // Report the answer (once).
    void answer(const control::Suggestions::State& state);

    control::Suggestions::Pending m_suggestion;
    std::vector<std::string> m_rules; // as shown, after the user's edits
    Finish m_finish;
    Edited m_edited;
    wxCheckListBox* m_list = nullptr;
    wxButton* m_edit = nullptr;
    wxButton* m_add = nullptr;
    wxCheckBox* m_reapply = nullptr;
    bool m_done = false;
};
