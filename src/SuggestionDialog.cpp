#include "SuggestionDialog.h"

#include <algorithm>
#include <filesystem>
#include <sstream>

#include <wx/checklst.h>
#include <wx/msgdlg.h>
#include <wx/statbox.h>

#include "AppArmorEditor.h"
#include "PermissionDialog.h"
#include "ProfileEditUi.h"

namespace {

// The qualifiers in front of a rule ("audit deny owner ...").
bool hasQualifier(const std::string& rule, std::string_view which) {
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

// Caller-supplied text shown literally ('&' is not a mnemonic).
wxStaticText* literalText(wxWindow* parent, const wxString& text) {
    return new wxStaticText(parent, wxID_ANY, wxControl::EscapeMnemonics(text));
}

} // namespace

wxString SuggestionDialog::describe(const control::Suggestions::Pending& s) {
    return PermissionDialog::describeCaller(s.peer) +
           wxString::Format(" suggests %zu AppArmor rule%s for the profile \"", s.rules.size(),
                            s.rules.size() == 1 ? "" : "s") +
           wxString::FromUTF8(s.profile) + "\".";
}

SuggestionDialog::SuggestionDialog(wxWindow* parent,
                                   const control::Suggestions::Pending& suggestion,
                                   Finish finish, Edited edited)
    : wxDialog(parent, wxID_ANY, "Rule suggestion", wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxSTAY_ON_TOP),
      m_suggestion(suggestion), m_rules(suggestion.rules), m_finish(std::move(finish)),
      m_edited(std::move(edited)) {
    const int wrap = FromDIP(600);
    auto* top = new wxBoxSizer(wxVERTICAL);
    auto* heading = new wxStaticText(this, wxID_ANY, "A program suggests AppArmor rules");
    heading->SetFont(heading->GetFont().Bold().Larger());
    top->Add(heading, 0, wxALL, 12);

    top->Add(literalText(this, PermissionDialog::describeCaller(m_suggestion.peer)), 0,
             wxLEFT | wxRIGHT, 12);
    auto* what = literalText(this, "suggests adding these rules to the AppArmor profile \"" +
                                       wxString::FromUTF8(m_suggestion.profile) + "\".");
    what->Wrap(wrap);
    top->Add(what, 0, wxLEFT | wxRIGHT | wxTOP, 12);
    auto* file = literalText(this, "File: " + wxString::FromUTF8(m_suggestion.file));
    top->Add(file, 0, wxLEFT | wxRIGHT | wxTOP, 12);
    const std::string dir = std::filesystem::path(m_suggestion.file).parent_path().string();
    if (const wxString warn = nonLiveDirWarning(dir); !warn.empty()) {
        auto* note = literalText(this, warn.Strip(wxString::both));
        note->Wrap(wrap);
        top->Add(note, 0, wxLEFT | wxRIGHT | wxTOP, 12);
    }

    // The program's own words, set apart from what linuxauditmgr says.
    if (!m_suggestion.reason.empty()) {
        auto* box = new wxStaticBoxSizer(
            wxVERTICAL, this, "The program says (its own words, not checked by linuxauditmgr):");
        auto* reason = literalText(box->GetStaticBox(), wxString::FromUTF8(m_suggestion.reason));
        reason->SetFont(reason->GetFont().Italic());
        reason->Wrap(wrap - FromDIP(24));
        box->Add(reason, 0, wxALL | wxEXPAND, 8);
        top->Add(box, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    }

    top->Add(new wxStaticText(this, wxID_ANY,
                              "Rules (uncheck the ones you do not want; double-click a rule "
                              "or use Edit to change it):"),
             0, wxLEFT | wxRIGHT | wxTOP, 12);
    wxArrayString items;
    for (const auto& r : m_rules)
        items.Add(wxString::FromUTF8(r));
    m_list = new wxCheckListBox(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(640, 200)),
                                items, wxLB_SINGLE | wxLB_HSCROLL | wxLB_NEEDED_SB);
    m_list->SetFont(wxFont(wxFontInfo(10).Family(wxFONTFAMILY_TELETYPE)));
    for (unsigned i = 0; i < m_list->GetCount(); ++i)
        m_list->Check(i, true);
    top->Add(m_list, 1, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);

    auto* row = new wxBoxSizer(wxHORIZONTAL);
    m_edit = new wxButton(this, wxID_ANY, "Edit...");
    row->Add(m_edit, 0, wxRIGHT, 8);
    row->AddStretchSpacer();
    m_reapply = makeReapplyCheckBox(this);
    row->Add(m_reapply, 0, wxALIGN_CENTER_VERTICAL);
    top->Add(row, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);

    auto* note = new wxStaticText(
        this, wxID_ANY,
        "Adding writes the checked rules into the file in one crash-safe step, as Allow "
        "does in the Denials view; the program learns how many were added. Closing this "
        "window dismisses the suggestion.");
    note->Wrap(wrap);
    note->SetForegroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
    top->Add(note, 0, wxALL, 12);

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* dismiss = new wxButton(this, wxID_ANY, "Dismiss");
    m_add = new wxButton(this, wxID_ANY, "Add selected rules");
    buttons->Add(dismiss, 0, wxRIGHT, 8);
    buttons->AddStretchSpacer();
    buttons->Add(m_add, 0);
    top->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    dismiss->SetDefault(); // Enter must not change any profile
    dismiss->SetFocus();

    const auto dismissed = [this] {
        control::Suggestions::State s;
        s.status = control::Suggestions::Status::Dismissed;
        answer(s);
        Destroy();
    };
    dismiss->Bind(wxEVT_BUTTON, [dismissed](wxCommandEvent&) { dismissed(); });
    Bind(wxEVT_CLOSE_WINDOW, [dismissed](wxCloseEvent&) { dismissed(); });
    m_add->Bind(wxEVT_BUTTON, &SuggestionDialog::onAdd, this);
    m_edit->Bind(wxEVT_BUTTON, &SuggestionDialog::onEdit, this);
    m_list->Bind(wxEVT_LISTBOX_DCLICK, &SuggestionDialog::onEdit, this);
    m_list->Bind(wxEVT_LISTBOX, [this](wxCommandEvent&) { updateButtons(); });
    m_list->Bind(wxEVT_CHECKLISTBOX, [this](wxCommandEvent&) { updateButtons(); });

    SetSizerAndFit(top);
    CentreOnParent();
    updateButtons();
}

void SuggestionDialog::updateButtons() {
    bool any = false;
    for (unsigned i = 0; i < m_list->GetCount(); ++i)
        any = any || m_list->IsChecked(i);
    m_add->Enable(any);
    m_edit->Enable(m_list->GetSelection() != wxNOT_FOUND);
}

void SuggestionDialog::onEdit(wxCommandEvent&) {
    const int i = m_list->GetSelection();
    if (i == wxNOT_FOUND || static_cast<std::size_t>(i) >= m_rules.size())
        return;
    std::string text = m_rules[i];
    wxString prompt = "Edit the suggested rule (e.g. narrow or widen a path with * or ** "
                      "globs). It must stay one rule of the kinds a program may suggest.\n\n";
    prompt += "Profile: " + wxString::FromUTF8(m_suggestion.profile) + "\n";
    prompt += "File:    " + wxString::FromUTF8(m_suggestion.file);
    // Ask again until the edit passes the same checks as the program's rules,
    // so the user's text is not lost to a typo.
    for (;;) {
        RuleEditDialog dlg(this, prompt, wxString::FromUTF8(text),
                           apparmor::ruleSupportsOwner(text), hasQualifier(text, "owner"),
                           "Edit suggested rule");
        if (dlg.ShowModal() != wxID_OK)
            return;
        std::string edited = dlg.rule().ToStdString(wxConvUTF8);
        std::replace(edited.begin(), edited.end(), '\t', ' ');
        edited = apparmor::normalizeRule(edited);
        const auto error = edited.empty() ? std::optional<std::string>("the rule is empty")
                                          : apparmor::checkSuggestedRule(edited);
        if (!error) {
            text = edited;
            break;
        }
        wxMessageBox("This rule cannot be added: " + wxString::FromUTF8(*error) + ".",
                     "Edit suggested rule", wxOK | wxICON_WARNING, this);
        text = edited.empty() ? m_rules[i] : edited;
    }
    const bool checked = m_list->IsChecked(i);
    m_rules[i] = text;
    m_list->SetString(i, wxString::FromUTF8(text));
    m_list->Check(i, checked);
    updateButtons();
}

void SuggestionDialog::onAdd(wxCommandEvent&) {
    using control::Suggestions;
    std::vector<std::string> chosen;
    bool grants = false;
    for (unsigned i = 0; i < m_list->GetCount() && i < m_rules.size(); ++i) {
        if (!m_list->IsChecked(i))
            continue;
        // The same checks the program's rules passed; edits were checked too,
        // but the rules go into a root-owned profile, so check once more.
        if (const auto error = apparmor::checkSuggestedRule(m_rules[i])) {
            wxMessageBox(wxString::Format("Rule %u cannot be added: ", i + 1) +
                             wxString::FromUTF8(*error) + ".\n\n    " +
                             wxString::FromUTF8(m_rules[i]),
                         "Rule suggestion", wxOK | wxICON_WARNING, this);
            return;
        }
        chosen.push_back(m_rules[i]);
        grants = grants || !hasQualifier(m_rules[i], "deny");
    }
    if (chosen.empty())
        return;

    const wxString file = wxString::FromUTF8(m_suggestion.file);
    const apparmor::EditResult r =
        apparmor::addRulesToProfile(m_suggestion.file, m_suggestion.profile, chosen);
    if (!r.ok) {
        Suggestions::State s;
        s.status = Suggestions::Status::Failed;
        s.error = r.message;
        answer(s);
        Hide();
        wxMessageBox(wxString::FromUTF8(r.message), "AppArmor edit failed",
                     wxOK | wxICON_ERROR, GetParent());
        Destroy();
        return;
    }

    const EditOutcome outcome = reapplyAfterEdit(
        r, file, m_reapply->IsEnabled() && m_reapply->IsChecked(), grants);
    Suggestions::State s;
    s.status = Suggestions::Status::Accepted;
    s.added = r.added; // a rule already in the profile is not added again
    s.reload = outcome.reloaded       ? Suggestions::Reload::Done
               : outcome.reloadFailed ? Suggestions::Reload::Failed
                                      : Suggestions::Reload::NotAsked;
    // Tell the program first: the message box below waits for the user.
    answer(s);
    if (m_edited)
        m_edited();
    Hide();
    wxMessageBox(outcome.text, "AppArmor edit",
                 wxOK | (outcome.reloadFailed ? wxICON_WARNING : wxICON_INFORMATION),
                 GetParent());
    Destroy();
}

void SuggestionDialog::answer(const control::Suggestions::State& state) {
    if (m_done)
        return;
    m_done = true;
    if (m_finish)
        m_finish(state);
}
