#include "AppArmorEventsPanel.h"

#include <algorithm>
#include <cctype>
#include <ctime>

#include <wx/menu.h>
#include <wx/msgdlg.h>
#include <wx/splitter.h>
#include <wx/textdlg.h>

#include "AppArmorEditor.h"
#include "ProfileEditUi.h"

namespace {
enum {
    ID_DenSearch = wxID_HIGHEST + 200,
    ID_DenReload,
    ID_DenList,
    ID_DenAction,
    ID_DenAllow,
    ID_DenDeny,
    ID_DenReverse,
    ID_DenEditRule,
};

constexpr int kColProfile = 0;
constexpr int kColOp = 1;
constexpr int kColTarget = 2;
constexpr int kColDenied = 3;
constexpr int kColCount = 4;
constexpr int kColKind = 5;
constexpr int kColLast = 6;

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

wxString formatTime(double epoch) {
    if (epoch <= 0.0)
        return "";
    std::time_t secs = static_cast<std::time_t>(epoch);
    std::tm tm{};
    localtime_r(&secs, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return wxString::FromUTF8(buf);
}

} // namespace

class AppArmorEventsPanel::DenialList : public wxListCtrl {
public:
    DenialList(AppArmorEventsPanel* owner, wxWindow* parent)
        : wxListCtrl(parent, ID_DenList, wxDefaultPosition, wxDefaultSize,
                     wxLC_REPORT | wxLC_VIRTUAL | wxLC_SINGLE_SEL),
          m_owner(owner) {}

protected:
    wxString OnGetItemText(long item, long column) const override {
        return m_owner->OnGetItemText(item, column);
    }

private:
    AppArmorEventsPanel* m_owner;
};

wxBEGIN_EVENT_TABLE(AppArmorEventsPanel, wxPanel)
    EVT_BUTTON(ID_DenReload, AppArmorEventsPanel::onRefresh)
    EVT_BUTTON(ID_DenAction, AppArmorEventsPanel::onActionButton)
    EVT_MENU(ID_DenAllow, AppArmorEventsPanel::onAllow)
    EVT_MENU(ID_DenDeny, AppArmorEventsPanel::onDeny)
    EVT_MENU(ID_DenReverse, AppArmorEventsPanel::onReverse)
    EVT_MENU(ID_DenEditRule, AppArmorEventsPanel::onEditRule)
    EVT_TEXT(ID_DenSearch, AppArmorEventsPanel::onFilterChanged)
    EVT_LIST_ITEM_SELECTED(ID_DenList, AppArmorEventsPanel::onItemSelected)
    EVT_LIST_ITEM_RIGHT_CLICK(ID_DenList, AppArmorEventsPanel::onListRightClick)
wxEND_EVENT_TABLE()

AppArmorEventsPanel::AppArmorEventsPanel(wxWindow* parent, Mode mode,
                                         EventsProvider events,
                                         ProfilesProvider profiles,
                                         ReloadProfiles reload)
    : wxPanel(parent), m_mode(mode), m_events(std::move(events)),
      m_profiles(std::move(profiles)), m_reloadProfiles(std::move(reload)) {
    const bool allows = m_mode == Mode::Allows;
    auto* sizer = new wxBoxSizer(wxVERTICAL);

    // --- Row 1: explanation + actions ---
    auto* topRow = new wxBoxSizer(wxHORIZONTAL);
    m_summary = new wxStaticText(
        this, wxID_ANY,
        allows ? "AppArmor allowed accesses from the loaded audit log. Load a "
                 "log in the Audit Log tab, then Refresh."
               : "AppArmor denials from the loaded audit log. Load a log in the "
                 "Audit Log tab, then Refresh.");
    topRow->Add(m_summary, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, 8);
    m_reapplyChk = makeReapplyCheckBox(this);
    topRow->Add(m_reapplyChk, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 16);

    // Per-denial actions live in a dropdown menu (also available by
    // right-clicking a row), so they stay visible regardless of selection.
    m_actionBtn = new wxButton(this, ID_DenAction, "Actions...");
    topRow->Add(m_actionBtn, 0, wxRIGHT, 16);
    topRow->Add(new wxButton(this, ID_DenReload, "Refresh"), 0);
    sizer->Add(topRow, 0, wxEXPAND | wxALL, 8);

    // --- Row 2: filter ---
    auto* filterRow = new wxBoxSizer(wxHORIZONTAL);
    filterRow->Add(new wxStaticText(this, wxID_ANY, "Filter:"), 0,
                   wxALIGN_CENTER_VERTICAL | wxRIGHT, 4);
    m_searchCtrl = new wxTextCtrl(this, ID_DenSearch, "", wxDefaultPosition,
                                  wxDefaultSize, wxTE_PROCESS_ENTER);
    m_searchCtrl->SetHint("profile, operation, target, kind...");
    filterRow->Add(m_searchCtrl, 1, wxALIGN_CENTER_VERTICAL);
    sizer->Add(filterRow, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 8);

    // --- Splitter: denial list (top) + detail (bottom) ---
    auto* splitter = new wxSplitterWindow(this, wxID_ANY);
    splitter->SetMinimumPaneSize(120);

    m_list = new DenialList(this, splitter);
    m_list->AppendColumn("Profile", wxLIST_FORMAT_LEFT, 300);
    m_list->AppendColumn("Operation", wxLIST_FORMAT_LEFT, 90);
    m_list->AppendColumn(allows ? "Allowed target" : "Denied target",
                         wxLIST_FORMAT_LEFT, 300);
    m_list->AppendColumn("Mask", wxLIST_FORMAT_LEFT, 60);
    m_list->AppendColumn("Count", wxLIST_FORMAT_RIGHT, 70);
    // Wider for denials: "link subset check (target lacks mrix)".
    m_list->AppendColumn(allows ? "Kind" : "Kind of denial", wxLIST_FORMAT_LEFT,
                         allows ? 150 : 300);
    m_list->AppendColumn("Last seen", wxLIST_FORMAT_LEFT, 160);

    m_detail = new wxTextCtrl(splitter, wxID_ANY, "", wxDefaultPosition,
                              wxDefaultSize,
                              wxTE_MULTILINE | wxTE_READONLY | wxTE_DONTWRAP);
    m_detail->SetFont(wxFont(wxFontInfo(10).Family(wxFONTFAMILY_TELETYPE)));

    splitter->SplitHorizontally(m_list, m_detail, 320);
    sizer->Add(splitter, 1, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 8);

    SetSizer(sizer);
}

void AppArmorEventsPanel::refresh() {
    const bool allows = m_mode == Mode::Allows;

    std::vector<apparmor::Denial> events;
    if (m_events) {
        for (const auto& ev : m_events()) {
            auto e = allows ? apparmor::allowFromEvent(ev)
                            : apparmor::denialFromEvent(ev);
            if (e)
                events.push_back(std::move(*e));
        }
    }

    m_groups = apparmor::aggregateDenials(events);
    if (m_profiles) {
        if (allows)
            apparmor::correlateAllows(m_groups, m_profiles().profiles);
        else
            apparmor::correlate(m_groups, m_profiles().profiles);
    }
    m_selected = -1;

    // Count by correlation; the meaningful buckets differ per mode.
    std::size_t a = 0, b = 0, subset = 0, inFile = 0, unknown = 0;
    for (const auto& g : m_groups) {
        switch (g.correlation) {
        case apparmor::Correlation::ExplicitDeny:
        case apparmor::Correlation::AllowedByRule: ++a; break;
        case apparmor::Correlation::Implicit:
        case apparmor::Correlation::ComplainOnly:  ++b; break;
        case apparmor::Correlation::LinkSubset:    ++subset; break;
        case apparmor::Correlation::AllowedInFile: ++inFile; break;
        case apparmor::Correlation::Unknown:       ++unknown; break;
        }
    }

    if (m_groups.empty()) {
        m_summary->SetLabel(
            allows ? "No AppArmor allowed accesses in the loaded audit log. "
                     "Load a log in the Audit Log tab, then Refresh."
                   : "No AppArmor denials in the loaded audit log. Load a log "
                     "in the Audit Log tab, then Refresh.");
    } else if (allows) {
        m_summary->SetLabel(wxString::Format(
            "%zu distinct allowed accesses  -  %zu by a rule, %zu complain-mode "
            "only, %zu profile not loaded",
            m_groups.size(), a, b, unknown));
    } else {
        m_summary->SetLabel(wxString::Format(
            "%zu distinct denials  -  %zu explicit deny rule, %zu implicit, "
            "%zu link subset check, %zu allowed by rule in the file, "
            "%zu profile not loaded",
            m_groups.size(), a, b, subset, inFile, unknown));
    }
    m_summary->Wrap(GetClientSize().GetWidth() - 120);
    Layout();

    rebuildFilter();
    m_detail->SetValue(
        m_groups.empty()
            ? wxString()
            : wxString(allows ? "Select an allowed access to see details and "
                                "the matching rule (if any)."
                              : "Select a denial to see details and the "
                                "matching rule (if any)."));
}

bool AppArmorEventsPanel::matches(const apparmor::DenialGroup& g) const {
    const wxString raw = m_searchCtrl ? m_searchCtrl->GetValue() : wxString();
    if (raw.empty())
        return true;
    const std::string needle = toLower(raw.ToStdString());
    const apparmor::Denial& d = g.sample;
    return toLower(d.profile).find(needle) != std::string::npos ||
           toLower(d.operation).find(needle) != std::string::npos ||
           toLower(d.target).find(needle) != std::string::npos ||
           toLower(d.comm).find(needle) != std::string::npos ||
           toLower(apparmor::kindText(g)).find(needle) != std::string::npos;
}

void AppArmorEventsPanel::rebuildFilter() {
    m_filtered.clear();
    for (std::size_t i = 0; i < m_groups.size(); ++i)
        if (matches(m_groups[i]))
            m_filtered.push_back(i);
    m_list->SetItemCount(static_cast<long>(m_filtered.size()));
    m_list->Refresh();
}

void AppArmorEventsPanel::onRefresh(wxCommandEvent&) {
    refresh();
}

void AppArmorEventsPanel::onFilterChanged(wxCommandEvent&) {
    m_selected = -1;
    rebuildFilter();
}

void AppArmorEventsPanel::onItemSelected(wxListEvent& evt) {
    long row = evt.GetIndex();
    if (row < 0 || static_cast<std::size_t>(row) >= m_filtered.size())
        return;
    m_selected = static_cast<long>(m_filtered[row]);
    m_detail->SetValue(detailFor(m_groups[m_selected]));
}

const apparmor::DenialGroup* AppArmorEventsPanel::selection() const {
    if (m_selected < 0 || static_cast<std::size_t>(m_selected) >= m_groups.size())
        return nullptr;
    return &m_groups[m_selected];
}

bool AppArmorEventsPanel::selectionEditable(apparmor::Decision decision) const {
    // A rule can be written for an event of a loaded profile in a class we can
    // express: implicit denials and refused hard links (Denials mode) or
    // complain-only allows (Allows mode, where codifying the rule is what makes
    // it survive enforce mode). Also for a denial the profile file already
    // allows (AllowedInFile): the same rule is not added again, but the user
    // may want a different one, e.g. with a wider path.
    const apparmor::DenialGroup* g = selection();
    if (!g)
        return false;
    const bool haveDir = m_profiles && !m_profiles().directory.empty();
    const bool wanted =
        m_mode == Mode::Allows
            ? g->correlation == apparmor::Correlation::ComplainOnly
            : g->correlation == apparmor::Correlation::Implicit ||
                  g->correlation == apparmor::Correlation::LinkSubset ||
                  g->correlation == apparmor::Correlation::AllowedInFile;
    return wanted && !g->profileFile.empty() && haveDir &&
           apparmor::buildRule(*g, decision).has_value();
}

bool AppArmorEventsPanel::selectionReversible() const {
    // Reversing applies only to an explicit deny rule (Denials mode).
    if (m_mode != Mode::Denials)
        return false;
    if (m_selected < 0 || static_cast<std::size_t>(m_selected) >= m_groups.size())
        return false;
    const apparmor::DenialGroup& g = m_groups[m_selected];
    const bool haveDir = m_profiles && !m_profiles().directory.empty();
    return g.correlation == apparmor::Correlation::ExplicitDeny &&
           !g.matchedRule.empty() && !g.profileFile.empty() && haveDir;
}

bool AppArmorEventsPanel::selectionRuleEditable() const {
    // The matched rule can be edited in place (Denials mode): the allow rule
    // of a denial the profile file already allows, the one that covers a
    // refused hard link's target, or an explicit deny rule.
    if (m_mode != Mode::Denials)
        return false;
    if (m_selected < 0 || static_cast<std::size_t>(m_selected) >= m_groups.size())
        return false;
    const apparmor::DenialGroup& g = m_groups[m_selected];
    const bool haveDir = m_profiles && !m_profiles().directory.empty();
    return (g.correlation == apparmor::Correlation::AllowedInFile ||
            g.correlation == apparmor::Correlation::LinkSubset ||
            g.correlation == apparmor::Correlation::ExplicitDeny) &&
           !g.matchedRule.empty() && !g.profileFile.empty() && haveDir;
}

void AppArmorEventsPanel::popupActionMenu() {
    wxMenu menu;
    const apparmor::DenialGroup* g = selection();
    if (selectionEditable(apparmor::Decision::Allow))
        menu.Append(ID_DenAllow, g->linkSubset
                                     ? "Allow this link: give its target the "
                                       "missing permissions"
                                     : "Allow this access in the profile");
    if (selectionEditable(apparmor::Decision::Deny))
        menu.Append(ID_DenDeny, "Deny this access in the profile");
    if (selectionReversible())
        menu.Append(ID_DenReverse, "Reverse this deny rule to allow");
    if (selectionRuleEditable()) {
        if (menu.GetMenuItemCount() > 0)
            menu.AppendSeparator();
        menu.Append(ID_DenEditRule,
                    g->correlation == apparmor::Correlation::ExplicitDeny
                        ? "Edit this deny rule..."
                    : g->correlation == apparmor::Correlation::LinkSubset
                        ? "Edit the rule that covers the link's target..."
                        : "Edit the rule that allows this...");
    }
    if (menu.GetMenuItemCount() == 0) {
        wxMenuItem* hint = menu.Append(
            wxID_ANY, m_mode == Mode::Allows
                          ? "Select a complain-mode-only allow to make it a rule"
                          : "Select an implicit denial (to allow/deny) or an "
                            "explicit-deny one (to reverse)");
        hint->Enable(false);
    }
    PopupMenu(&menu);
}

void AppArmorEventsPanel::onActionButton(wxCommandEvent&) {
    popupActionMenu();
}

void AppArmorEventsPanel::onListRightClick(wxListEvent& evt) {
    long row = evt.GetIndex();
    if (row >= 0 && static_cast<std::size_t>(row) < m_filtered.size()) {
        m_selected = static_cast<long>(m_filtered[row]);
        m_detail->SetValue(detailFor(m_groups[m_selected]));
    }
    popupActionMenu();
}

void AppArmorEventsPanel::onAllow(wxCommandEvent&) {
    applyDecision(apparmor::Decision::Allow);
}

void AppArmorEventsPanel::onDeny(wxCommandEvent&) {
    applyDecision(apparmor::Decision::Deny);
}

void AppArmorEventsPanel::onReverse(wxCommandEvent&) {
    applyReverse();
}

void AppArmorEventsPanel::onEditRule(wxCommandEvent&) {
    applyEditRule();
}

// Shared tail for the edit operations: optionally reapply, report, reload.
bool AppArmorEventsPanel::finishEdit(const apparmor::EditResult& r,
                                      const wxString& file,
                                      bool morePermissive) {
    if (!r.ok) {
        wxMessageBox(wxString::FromUTF8(r.message), "AppArmor edit failed",
                     wxOK | wxICON_ERROR, this);
        return false;
    }

    const EditOutcome outcome = reapplyAfterEdit(
        r, file,
        m_reapplyChk && m_reapplyChk->IsEnabled() && m_reapplyChk->IsChecked(),
        morePermissive);
    wxMessageBox(outcome.text, "AppArmor edit",
                 wxOK | (outcome.reloadFailed ? wxICON_WARNING : wxICON_INFORMATION),
                 this);

    // Re-parse the profiles and recompute so the change is reflected.
    if (m_reloadProfiles)
        m_reloadProfiles();
    refresh();
    return true;
}

void AppArmorEventsPanel::applyReverse() {
    if (!selectionReversible())
        return;
    // Copy by value: a modal dialog and finishEdit() below can rebuild
    // m_groups, so we must not hold a reference into it across them.
    const apparmor::DenialGroup g = m_groups[m_selected];

    const wxString dir = wxString::FromUTF8(m_profiles().directory);
    const wxString file = dir + "/" + wxString::FromUTF8(g.profileFile);

    wxString msg = nonLiveDirWarning(m_profiles().directory);
    msg += "Reverse this deny rule into an allow rule?\n\n";
    msg += "    " + wxString::FromUTF8(g.matchedRule) + "\n\n";
    msg += "Profile: " + wxString::FromUTF8(g.sample.profile) + "\n";
    msg += "File:    " + file + "\n\n";
    msg += "The 'deny' qualifier is removed so the access is allowed (crash-"
           "safely via a temp file).";
    if (const std::string also = apparmor::reverseAlsoAllows(g); !also.empty())
        msg += "\n\nThis rule is not only for " +
               wxString::FromUTF8(g.sample.target) + ": reversing it also allows " +
               wxString::FromUTF8(also) +
               ". To allow only one, cancel, change the rule with \"Edit this deny "
               "rule...\", and use Allow after that.";

    wxMessageDialog confirm(this, msg, "Confirm AppArmor edit",
                            wxYES_NO | wxICON_QUESTION);
    confirm.SetYesNoLabels("&Reverse rule", "&Cancel");
    if (confirm.ShowModal() != wxID_YES)
        return;

    apparmor::EditResult r = apparmor::reverseDenyRule(
        file.ToStdString(), g.sample.profile, g.matchedRule);
    finishEdit(r, file, /*morePermissive=*/true);
}

void AppArmorEventsPanel::applyEditRule() {
    if (!selectionRuleEditable())
        return;
    // Copy by value: a modal dialog and finishEdit() below can rebuild
    // m_groups, so we must not hold a reference into it across them.
    const apparmor::DenialGroup g = m_groups[m_selected];

    const wxString dir = wxString::FromUTF8(m_profiles().directory);
    const wxString file = dir + "/" + wxString::FromUTF8(g.profileFile);
    const bool deny = g.correlation == apparmor::Correlation::ExplicitDeny;

    wxString prompt = nonLiveDirWarning(m_profiles().directory);
    const bool subset = g.correlation == apparmor::Correlation::LinkSubset;
    prompt += deny ? "Edit the deny rule that matches this denial; it is "
                     "replaced in place in the profile file:\n\n"
              : subset
                   ? "Edit the rule that covers the target of this hard link; it "
                     "is replaced in place in the profile file:\n\n"
                   : "Edit the rule that allows this access (e.g. widen a path "
                     "with * or ** globs); it is replaced in place in the "
                     "profile file:\n\n";
    prompt += "    " + wxString::FromUTF8(g.matchedRule) + ",\n\n";
    prompt += "Profile: " + wxString::FromUTF8(g.sample.profile) + "\n";
    prompt += "File:    " + file;
    if (!deny)
        prompt += "\n\n" + wxString::FromUTF8(apparmor::explainShort(g));

    // Ask again until the edit is one valid rule, so the text is not lost to
    // a typo. An empty rule cancels.
    std::string text = g.matchedRule + ",";
    std::string finalRule;
    for (;;) {
        RuleEditDialog dlg(this, prompt, wxString::FromUTF8(text),
                           apparmor::ruleSupportsOwner(text),
                           ruleHasQualifier(text, "owner"), "Edit AppArmor rule");
        if (dlg.ShowModal() != wxID_OK)
            return;
        const std::string edited = dlg.rule().ToStdString(wxConvUTF8);
        finalRule = apparmor::normalizeRule(edited);
        if (finalRule.empty())
            return;
        const auto error = apparmor::checkEditedRule(edited);
        if (!error)
            break;
        wxMessageBox("This rule cannot be written: " +
                         wxString::FromUTF8(*error) + ".",
                     "Edit AppArmor rule", wxOK | wxICON_WARNING, this);
        text = finalRule;
    }

    apparmor::EditResult r = apparmor::replaceRuleInProfile(
        file.ToStdString(), g.sample.profile, g.matchedRule, finalRule);
    if (r.ok && r.unchanged) {
        wxMessageBox(wxString::FromUTF8(r.message), "AppArmor edit",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }
    finishEdit(r, file, /*morePermissive=*/true);
}

void AppArmorEventsPanel::applyDecision(apparmor::Decision decision) {
    if (m_selected < 0 || static_cast<std::size_t>(m_selected) >= m_groups.size())
        return;
    // Copy by value: a modal dialog and finishEdit() below can rebuild
    // m_groups, so we must not hold a reference into it across them.
    const apparmor::DenialGroup g = m_groups[m_selected];

    auto rule = apparmor::buildRule(g, decision);
    if (!rule) {
        wxMessageBox("Cannot generate a rule for this denial class.",
                     "AppArmor edit", wxOK | wxICON_INFORMATION, this);
        return;
    }

    const wxString dir = wxString::FromUTF8(m_profiles().directory);
    const wxString file = dir + "/" + wxString::FromUTF8(g.profileFile);
    const wxString verb = (decision == apparmor::Decision::Deny) ? "Deny"
                                                                 : "Allow";

    // Let the user edit the rule before it is written. This matters most for
    // path rules, where you usually want to widen the exact denied path into a
    // glob (e.g. /home/*/.cache/** rather than one specific file), and to pick
    // owner-only versus any-user via the checkbox.
    wxString prompt = nonLiveDirWarning(m_profiles().directory);
    if (g.correlation == apparmor::Correlation::AllowedInFile)
        prompt += "Note: the profile file already allows this access, by the rule\n"
                  "    " + wxString::FromUTF8(g.matchedRule) + ",\n" +
                  wxString::FromUTF8(apparmor::explainShort(g)) +
                  "\nAdding a rule is only needed if you want a different one, "
                  "e.g. with a wider path; the same rule is not added again.\n\n";
    else if (g.linkSubset && decision == apparmor::Decision::Allow)
        prompt += wxString::FromUTF8(apparmor::explainShort(g)) + "\n\n";
    prompt += verb + " this access by adding a rule to the profile.\n"
                     "Edit it if you want (e.g. widen a path with "
                     "* or ** globs):\n\n";
    prompt += "Profile: " + wxString::FromUTF8(g.sample.profile) + "\n";
    prompt += "File:    " + file;

    RuleEditDialog dlg(this, prompt, wxString::FromUTF8(*rule),
                       apparmor::ruleSupportsOwner(*rule), g.sample.owner);
    if (dlg.ShowModal() != wxID_OK)
        return;

    const std::string finalRule = apparmor::normalizeRule(dlg.rule().ToStdString());
    if (finalRule.empty()) {
        wxMessageBox("The rule is empty; nothing was written.", "AppArmor edit",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }

    apparmor::EditResult r = apparmor::addRuleToProfile(
        file.ToStdString(), g.sample.profile, finalRule);
    const bool allow = decision == apparmor::Decision::Allow;
    if (finishEdit(r, file, /*morePermissive=*/allow) && allow)
        maybeAddPeerRule(g, decision, dir);
}

void AppArmorEventsPanel::maybeAddPeerRule(const apparmor::DenialGroup& g,
                                           apparmor::Decision decision,
                                           const wxString& dir) {
    // Only ptrace/signal are mediated on both ends; buildPeerRule returns the
    // complementary rule (inverse mode, peer = our own profile) or nullopt.
    auto peerRule = apparmor::buildPeerRule(g.sample, decision);
    if (!peerRule)
        return;

    const wxString op = wxString::FromUTF8(g.sample.operation);
    const wxString peerName = wxString::FromUTF8(g.sample.target);
    const apparmor::Profile* pp =
        apparmor::findProfileByName(m_profiles().profiles, g.sample.target);
    if (!pp) {
        wxMessageBox(
            op + " access is mediated on BOTH ends, so the peer profile also "
                 "needs the matching rule for this to work:\n\n    " +
                wxString::FromUTF8(*peerRule) +
                "\n\nThe peer profile\n    " + peerName +
                "\nis not among the loaded profiles, so add that rule to it "
                "yourself.",
            "AppArmor - peer profile also needs a rule", wxOK | wxICON_INFORMATION,
            this);
        return;
    }

    const wxString peerFile = dir + "/" + wxString::FromUTF8(pp->sourceFile);
    wxString prompt = nonLiveDirWarning(m_profiles().directory);
    prompt +=
        op + " access is mediated on BOTH ends. You allowed it in this "
             "profile; the peer profile needs the matching rule too, or the "
             "access is still denied. Add it (edit if you like):\n\n";
    prompt += "Peer profile: " + peerName + "\n";
    prompt += "File:         " + peerFile;

    RuleEditDialog dlg(this, prompt, wxString::FromUTF8(*peerRule),
                       apparmor::ruleSupportsOwner(*peerRule), false);
    if (dlg.ShowModal() != wxID_OK)
        return;

    const std::string finalRule = apparmor::normalizeRule(dlg.rule().ToStdString());
    if (finalRule.empty())
        return;

    apparmor::EditResult r = apparmor::addRuleToProfile(
        peerFile.ToStdString(), g.sample.target, finalRule);
    finishEdit(r, peerFile, /*morePermissive=*/true);
}

wxString AppArmorEventsPanel::OnGetItemText(long item, long column) const {
    if (item < 0 || static_cast<std::size_t>(item) >= m_filtered.size())
        return {};
    const apparmor::DenialGroup& g = m_groups[m_filtered[item]];
    const apparmor::Denial& d = g.sample;
    switch (column) {
    case kColProfile: return wxString::FromUTF8(d.profile);
    case kColOp:      return wxString::FromUTF8(d.operation);
    case kColTarget:  return wxString::FromUTF8(d.target);
    case kColDenied:  return wxString::FromUTF8(
        m_mode == Mode::Allows ? d.requestedMask : d.deniedMask);
    case kColCount:   return wxString::Format("%zu", g.count);
    case kColKind:    return wxString::FromUTF8(apparmor::kindText(g));
    case kColLast:    return formatTime(g.lastSeen);
    default:          return {};
    }
}

wxString AppArmorEventsPanel::detailFor(const apparmor::DenialGroup& g) const {
    const apparmor::Denial& d = g.sample;
    wxString out;
    auto line = [&](const wxString& s) { out += s + "\n"; };

    const bool allows = m_mode == Mode::Allows;
    line("Profile:     " + wxString::FromUTF8(d.profile));
    line("Operation:   " + wxString::FromUTF8(d.operation) +
         (d.klass.empty() ? wxString()
                          : "   (class " + wxString::FromUTF8(d.klass) + ")"));
    line(wxString(allows ? "Allowed:     " : "Denied:      ") +
         wxString::FromUTF8(d.target));
    if (!d.linkTarget.empty())
        line("Link target: " + wxString::FromUTF8(d.linkTarget));
    line("Mask:        requested=" + wxString::FromUTF8(d.requestedMask) +
         "  denied=" + wxString::FromUTF8(d.deniedMask));
    line("Process:     " + wxString::FromUTF8(d.comm) + "  (pid " +
         wxString::FromUTF8(d.pid) + ")");
    line(wxString::Format("Occurrences: %zu", g.count));
    line("First seen:  " + formatTime(g.firstSeen));
    line("Last seen:   " + formatTime(g.lastSeen));
    line("");

    switch (g.correlation) {
    case apparmor::Correlation::ExplicitDeny:
        line("This matches an explicit deny rule in the profile:");
        line("    " + wxString::FromUTF8(g.matchedRule));
        line("");
        line("(A plain `deny` rule is normally silent; this denial is logged, "
             "so the rule was written as `audit deny`.)");
        break;
    case apparmor::Correlation::Implicit:
        line("No explicit deny rule matches - this is an implicit denial: the "
             "profile simply does not allow this access.");
        line("");
        line("To permit it, add an allow rule to the profile; to silence it "
             "without allowing, add a `deny` rule.");
        if (!allows && apparmor::isLinkDenial(d)) {
            line("");
            line("This is a hard link: it needs a rule for the name and its "
                 "target together, `link <name> -> <target>,`. Allow suggests "
                 "one (widen it with globs).");
            if (apparmor::isLinkSubsetDenial(d))
                line("The profile the kernel used did allow the link, but not "
                     "with these permissions for the new name; the file has no "
                     "rule for it now.");
        }
        if (d.klass == "ptrace" || d.klass == "signal") {
            line("");
            line("Note: " + wxString::FromUTF8(d.klass) +
                 " is mediated on BOTH ends - the peer profile (" +
                 wxString::FromUTF8(d.target) +
                 ") needs the matching rule too. Allow offers to add it there.");
        }
        break;
    case apparmor::Correlation::LinkSubset:
        out += wxString::FromUTF8(apparmor::explain(g));
        break;
    case apparmor::Correlation::AllowedInFile: {
        const std::string dir = m_profiles ? m_profiles().directory : std::string();
        const wxString file =
            dir.empty() || g.profileFile.empty()
                ? wxString("<profile file>")
                : wxString::FromUTF8(dir) + "/" + wxString::FromUTF8(g.profileFile);
        out += wxString::FromUTF8(apparmor::explain(g));
        line("");
        line("To reload the profile:");
        line("    apparmor_parser -r " + file);
        line("The Actions menu can add a different (e.g. wider) rule, or edit the rule");
        line("that allows this. The same rule is not added again.");
        if (!dir.empty() && !apparmor::isLivePolicyDir(dir)) {
            line("");
            line("Note: " + wxString::FromUTF8(dir) + " is not the live policy");
            line("directory (/etc/apparmor.d); the kernel may have loaded a different");
            line("version of this profile.");
        }
        if (d.klass == "ptrace" || d.klass == "signal") {
            line("");
            line("Note: " + wxString::FromUTF8(d.klass) +
                 " is mediated on BOTH ends - the peer profile (" +
                 wxString::FromUTF8(d.target) + ")");
            line("needs the matching rule too. If it lacks it, that is a denial of its");
            line("own, listed under that profile; it does not cause this one.");
            if (const auto peerRule =
                    apparmor::buildPeerRule(d, apparmor::Decision::Allow))
                line("    " + wxString::FromUTF8(*peerRule));
        }
        break;
    }
    case apparmor::Correlation::AllowedByRule:
        if (!g.matchedRule.empty()) {
            line("Allowed by this rule in the profile:");
            line("    " + wxString::FromUTF8(g.matchedRule));
        } else {
            line("Allowed by a rule that is not in this profile file - it most "
                 "likely comes from an included abstraction.");
        }
        break;
    case apparmor::Correlation::ComplainOnly:
        line("Allowed only because the profile is in complain mode - no rule "
             "permits this, so it WOULD BE DENIED once the profile enforces.");
        line("");
        if (g.linkSubset) {
            out += wxString::FromUTF8(apparmor::explain(g));
            line("");
        }
        line("Use the Actions menu to add an allow rule now, so the access "
             "keeps working after you switch the profile back to enforce.");
        break;
    case apparmor::Correlation::Unknown:
        line(wxString(allows ? "The allowed" : "The denied") +
             " profile is not among the loaded profiles, so it could not be "
             "cross-referenced. Load the matching profiles directory in the "
             "Profiles sub-tab.");
        break;
    }
    return out;
}
