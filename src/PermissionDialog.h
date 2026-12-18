#pragma once

#include <functional>
#include <optional>

#include <wx/wx.h>

#include "ControlPermissions.h"

// Asks the user whether a control-socket client may have a permission.
// Modeless and without a time limit (the user may be away); closing it
// denies. Shows only what the kernel reported about the caller.
class PermissionDialog : public wxDialog {
public:
    using Decide = std::function<void(std::optional<control::Grant>)>;

    PermissionDialog(wxWindow* parent, const control::Permissions::Pending& request,
                     Decide decide);

    // One line describing the caller, for notifications.
    static wxString describeCaller(const control::Peer& peer);
    // What the permission allows, in words.
    static wxString describePermission(const std::string& what);

private:
    void finish(std::optional<control::Grant> grant);

    Decide m_decide;
    bool m_done = false;
};
