// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entrydetaildata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace cutefish::ui {
class ColumnLayout;
class Menu;
class HeaderBackdrop;
class ScrollView;
}

namespace passwords::ui {

class CodeRow;
class EmptyState;
class FieldRow;

// The window's last column: the selected entry's title and when it last
// changed, a recommendation when its password is weak or reused, a card of
// its fields and its group, its notes and its attachments, or a note that
// nothing is selected. An item of the keyring lists the apps that use it
// without asking, each with a button that takes that away. A protected value shows while the pointer is over its
// row; a click on a field offers to copy it (and to show it, or open the
// website), a click on the code copies it. An entry in Deleted offers
// Delete Permanently; the window's header offers Edit, or Recover for it,
// through requestEdit().
//
// Names: "detail:title", "detail:subtitle", "detail:field:<key>" with its
// "detail:label:" and "detail:value:" parts, "detail:field:otp",
// "detail:info:group", "detail:recommendation", "detail:changePassword",
// "detail:notes", "detail:attachment:<name>", "detail:apps",
// "detail:app:<n>" with its "detail:app:<n>:readOnly" and
// "detail:app:<n>:remove", "detail:appsNote",
// "detail:delete",
// "detail:empty" with its "detail:emptyIcon", "detail:emptyTitle" and
// "detail:emptyText", "detail:favourite",
// "detail:hideRecommendation", the passkey's "detail:field::passkey"
// (kPasskeyRowKey), "detail:info:passkeyUser" and "detail:info:passkeySite".
// The passkey row's key, after "detail:field:" in its name.
inline constexpr std::string_view kPasskeyRowKey = ":passkey";

class EntryDetail : public cutefish::ui::View
{
public:
    EntryDetail();
    ~EntryDetail() override;

    // Another entry hides every revealed value again; the same entry, as after
    // a save, keeps them.
    void setEntry(std::optional<EntryDetailData> entry);
    const std::optional<EntryDetailData>& entry() const { return m_entry; }
    // Edit, or Recover for an entry in Deleted: tells editRequested or
    // recoverRequested while an entry is shown.
    void requestEdit();
    // The current code and the part of its period left, from 0 to 1, as the
    // caller's timer has them; shown while the entry has a one-time password.
    void setVerificationCode(std::string code, double fractionRemaining);

    bool isRevealed(const std::string& fieldKey) const;
    void setRevealed(const std::string& fieldKey, bool revealed);

    void retranslate();

    cutefish::ui::ScrollView* scrollView() const { return m_scroll; }
    // A field's menu, while one was opened.
    cutefish::ui::Menu* fieldMenu() const { return m_menu.get(); }

    // The entry's field name, as EntryDetailData::Field::key.
    cutefish::base::Signal<std::string> copyRequested;
    cutefish::base::Signal<> copyVerificationCodeRequested;
    cutefish::base::Signal<std::string> openUrlRequested;
    cutefish::base::Signal<std::string> saveAttachmentRequested;
    // Edit, or the recommendation's Change Password.
    cutefish::base::Signal<> editRequested;
    // An entry in Deleted: put back where it was, or deleted for good.
    cutefish::base::Signal<> recoverRequested;
    cutefish::base::Signal<> deleteRequested;
    // The star: true to make the entry a favourite.
    cutefish::base::Signal<bool> favouriteRequested;
    // The recommendation's Hide: no more recommendations for the entry.
    cutefish::base::Signal<> hideRecommendationRequested;
    // The passkey row's Delete Passkey…; the caller confirms.
    cutefish::base::Signal<> deletePasskeyRequested;
    // An app's access to a keyring item taken away, by its key.
    cutefish::base::Signal<std::string> removeAppAccessRequested;
    // After setEntry(), for the header's Edit.
    std::function<void()> onEntryChanged;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void rebuild();
    void openFieldMenu(const std::string& key, cutefish::ui::PointF position);
    void openPasskeyMenu(cutefish::ui::PointF position);

    std::optional<EntryDetailData> m_entry;
    std::set<std::string> m_revealed;
    std::string m_code;
    double m_fraction = 0;
    cutefish::ui::ScrollView* m_scroll;
    cutefish::ui::ColumnLayout* m_column;
    cutefish::ui::HeaderBackdrop* m_backdrop;
    EmptyState* m_empty;
    std::vector<FieldRow*> m_fieldRows;
    CodeRow* m_codeRow = nullptr;
    std::unique_ptr<cutefish::ui::Menu> m_menu;
};

} // namespace passwords::ui
