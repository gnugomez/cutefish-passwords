// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entrydetaildata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <optional>
#include <set>
#include <string>
#include <vector>

namespace cutefish::ui {
class ColumnLayout;
class HeaderBackdrop;
class ScrollView;
}

namespace passwords::ui {

class CodeRow;
class EmptyState;
class FieldRow;

// The window's last column: the selected entry's title, a card of its fields,
// its notes, its attachments and when it was made and changed, or a note that
// nothing is selected. Names: "detail:title", "detail:field:<key>" with its
// "detail:value:", "detail:copy:" and "detail:reveal:" parts, "detail:field:otp",
// "detail:notes", "detail:attachment:<name>", "detail:edit", "detail:delete",
// "detail:empty".
class EntryDetail : public cutefish::ui::View
{
public:
    EntryDetail();
    ~EntryDetail() override;

    // Another entry hides every revealed value again; the same entry, as after
    // a save, keeps them.
    void setEntry(std::optional<EntryDetailData> entry);
    const std::optional<EntryDetailData>& entry() const { return m_entry; }
    // The current code and the part of its period left, from 0 to 1, as the
    // caller's timer has them; shown while the entry has a one-time password.
    void setVerificationCode(std::string code, double fractionRemaining);

    bool isRevealed(const std::string& fieldKey) const;
    void setRevealed(const std::string& fieldKey, bool revealed);

    void retranslate();

    cutefish::ui::ScrollView* scrollView() const { return m_scroll; }

    // The entry's field name, as EntryDetailData::Field::key.
    cutefish::base::Signal<std::string> copyRequested;
    cutefish::base::Signal<> copyVerificationCodeRequested;
    cutefish::base::Signal<std::string> openUrlRequested;
    cutefish::base::Signal<std::string> saveAttachmentRequested;
    cutefish::base::Signal<> editRequested;
    cutefish::base::Signal<> deleteRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void rebuild();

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
};

} // namespace passwords::ui
