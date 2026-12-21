// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entryeditdata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class ColumnLayout;
class ConfirmDialog;
class HeaderBackdrop;
class Label;
class RowComboBox;
class ScrollView;
class TextField;
}

namespace passwords::ui {

class ActionRow;
class CustomFieldRow;
class FormCard;
class Footnote;
class GlyphButton;
class TextAreaCard;
class TextFormRow;

// The window's last column while an entry is edited, in place of its
// details: a card of the standard fields, the group and tags, the notes and
// the custom fields; the window's header holds Cancel and Save, which call
// requestCancel() and save(). Return in a field does not save; Escape
// cancels and Control+S saves, as the window's other shortcuts take Control. A title is needed, and custom field names must be
// unique and not those of the standard fields.
//
// Names: "editor:heading", "editor:input:<key>"
// for the standard fields by their entry key and "otp", "editor:field:<key>"
// for their rows, "editor:reveal", "editor:revealOtp", "editor:generate",
// "editor:group", "editor:input:tags", "editor:notes", "editor:custom:<n>"
// with ":key", ":value", ":protect", ":reveal" and ":remove", "editor:addField", "editor:otpProblem",
// "editor:fieldProblem", "editor:input:website:<n>" with
// "editor:website:<n>:remove" for the further websites, "editor:addWebsite",
// "editor:tagProblem", and for an entry that is not new "editor:delete".
class EntryEditor : public cutefish::ui::View
{
public:
    EntryEditor();
    ~EntryEditor() override;

    // Starts over with the data: nothing changed, the password, the
    // one-time password's secret and protected fields hidden, the one-time
    // password taken as valid, scrolled to the top.
    void setData(EntryEditData data, bool isNew = false);
    // The values as edited, the group list as given.
    EntryEditData data() const;
    const EntryEditData& original() const { return m_original; }
    bool isNew() const { return m_isNew; }
    bool hasChanges() const;
    std::vector<EditProblem> problems() const;
    // Whether save() would tell saveRequested: no problems, as last checked.
    bool canSave() const { return m_canSave; }

    // The caller's answer to otpTextChanged.
    void setOtpValid(bool valid);
    // A password from the generator, as if typed.
    void setPassword(std::string password);
    void setPasswordRevealed(bool revealed);
    bool isPasswordRevealed() const { return m_revealed; }
    void focusTitle();

    // Tells saveRequested, unless something keeps the entry from saving.
    void save();
    // Leaves the editor: at once while nothing changed, otherwise once the
    // user confirmed losing the changes. Then cancelRequested, then `then`.
    void requestCancel(std::function<void()> then = {});
    // The confirmation while one was asked for; its window goes once answered.
    cutefish::ui::ConfirmDialog* confirmation() const { return m_confirm.get(); }

    // Where the generator hangs from.
    GlyphButton* generateButton() const { return m_generate; }
    cutefish::ui::ScrollView* scrollView() const { return m_scroll; }

    void retranslate();

    cutefish::base::Signal<EntryEditData> saveRequested;
    // The caller leaves the editor (BrowserView::endEditing()).
    cutefish::base::Signal<> cancelRequested;
    cutefish::base::Signal<> generateRequested;
    // Delete Password, under the cards of an entry that is not new.
    cutefish::base::Signal<> deleteRequested;
    // As the user edits it; the caller answers with setOtpValid().
    cutefish::base::Signal<std::string> otpTextChanged;
    // Text the user copied out of the password, the one-time password's
    // secret or a protected field, for the clipboard guard; never put on
    // the clipboard by the field itself.
    cutefish::base::Signal<std::string> secretCopied;
    // canSave() changed, for the header's Save.
    std::function<void()> onCanSaveChanged;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    bool keyPress(const cutefish::ui::KeyEvent& event) override;

private:
    class DeleteFooter;
    class GroupRow;
    class Heading;
    struct CustomState
    {
        std::string key;
        std::string value;
        bool isProtected = false;
    };

    void rebuild();
    void rebuildCustomFields();
    // Without updating the state while the editor is still being built.
    void rebuildWebsites(bool update = true);
    void readWebsites();
    void addCustomField();
    void removeCustomField(size_t index);
    void readCustomFields();
    void alignLabels();
    void updateState();
    void updateReveal();
    TextFormRow* addTextRow(FormCard* card, std::string key, std::string label, std::string text);

    EntryEditData m_original;
    bool m_isNew = false;
    bool m_revealed = false;
    bool m_otpRevealed = false;
    bool m_otpValid = true;
    bool m_canSave = true;
    std::vector<CustomState> m_custom;
    std::vector<EntryEditData::Website> m_websites;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirm;

    cutefish::ui::ScrollView* m_scroll;
    cutefish::ui::ColumnLayout* m_column;
    cutefish::ui::HeaderBackdrop* m_backdrop;
    Heading* m_heading = nullptr;
    FormCard* m_fieldsCard = nullptr;
    FormCard* m_organizeCard = nullptr;
    TextFormRow* m_title = nullptr;
    TextFormRow* m_userName = nullptr;
    TextFormRow* m_email = nullptr;
    TextFormRow* m_password = nullptr;
    TextFormRow* m_url = nullptr;
    TextFormRow* m_otp = nullptr;
    // Where the further websites' rows start in the fields card.
    size_t m_websitesStart = 0;
    std::vector<TextFormRow*> m_websiteRows;
    ActionRow* m_addWebsite = nullptr;
    Footnote* m_tagProblem = nullptr;
    GlyphButton* m_reveal = nullptr;
    GlyphButton* m_revealOtp = nullptr;
    GlyphButton* m_generate = nullptr;
    Footnote* m_otpProblem = nullptr;
    GroupRow* m_group = nullptr;
    TextFormRow* m_tags = nullptr;
    TextAreaCard* m_notes = nullptr;
    FormCard* m_customCard = nullptr;
    std::vector<CustomFieldRow*> m_customRows;
    Footnote* m_fieldProblem = nullptr;
    DeleteFooter* m_delete = nullptr;
};

} // namespace passwords::ui
