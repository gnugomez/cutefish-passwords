// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/importdialog.h"

#include "ui/formrows.h"
#include "ui/settingsrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::ui {

static constexpr double kDialogWidth = 440;
static constexpr double kBlockSpacing = 16;
static constexpr double kNoteSpacing = 8;

static constexpr vault::ImportColumn kColumns[] = {
    vault::ImportColumn::Ignore,   vault::ImportColumn::Title, vault::ImportColumn::Url,
    vault::ImportColumn::UserName, vault::ImportColumn::Password, vault::ImportColumn::Notes,
    vault::ImportColumn::Otp,
};

std::string importColumnText(vault::ImportColumn column)
{
    switch (column) {
    case vault::ImportColumn::Ignore:
        return tr("Not Imported");
    case vault::ImportColumn::Title:
        return tr("Title");
    case vault::ImportColumn::Url:
        return tr("Website");
    case vault::ImportColumn::UserName:
        return tr("User Name");
    case vault::ImportColumn::Password:
        return tr("Password");
    case vault::ImportColumn::Notes:
        return tr("Notes");
    case vault::ImportColumn::Otp:
        return tr("Verification Code");
    }
    return {};
}

// A step: its blocks one under the other (a note close under what it is
// about), then Cancel and the step's own button at the end.
class ImportDialog::Step : public View
{
public:
    explicit Step(ImportDialog& dialog)
    {
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("import:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(false); };
        confirm = addChild<DialogButton>(std::string(), true);
    }

    template<typename T, typename... Args>
    T* block(Args&&... args)
    {
        T* view = addChild<T>(std::forward<Args>(args)...);
        m_blocks.push_back(view);
        return view;
    }

    DialogButton* cancel;
    DialogButton* confirm;

    double heightForWidth(double width) const override
    {
        double height = 0;
        const View* previous = nullptr;
        for (const View* view : m_blocks) {
            if (!view->isVisible())
                continue;
            height += previous ? gapBefore(view) : 0;
            height += std::ceil(view->heightForWidth(width));
            previous = view;
        }
        return height + kBlockSpacing + std::ceil(confirm->sizeHint().height);
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        double y = 0;
        const View* previous = nullptr;
        for (View* view : m_blocks) {
            if (!view->isVisible())
                continue;
            y += previous ? gapBefore(view) : 0;
            const double height = snapUp(view->heightForWidth(width), scale);
            view->setGeometry({0, snap(y, scale), width, height});
            y += height;
            previous = view;
        }
        y = snap(y + kBlockSpacing, scale);
        double right = width;
        for (DialogButton* button : {confirm, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }

private:
    static double gapBefore(const View* view)
    {
        return dynamic_cast<const Footnote*>(view) || dynamic_cast<const Label*>(view) ? kNoteSpacing : kBlockSpacing;
    }

    std::vector<View*> m_blocks;
};

// The other database's password, key file and hardware key.
class ImportDialog::Credentials : public Step
{
public:
    Credentials(ImportDialog& dialog, bool hardwareKeys)
        : Step(dialog)
    {
        intro = block<Footnote>();
        intro->setText(format(tr("Enter what opens “{name}”. Its items are copied into this database; the file "
                                 "itself doesn’t change."),
                              {{"name", dialog.m_fileName}}));
        password = block<TextField>();
        password->setName("import:password");
        password->setPlaceholder(tr("Password"));
        password->setEchoMode(TextField::EchoMode::Password);
        password->onAccepted = [this, &dialog] { open(dialog); };
        card = block<Card>();
        keyFile = card->addChild<DetailRow>("import:keyFile");
        keyFile->title()->setText(tr("Key File"));
        keyFile->setDetailIsPath(true);
        keyFile->button()->setText(tr("Choose…"));
        keyFile->button()->onClicked = [&dialog] { dialog.keyFileRequested.emit(); };
        keyRow = card->addChild<SettingRow>(std::string(tr("Hardware Key")));
        keyRow->setSeparatorVisible(false);
        keyChoice = keyRow->setControl<RowComboBox>();
        keyChoice->setName("import:hardwareKey");
        keyRow->setVisible(hardwareKeys);
        keyFile->setSeparatorVisible(hardwareKeys);
        problem = block<Footnote>();
        problem->setName("import:problem");
        problem->setProblem(true);
        problem->setVisible(false);
        confirm->setText(tr("Open"));
        confirm->setName("import:open");
        confirm->onClicked = [this, &dialog] { open(dialog); };
    }

    void open(ImportDialog& dialog)
    {
        if (!confirm->isEnabled())
            return;
        dialog.credentialsEntered.emit(password->text());
    }

    void setChoices(const std::vector<KeyChoice>& choices)
    {
        std::vector<std::string> labels{tr("None")};
        for (const KeyChoice& choice : choices)
            labels.push_back(choice.label);
        const int current = keyChoice->currentIndex();
        keyChoice->setItems(labels);
        keyChoice->setCurrentIndex(std::clamp(current, 0, int(labels.size()) - 1));
    }

    Footnote* intro;
    TextField* password;
    Card* card;
    DetailRow* keyFile;
    SettingRow* keyRow;
    RowComboBox* keyChoice;
    Footnote* problem;
};

// What each column holds, with a preview of the first items.
class ImportDialog::Mapping : public Step
{
public:
    Mapping(ImportDialog& dialog, const std::vector<std::string>& headers,
            const std::vector<vault::ImportColumn>& columns, bool hasHeader)
        : Step(dialog)
        , m_dialog(dialog)
    {
        auto* intro = block<Footnote>();
        intro->setText(tr("Choose what each column of the file holds."));
        headerCard = block<Card>();
        auto* headerRow = headerCard->addChild<SettingRow>(std::string(tr("First Row Names the Columns")));
        headerRow->setSeparatorVisible(false);
        header = headerRow->setControl<Switch>();
        header->setName("import:hasHeader");
        header->setChecked(hasHeader);
        header->onToggled = [this](bool) { changed(); };
        columnsCard = block<Card>();
        std::vector<std::string> texts;
        for (const vault::ImportColumn column : kColumns)
            texts.push_back(importColumnText(column));
        for (size_t i = 0; i < headers.size(); ++i) {
            const std::string name = headers[i].empty()
                                         ? format(tr("Column {number}"), {{"number", std::to_string(i + 1)}})
                                         : headers[i];
            auto* row = columnsCard->addChild<SettingRow>(name);
            row->setSeparatorVisible(i + 1 < headers.size());
            auto* choice = row->setControl<RowComboBox>();
            choice->setName("import:column:" + std::to_string(i));
            choice->setItems(texts);
            const vault::ImportColumn column = i < columns.size() ? columns[i] : vault::ImportColumn::Ignore;
            choice->setCurrentIndex(int(std::ranges::find(kColumns, column) - std::begin(kColumns)));
            choice->onActivated = [this](int) { changed(); };
            m_choices.push_back(choice);
        }
        previewLabel = block<SectionLabel>();
        previewLabel->label()->setText(tr("Preview"));
        preview = block<Card>();
        preview->setName("import:preview");
        previewNote = block<Footnote>();
        confirm->setText(tr("Continue"));
        confirm->setName("import:continue");
        confirm->onClicked = [this] { m_dialog.mappingAccepted.emit(mapping(), header->isChecked()); };
        update();
    }

    std::vector<vault::ImportColumn> mapping() const
    {
        std::vector<vault::ImportColumn> columns;
        for (const RowComboBox* choice : m_choices)
            columns.push_back(kColumns[std::clamp(choice->currentIndex(), 0, int(std::size(kColumns)) - 1)]);
        return columns;
    }

    void setPreview(const std::vector<ImportPreviewRow>& rows, size_t count)
    {
        while (!preview->children().empty()) {
            std::shared_ptr<View> old = preview->takeChild(preview->children().front().get());
            m_taken.push_back(std::move(old));
        }
        for (size_t i = 0; i < rows.size(); ++i) {
            auto* row = preview->addChild<DetailRow>("import:previewRow:" + std::to_string(i));
            row->button()->setVisible(false);
            row->title()->setText(rows[i].title);
            row->detail()->setText(rows[i].detail);
            row->setSeparatorVisible(i + 1 < rows.size());
        }
        preview->setVisible(!rows.empty());
        previewLabel->setVisible(!rows.empty());
        previewNote->setText(count == 0 ? std::string(tr("No row gives an item with these columns."))
                                        : format(trn("{count} row in all.", "{count} rows in all.", count),
                                                 {{"count", std::to_string(count)}}));
        update();
    }

    void update()
    {
        confirm->setEnabled(
            std::ranges::any_of(mapping(), [](vault::ImportColumn c) { return c != vault::ImportColumn::Ignore; }));
        preview->requestLayout();
        requestLayout();
    }

    Card* headerCard;
    Switch* header;
    Card* columnsCard;
    SectionLabel* previewLabel;
    Card* preview;
    Footnote* previewNote;

private:
    void changed()
    {
        update();
        m_dialog.mappingChanged.emit(mapping(), header->isChecked());
    }

    ImportDialog& m_dialog;
    std::vector<RowComboBox*> m_choices;
    // Rows taken out while their combo box may still be telling.
    std::vector<std::shared_ptr<View>> m_taken;
};

// What will happen, and the choices that decide it.
class ImportDialog::Summary : public Step
{
public:
    Summary(ImportDialog& dialog, const ImportSummary& summary)
        : Step(dialog)
    {
        counts = block<Card>();
        additions = valueLabel(counts->addChild<SettingRow>(std::string(tr("New Items"))), "import:additions");
        additions->setText(std::to_string(summary.additions));
        duplicateRow = counts->addChild<SettingRow>(std::string(tr("Already in the Database")));
        duplicates = valueLabel(duplicateRow, "import:duplicates");
        duplicates->setText(std::to_string(summary.duplicates));
        auto* invalidRow = counts->addChild<SettingRow>(std::string(tr("Can’t Be Imported")));
        invalidRow->setSeparatorVisible(false);
        invalid = valueLabel(invalidRow, "import:invalid");
        invalid->setText(std::to_string(summary.problemCount));

        choices = block<Card>();
        policyRow = choices->addChild<SettingRow>(std::string(tr("Items Already There")));
        policyRow->setVisible(summary.duplicates > 0);
        policy = policyRow->setControl<RowComboBox>();
        policy->setName("import:policy");
        policy->setItems(std::vector<std::string>{tr("Skip"), tr("Update the Password"), tr("Keep Both")});
        policy->setCurrentIndex(0);
        policyRow->setDetail(summary.differing == 0
                                 ? std::string(tr("Their passwords are the same as those here."))
                                 : format(trn("{count} has another password; updating keeps the old one in its "
                                              "history.",
                                              "{count} have another password; updating keeps the old one in their "
                                              "history.",
                                              summary.differing),
                                          {{"count", std::to_string(summary.differing)}}));
        auto* groupRow = choices->addChild<SettingRow>(std::string(tr("Into")));
        groupRow->setSeparatorVisible(false);
        group = groupRow->setControl<RowComboBox>();
        group->setName("import:group");
        group->setItems(summary.groups);
        group->setCurrentIndex(0);

        problems = block<Footnote>();
        problems->setName("import:problems");
        std::string lines;
        for (const std::string& line : summary.problems)
            lines += (lines.empty() ? "" : "\n") + line;
        problems->setText(lines);
        problems->setVisible(!lines.empty());
        passkeys = block<Footnote>();
        passkeys->setName("import:passkeys");
        passkeys->setText(tr("Passkeys can’t be exported to a CSV file: sign in to those sites with the password "
                             "and add a passkey again."));
        passkeys->setVisible(summary.fromCsv);
        confirm->setText(tr("Import"));
        confirm->setName("import:import");
        confirm->setEnabled(summary.additions + summary.duplicates > 0);
        confirm->onClicked = [this, &dialog] { dialog.finish(true); };
    }

    vault::DuplicatePolicy duplicatePolicy() const
    {
        switch (policy->currentIndex()) {
        case 1:
            return vault::DuplicatePolicy::ReplacePassword;
        case 2:
            return vault::DuplicatePolicy::KeepBoth;
        default:
            return vault::DuplicatePolicy::Skip;
        }
    }

    Card* counts;
    Label* additions;
    SettingRow* duplicateRow;
    Label* duplicates;
    Label* invalid;
    Card* choices;
    SettingRow* policyRow;
    RowComboBox* policy;
    RowComboBox* group;
    Footnote* problems;
    Footnote* passkeys;
};

ImportDialog::ImportDialog(Window* parent, std::string fileName)
    : m_parent(parent)
    , m_fileName(std::move(fileName))
{
}

ImportDialog::~ImportDialog() = default;

void ImportDialog::present(std::unique_ptr<Step> step, std::string title)
{
    const bool shown = isOpen();
    if (!shown) {
        m_dialog = std::make_unique<DialogWindow>(m_parent, title, kDialogWidth);
        m_dialog->setCloseVisible(false);
        m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { finish(false); });
        m_dialog->onClosed = [this] {
            m_step = nullptr;
            m_credentials = nullptr;
            m_mapping = nullptr;
            m_summary = nullptr;
        };
        m_dialog->onBack = [this] {
            if (m_mapped)
                showMapping(m_headers, m_columns, m_hasHeader);
        };
    } else {
        m_dialog->setTitle(title);
    }
    m_credentials = nullptr;
    m_mapping = nullptr;
    m_summary = nullptr;
    m_step = step.get();
    m_dialog->setContentView(std::move(step));
    if (!shown)
        m_dialog->show();
}

void ImportDialog::showCredentials(bool hardwareKeys)
{
    auto step = std::make_unique<Credentials>(*this, hardwareKeys);
    Credentials* credentials = step.get();
    present(std::move(step), tr("Open the Database to Import"));
    m_credentials = credentials;
    m_dialog->setBackVisible(false);
    credentials->setChoices(m_choices);
    credentials->keyFile->detail()->setText(m_keyFile.empty() ? std::string(tr("None")) : m_keyFile);
    credentials->password->setFocus(FocusReason::Other);
    if (hardwareKeys)
        hardwareKeysWanted.emit();
}

void ImportDialog::setKeyFile(const std::string& path)
{
    m_keyFile = path;
    if (m_credentials) {
        m_credentials->keyFile->detail()->setText(path.empty() ? std::string(tr("None")) : path);
        m_credentials->keyFile->requestLayout();
    }
}

void ImportDialog::setHardwareKeyChoices(std::vector<KeyChoice> choices)
{
    m_choices = std::move(choices);
    if (m_credentials)
        m_credentials->setChoices(m_choices);
}

void ImportDialog::setBusy(bool busy)
{
    if (!m_credentials)
        return;
    m_credentials->confirm->setEnabled(!busy);
    m_credentials->password->setEnabled(!busy);
    m_credentials->keyFile->button()->setEnabled(!busy);
}

void ImportDialog::setCredentialsProblem(std::string problem)
{
    if (!m_credentials)
        return;
    m_credentials->problem->setVisible(!problem.empty());
    m_credentials->problem->setText(std::move(problem));
    m_credentials->password->selectAll();
    m_credentials->password->setFocus(FocusReason::Other);
    m_credentials->requestLayout();
}

std::optional<hardware::KeySlot> ImportDialog::hardwareKey() const
{
    if (!m_credentials || !m_credentials->keyRow->isVisible())
        return std::nullopt;
    const int index = m_credentials->keyChoice->currentIndex() - 1;
    if (index < 0 || size_t(index) >= m_choices.size())
        return std::nullopt;
    return m_choices[size_t(index)].key;
}

void ImportDialog::showMapping(std::vector<std::string> headers, std::vector<vault::ImportColumn> columns,
                               bool hasHeader)
{
    m_headers = std::move(headers);
    m_columns = std::move(columns);
    m_hasHeader = hasHeader;
    m_mapped = true;
    auto step = std::make_unique<Mapping>(*this, m_headers, m_columns, m_hasHeader);
    Mapping* mapping = step.get();
    present(std::move(step), format(tr("Import “{name}”"), {{"name", m_fileName}}));
    m_mapping = mapping;
    m_dialog->setBackVisible(false);
    mappingChanged.emit(mapping->mapping(), mapping->header->isChecked());
}

void ImportDialog::setPreview(std::vector<ImportPreviewRow> rows, size_t count)
{
    if (m_mapping) {
        m_columns = m_mapping->mapping();
        m_hasHeader = m_mapping->header->isChecked();
        m_mapping->setPreview(rows, count);
    }
}

void ImportDialog::showSummary(ImportSummary summary)
{
    if (m_mapping) {
        m_columns = m_mapping->mapping();
        m_hasHeader = m_mapping->header->isChecked();
    }
    auto step = std::make_unique<Summary>(*this, summary);
    Summary* shown = step.get();
    present(std::move(step), format(tr("Import “{name}”"), {{"name", m_fileName}}));
    m_summary = shown;
    m_dialog->setBackVisible(m_mapped);
}

void ImportDialog::finish(bool accept)
{
    if (accept && m_summary) {
        const vault::DuplicatePolicy policy = m_summary->duplicatePolicy();
        const size_t group = size_t(std::max(0, m_summary->group->currentIndex()));
        close();
        accepted.emit(policy, group);
        return;
    }
    if (m_credentials)
        m_credentials->password->setText({});
    close();
    rejected.emit();
}

bool ImportDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

void ImportDialog::close()
{
    if (isOpen())
        m_dialog->close();
}

Window* ImportDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
