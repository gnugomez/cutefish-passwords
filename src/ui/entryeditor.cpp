// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entryeditor.h"

#include "ui/entrydetaildata.h"
#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/cell_layout.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/header_backdrop.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/row_combo_box.h"
#include "ui/scroll_bar.h"
#include "ui/scroll_view.h"
#include "ui/text_area.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

// A space as wide as the font's size, for a group's depth in the list.
static constexpr const char* kIndent = "\u2003";

// The entry's title, or what it is while it has none, and Cancel and Save
// where the details have Edit.
class EntryEditor::Heading : public View
{
public:
    Heading()
    {
        setName("editor:headingBlock");
        setLayoutHints(fillingWidth());
        title = addChild<Label>();
        title->setName("editor:heading");
        title->setFontSize(metrics::titleSize);
        title->setWeight(600);
        title->setElide(Label::Elide::Right);
        cancel = addChild<DialogButton>();
        cancel->setName("editor:cancel");
        save = addChild<DialogButton>(std::string(), true);
        save->setName("editor:save");
    }

    Label* title;
    DialogButton* cancel;
    DialogButton* save;

    SizeF sizeHint() const override
    {
        return {0, std::max(std::ceil(title->sizeHint().height), std::ceil(save->sizeHint().height))};
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        double right = width - metrics::cardHorizontalPadding;
        for (DialogButton* button : {save, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, snap((height - size.height) / 2, scale), std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
        const double x = metrics::cardHorizontalPadding;
        const double titleHeight = std::ceil(title->sizeHint().height);
        title->setColor(ColorId::Text);
        title->setGeometry({x, snap((height - titleHeight) / 2, scale),
                            std::max(0.0, right + metrics::buttonSpacing - metrics::rowSpacing - x), titleHeight});
    }
};

// The group: its name in the column, the choice at the row's end.
class EntryEditor::GroupRow : public FormRow
{
public:
    explicit GroupRow(std::string label)
        : FormRow(std::move(label))
    {
        setName("editor:field:group");
        box = addChild<RowComboBox>();
        box->setName("editor:group");
    }

    RowComboBox* box;

protected:
    void layout() override
    {
        FormRow::layout();
        const double scale = scaleOf(this);
        const SizeF size = box->sizeHint();
        const double end = geometry().width - metrics::cardHorizontalPadding + box->trailingOverhang();
        const double boxWidth = std::min(std::ceil(size.width), std::max(0.0, end - contentStart()));
        box->setGeometry({snap(end - boxWidth, scale), snap((geometry().height - size.height) / 2, scale), boxWidth,
                          std::ceil(size.height)});
    }
};

// Deleting the entry, under the last card, as the details' own links.
class EntryEditor::DeleteFooter : public View
{
public:
    explicit DeleteFooter(std::function<void()> remove)
    {
        setName("editor:deleteFooter");
        setLayoutHints(fillingWidth());
        link = addChild<LinkLabel>();
        link->setName("editor:delete");
        link->label()->setColor(ColorId::DestructiveAction);
        link->onClicked = std::move(remove);
    }

    SizeF sizeHint() const override { return {0, std::ceil(link->sizeHint().height)}; }

    LinkLabel* link;

protected:
    void layout() override
    {
        const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
        const SizeF size = link->sizeHint();
        link->setGeometry({metrics::cardHorizontalPadding, 0, std::min(inner, std::ceil(size.width)),
                           std::ceil(size.height)});
    }
};

// A section: its title, then its card, set tightly.
static ColumnLayout* addSection(ColumnLayout* column, const std::string& title)
{
    auto* section = column->addChild<ColumnLayout>();
    section->setSpacing(metrics::sectionLabelSpacing);
    section->setLayoutHints(fillingWidth());
    if (!title.empty())
        section->addChild<SectionLabel>(title);
    return section;
}

// Drops the views once the event that may have come from one of them is over.
static void dispose(std::vector<std::shared_ptr<View>> old)
{
    if (old.empty())
        return;
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([old = std::move(old)] {});
}

static std::vector<std::shared_ptr<View>> takeChildren(View* parent)
{
    std::vector<std::shared_ptr<View>> old;
    while (!parent->children().empty())
        old.push_back(parent->takeChild(parent->children().front().get()));
    return old;
}

EntryEditor::EntryEditor()
{
    setName("editor");
    m_scroll = addChild<ScrollView>();
    m_scroll->setName("editor:scroll");
    m_scroll->setVerticalBarPadding(metrics::headerHeight + ScrollBar::inset, ScrollBar::inset);
    m_scroll->setBottomCornerRadius(Theme::current().windowRadius);
    m_column = m_scroll->setContent<ColumnLayout>();
    m_column->setSpacing(metrics::sectionSpacing);
    m_column->setPadding({metrics::pagePadding, metrics::headerHeight + metrics::pageTopMargin, metrics::pagePadding,
                          metrics::pagePadding});
    m_backdrop = addChild<HeaderBackdrop>(m_scroll);
    m_backdrop->setSeparatorVisible(false);
    rebuild();
}

EntryEditor::~EntryEditor() = default;

void EntryEditor::setData(EntryEditData data, bool isNew)
{
    m_original = std::move(data);
    m_isNew = isNew;
    m_revealed = false;
    m_otpValid = true;
    m_custom.clear();
    for (const EntryEditData::CustomField& field : m_original.customFields)
        m_custom.push_back({field.key, field.value, field.isProtected});
    m_websites = m_original.websites;
    rebuild();
    m_scroll->setScrollPosition({0, 0});
}

TextFormRow* EntryEditor::addTextRow(FormCard* card, std::string key, std::string label, std::string text)
{
    TextFormRow* row = card->addChild<TextFormRow>(std::move(label), std::move(text));
    row->setName("editor:field:" + key);
    row->field()->setName("editor:input:" + key);
    row->field()->onTextEdited = [this] { updateState(); };
    return row;
}

void EntryEditor::rebuild()
{
    dispose(takeChildren(m_column));
    m_customRows.clear();
    m_customCard = nullptr;
    const EntryEditData& data = m_original;

    m_heading = m_column->addChild<Heading>();
    m_heading->cancel->onClicked = [this] { requestCancel(); };
    m_heading->save->onClicked = [this] { save(); };

    ColumnLayout* main = addSection(m_column, {});
    auto* fields = main->addChild<FormCard>();
    fields->setName("editor:fields");
    m_fieldsCard = fields;
    m_title = addTextRow(fields, std::string(model::fields::Title), tr("Title"), data.title);
    m_title->field()->setInputHints(TextHint::CompletionHint);
    m_userName = addTextRow(fields, std::string(model::fields::UserName), tr("User Name"), data.userName);
    m_email = addTextRow(fields, std::string(kEmailField), tr("Email"), data.email);
    m_email->field()->setInputPurpose(TextPurpose::Email);
    m_password = addTextRow(fields, std::string(model::fields::Password), tr("Password"), data.password);
    m_password->field()->setInputPurpose(TextPurpose::Password);
    m_generate = m_password->addTrailing("generate");
    m_generate->setName("editor:generate");
    m_generate->onClicked = [this] { generateRequested.emit(); };
    m_reveal = m_password->addTrailing("reveal");
    m_reveal->setName("editor:reveal");
    m_reveal->onClicked = [this] { setPasswordRevealed(!m_revealed); };
    m_url = addTextRow(fields, std::string(model::fields::Url), tr("Website"), data.url);
    m_url->field()->setInputPurpose(TextPurpose::Url);
    m_websitesStart = fields->children().size();
    m_websiteRows.clear();
    m_addWebsite = nullptr;
    m_otp = addTextRow(fields, std::string(model::fields::Otp), tr("Verification Code"), data.otp);
    m_otp->field()->onTextEdited = [this] {
        updateState();
        otpTextChanged.emit(m_otp->field()->text());
    };
    m_otp->setSeparatorVisible(false);
    rebuildWebsites(false);
    m_otpProblem = main->addChild<Footnote>();
    m_otpProblem->setName("editor:otpProblem");
    m_otpProblem->setProblem(true);

    ColumnLayout* organize = addSection(m_column, {});
    auto* place = organize->addChild<FormCard>();
    place->setName("editor:organize");
    m_organizeCard = place;
    m_group = place->addChild<GroupRow>(tr("Group"));
    std::vector<std::string> names;
    int current = -1;
    for (const EditGroup& group : data.groups) {
        std::string indent;
        for (int i = 0; i < group.depth; ++i)
            indent += kIndent;
        names.push_back(indent + group.title);
        if (group.id == data.group)
            current = int(names.size()) - 1;
    }
    m_group->box->setItems(names);
    m_group->box->setCurrentIndex(current);
    m_group->box->onActivated = [this](int) { updateState(); };
    m_group->setVisible(!data.groups.empty());
    m_tags = addTextRow(place, "tags", tr("Tags"), joinTags(data.tags));
    m_tags->setSeparatorVisible(false);
    m_tagProblem = organize->addChild<Footnote>();
    m_tagProblem->setName("editor:tagProblem");
    m_tagProblem->setProblem(true);

    ColumnLayout* notes = addSection(m_column, tr("Notes"));
    m_notes = notes->addChild<TextAreaCard>(data.notes);
    m_notes->setName("editor:notesCard");
    m_notes->area()->setName("editor:notes");
    m_notes->area()->onTextChanged = [this] {
        m_notes->requestLayout();
        m_column->requestLayout();
        updateState();
    };

    ColumnLayout* custom = addSection(m_column, tr("Custom Fields"));
    m_customCard = custom->addChild<FormCard>();
    m_customCard->setName("editor:custom");
    m_fieldProblem = custom->addChild<Footnote>();
    m_fieldProblem->setName("editor:fieldProblem");
    m_fieldProblem->setProblem(true);

    m_delete = nullptr;
    if (!m_isNew) {
        m_delete = m_column->addChild<DeleteFooter>([this] { deleteRequested.emit(); });
    }

    rebuildCustomFields();
    retranslate();
    updateReveal();
    // Each value from its start, as the details show it.
    for (TextFormRow* row : {m_title, m_userName, m_email, m_password, m_url, m_otp, m_tags})
        row->field()->setCursorPosition(0);
    m_column->requestLayout();
    requestLayout();
}

void EntryEditor::rebuildCustomFields()
{
    dispose(takeChildren(m_customCard));
    m_customRows.clear();
    for (size_t i = 0; i < m_custom.size(); ++i) {
        const CustomState& state = m_custom[i];
        auto* row = m_customCard->addChild<CustomFieldRow>(state.key, state.value, state.isProtected);
        const std::string name = "editor:custom:" + std::to_string(i);
        row->setName(name);
        row->keyField()->setName(name + ":key");
        row->valueField()->setName(name + ":value");
        row->protectButton()->setName(name + ":protect");
        row->removeButton()->setName(name + ":remove");
        row->onChanged = [this] {
            readCustomFields();
            updateState();
        };
        row->onRemove = [this, i] { removeCustomField(i); };
        row->keyField()->setCursorPosition(0);
        row->valueField()->setCursorPosition(0);
        m_customRows.push_back(row);
    }
    auto* add = m_customCard->addChild<ActionRow>("add", tr("Add Field"));
    add->setName("editor:addField");
    add->onClicked = [this] { addCustomField(); };
    m_customCard->requestLayout();
    m_column->requestLayout();
    if (m_fieldsCard)
        alignLabels();
    updateState();
}

void EntryEditor::rebuildWebsites(bool update)
{
    // The further websites sit between the website and the code, so the
    // rows from there on are made again.
    std::vector<std::shared_ptr<View>> old;
    for (TextFormRow* row : m_websiteRows)
        old.push_back(m_fieldsCard->takeChild(row));
    if (m_addWebsite)
        old.push_back(m_fieldsCard->takeChild(m_addWebsite));
    std::vector<std::unique_ptr<View>> after;
    while (m_fieldsCard->children().size() > m_websitesStart)
        after.push_back(m_fieldsCard->takeChild(m_fieldsCard->children()[m_websitesStart].get()));
    dispose(std::move(old));
    m_websiteRows.clear();
    for (size_t i = 0; i < m_websites.size(); ++i) {
        const std::string name = "website:" + std::to_string(i);
        TextFormRow* row = addTextRow(m_fieldsCard, name, tr("Website"), m_websites[i].value);
        row->field()->setInputPurpose(TextPurpose::Url);
        row->field()->setPlaceholder(tr("example.com"));
        row->field()->onTextEdited = [this] {
            readWebsites();
            updateState();
        };
        GlyphButton* remove = row->addTrailing("remove");
        remove->setName("editor:" + name + ":remove");
        remove->setToolTip(tr("Remove Website"));
        remove->onClicked = [this, i] {
            readWebsites();
            if (i < m_websites.size())
                m_websites.erase(m_websites.begin() + std::ptrdiff_t(i));
            rebuildWebsites();
        };
        row->field()->setCursorPosition(0);
        m_websiteRows.push_back(row);
    }
    m_addWebsite = m_fieldsCard->addChild<ActionRow>("add", tr("Add Website"));
    m_addWebsite->setName("editor:addWebsite");
    m_addWebsite->onClicked = [this] {
        readWebsites();
        m_websites.push_back({});
        rebuildWebsites();
        m_websiteRows.back()->field()->setFocus(FocusReason::Other);
    };
    for (std::unique_ptr<View>& view : after)
        m_fieldsCard->addChild(std::move(view));
    m_fieldsCard->requestLayout();
    m_column->requestLayout();
    if (!update)
        return;
    alignLabels();
    updateState();
}

void EntryEditor::readWebsites()
{
    for (size_t i = 0; i < m_websiteRows.size() && i < m_websites.size(); ++i)
        m_websites[i].value = m_websiteRows[i]->field()->text();
}

void EntryEditor::alignLabels()
{
    const std::vector<FormCard*> cards = {m_fieldsCard, m_organizeCard, m_customCard};
    double widest = 0;
    for (FormCard* card : cards)
        widest = std::max(widest, card->naturalLabelWidth());
    for (FormCard* card : cards)
        card->setMinimumLabelWidth(widest);
}

void EntryEditor::readCustomFields()
{
    for (size_t i = 0; i < m_customRows.size() && i < m_custom.size(); ++i) {
        m_custom[i].key = m_customRows[i]->keyField()->text();
        m_custom[i].value = m_customRows[i]->valueField()->text();
        m_custom[i].isProtected = m_customRows[i]->isProtected();
    }
}

void EntryEditor::addCustomField()
{
    readCustomFields();
    m_custom.push_back({});
    rebuildCustomFields();
    m_customRows.back()->keyField()->setFocus(FocusReason::Other);
    m_customRows.back()->keyField()->setPlaceholder(tr("Name"));
}

void EntryEditor::removeCustomField(size_t index)
{
    readCustomFields();
    if (index >= m_custom.size())
        return;
    m_custom.erase(m_custom.begin() + std::ptrdiff_t(index));
    rebuildCustomFields();
}

EntryEditData EntryEditor::data() const
{
    EntryEditData data = m_original;
    data.title = m_title->field()->text();
    data.userName = m_userName->field()->text();
    data.email = m_email->field()->text();
    data.password = m_password->field()->text();
    data.url = m_url->field()->text();
    data.websites = m_websites;
    for (size_t i = 0; i < m_websiteRows.size() && i < data.websites.size(); ++i)
        data.websites[i].value = m_websiteRows[i]->field()->text();
    data.otp = m_otp->field()->text();
    data.notes = m_notes->area()->text();
    const std::string tags = m_tags->field()->text();
    if (tags != joinTags(m_original.tags))
        data.tags = splitTags(tags);
    const int group = m_group->box->currentIndex();
    if (group >= 0 && size_t(group) < m_original.groups.size())
        data.group = m_original.groups[size_t(group)].id;
    data.customFields.clear();
    for (const CustomState& state : m_custom)
        data.customFields.push_back({state.key, state.value, state.isProtected});
    return data;
}

bool EntryEditor::hasChanges() const
{
    return data() != m_original;
}

std::vector<EditProblem> EntryEditor::problems() const
{
    return editProblems(data());
}

void EntryEditor::setOtpValid(bool valid)
{
    m_otpValid = valid;
    updateState();
}

void EntryEditor::setPassword(std::string password)
{
    m_password->field()->setText(std::move(password));
    updateState();
}

void EntryEditor::setPasswordRevealed(bool revealed)
{
    if (revealed == m_revealed)
        return;
    m_revealed = revealed;
    updateReveal();
}

void EntryEditor::updateReveal()
{
    TextField* field = m_password->field();
    field->setEchoMode(m_revealed ? TextField::EchoMode::Normal : TextField::EchoMode::Password);
    field->setFontFamily(m_revealed ? monospaceFamily() : std::string());
    m_reveal->setGlyph(m_revealed ? "conceal" : "reveal");
    m_reveal->setToolTip(m_revealed ? tr("Hide") : tr("Show"));
    m_password->requestLayout();
}

void EntryEditor::focusTitle()
{
    m_title->field()->setFocus(FocusReason::Other);
}

void EntryEditor::save()
{
    if (!problems().empty())
        return;
    saveRequested.emit(data());
}

void EntryEditor::requestCancel(std::function<void()> then)
{
    if (!hasChanges() || !window()) {
        cancelRequested.emit();
        if (then)
            then();
        return;
    }
    m_confirm = std::make_unique<ConfirmDialog>(window(), tr("Discard Changes?"),
                                                tr("Your changes to this entry will be lost."));
    m_confirm->setConfirmText(tr("Discard"));
    m_confirm->setCancelText(tr("Keep Editing"));
    m_confirm->setDestructive(true);
    m_confirm->onAccepted = [this, then = std::move(then)] {
        cancelRequested.emit();
        if (then)
            then();
    };
    m_confirm->show();
}

static std::string problemText(const EditProblem& problem, const EntryEditData& data)
{
    switch (problem.kind) {
    case EditProblem::Kind::TitleMissing:
        return tr("An entry needs a title.");
    case EditProblem::Kind::KeyEmpty:
        return tr("Every custom field needs a name.");
    case EditProblem::Kind::KeyDuplicate:
        return format(tr("Two fields are named “{name}”."), {{"name", data.customFields[size_t(problem.field)].key}});
    case EditProblem::Kind::KeyReserved:
        return format(tr("“{name}” is the name of a standard field."),
                      {{"name", data.customFields[size_t(problem.field)].key}});
    case EditProblem::Kind::TagInvalid:
        return format(tr("“{tag}” can’t be a tag: other apps would split it at the colon."),
                      {{"tag", data.tags[size_t(problem.field)]}});
    }
    return {};
}

void EntryEditor::updateState()
{
    const EntryEditData current = data();
    const std::vector<EditProblem> problems = editProblems(current);
    std::string fieldProblem;
    std::string tagProblem;
    for (CustomFieldRow* row : m_customRows)
        row->setProblem(false);
    for (const EditProblem& problem : problems) {
        if (problem.kind == EditProblem::Kind::TagInvalid) {
            if (tagProblem.empty())
                tagProblem = problemText(problem, current);
            continue;
        }
        if (problem.field < 0 || size_t(problem.field) >= m_customRows.size())
            continue;
        m_customRows[size_t(problem.field)]->setProblem(true);
        if (fieldProblem.empty())
            fieldProblem = problemText(problem, current);
    }
    m_fieldProblem->setText(fieldProblem);
    m_fieldProblem->setVisible(!fieldProblem.empty());
    m_tagProblem->setText(tagProblem);
    m_tagProblem->setVisible(!tagProblem.empty());
    m_tags->setProblem(!tagProblem.empty());
    const bool otpProblem = !m_otpValid && !current.otp.empty();
    m_otpProblem->setVisible(otpProblem);
    m_otp->setProblem(otpProblem);
    m_heading->save->setEnabled(problems.empty());
    const std::string title = current.title.empty() ? std::string(m_isNew ? tr("New Password") : tr("Untitled"))
                                                    : current.title;
    if (title != m_heading->title->text()) {
        m_heading->title->setText(title);
        m_heading->requestLayout();
    }
    m_column->requestLayout();
}

void EntryEditor::retranslate()
{
    if (!m_heading)
        return;
    m_heading->cancel->setText(tr("Cancel"));
    m_heading->save->setText(tr("Save"));
    if (m_delete)
        m_delete->link->setText(tr("Delete Password"));
    m_title->field()->setPlaceholder(tr("Required"));
    m_userName->field()->setPlaceholder(tr("Optional"));
    m_email->field()->setPlaceholder(tr("Optional"));
    m_password->field()->setPlaceholder(tr("Optional"));
    m_url->field()->setPlaceholder(tr("example.com"));
    m_otp->field()->setPlaceholder(tr("Setup key or otpauth:// link"));
    m_tags->field()->setPlaceholder(tr("Separated by commas"));
    m_notes->area()->setPlaceholder(tr("Add notes"));
    m_generate->setToolTip(tr("Generate Password"));
    m_otpProblem->setText(tr("This is not a setup key or an otpauth:// link."));
    for (CustomFieldRow* row : m_customRows) {
        row->keyField()->setPlaceholder(tr("Name"));
        row->valueField()->setPlaceholder(tr("Value"));
    }
    alignLabels();
    updateState();
}

bool EntryEditor::keyPress(const KeyEvent& event)
{
    if (event.key == key::Escape && event.modifiers == NoModifier) {
        requestCancel();
        return true;
    }
    if (event.key == key::letter('s') && event.modifiers == ControlModifier) {
        save();
        return true;
    }
    return false;
}

void EntryEditor::layout()
{
    m_backdrop->setBaseColor(ColorId::Background);
    m_scroll->setGeometry(localRect());
    m_backdrop->setGeometry({0, 0, geometry().width, metrics::headerHeight});
}

void EntryEditor::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
