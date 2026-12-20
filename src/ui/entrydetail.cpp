// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/entrydetail.h"

#include "ui/detailrows.h"
#include "ui/entryrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "base/locale.h"
#include "ui/button.h"
#include "ui/cell_layout.h"
#include "ui/color_provider.h"
#include "ui/header_backdrop.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/scroll_bar.h"
#include "ui/scroll_view.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>
#include <memory>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static std::string fieldLabel(const EntryDetailData::Field& field)
{
    switch (field.kind) {
    case EntryDetailData::Field::Kind::UserName:
        return tr("User Name");
    case EntryDetailData::Field::Kind::Password:
        return tr("Password");
    case EntryDetailData::Field::Kind::Url:
        return tr("Website");
    case EntryDetailData::Field::Kind::Custom:
        return field.key;
    }
    return field.key;
}

static std::string formattedTime(model::Time time)
{
    using cutefish::base::DateTime;
    using cutefish::base::Locale;
    return Locale::system().toString(DateTime::fromSecondsSinceEpoch(time), Locale::FormatType::Short);
}

// The entry's tile, its title and its website or user name, and Edit.
class TitleBlock : public View
{
public:
    explicit TitleBlock(const EntryDetailData& entry, std::function<void()> edit)
    {
        setName("detail:titleBlock");
        setLayoutHints(fillingWidth());
        m_tile = addChild<LetterTile>(metrics::detailTile);
        m_tile->setText(entry.title);
        m_title = addChild<Label>(entry.title.empty() ? std::string(tr("Untitled")) : entry.title);
        m_title->setName("detail:title");
        m_title->setFontSize(metrics::titleSize);
        m_title->setWeight(600);
        m_title->setWrap(true);
        m_title->setElide(Label::Elide::Right);
        // Measures the title's longest word, which a second line must hold
        // whole for the title to wrap rather than end early.
        m_longestWord = addChild<Label>(longestWord(m_title->text()));
        m_longestWord->setFontSize(metrics::titleSize);
        m_longestWord->setWeight(600);
        m_longestWord->setVisible(false);
        m_subtitle = addChild<Label>(subtitleOf(entry));
        m_subtitle->setName("detail:subtitle");
        m_subtitle->setFontSize(metrics::subtitleSize);
        m_subtitle->setColor(ColorId::DisabledText);
        m_subtitle->setElide(Label::Elide::Right);
        m_subtitle->setVisible(!m_subtitle->text().empty());
        m_edit = addChild<Button>(tr("Edit"));
        m_edit->setName("detail:edit");
        m_edit->onClicked = std::move(edit);
    }

    SizeF sizeHint() const override { return {0, metrics::detailTile}; }

    // A long title takes a second line rather than ending early.
    double heightForWidth(double width) const override
    {
        return std::max(metrics::detailTile, textHeight(textWidth(width)));
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const double tile = metrics::detailTile;
        // The tile and the text line up with the cards' text below.
        const double left = metrics::cardHorizontalPadding;
        m_tile->setGeometry({left, snap((height - tile) / 2, scale), tile, tile});
        const SizeF edit = m_edit->sizeHint();
        const double editWidth = std::ceil(edit.width);
        const double editX = snap(width - metrics::cardHorizontalPadding - editWidth, scale);
        m_edit->setGeometry({editX, snap((height - edit.height) / 2, scale), editWidth, edit.height});
        const double x = left + tile + metrics::rowSpacing;
        const double inner = textWidth(width);
        textHeight(inner);
        const double titleHeight = std::ceil(m_title->heightForWidth(inner));
        const double subtitleHeight = m_subtitle->isVisible() ? std::ceil(m_subtitle->sizeHint().height) : 0;
        const double top = snap((height - titleHeight - subtitleHeight) / 2, scale);
        m_title->setColor(ColorId::Text);
        m_title->setGeometry({x, top, inner, titleHeight});
        m_subtitle->setGeometry({x, top + titleHeight, inner, subtitleHeight});
    }

private:
    double textWidth(double width) const
    {
        const double x = metrics::cardHorizontalPadding + metrics::detailTile + metrics::rowSpacing;
        const double editX = width - metrics::cardHorizontalPadding - std::ceil(m_edit->sizeHint().width);
        return std::max(1.0, editX - metrics::rowSpacing - x);
    }

    double textHeight(double width) const
    {
        m_title->setMaximumLineCount(std::ceil(m_longestWord->sizeHint().width) <= width ? 2 : 1);
        const double subtitle = m_subtitle->isVisible() ? std::ceil(m_subtitle->sizeHint().height) : 0;
        return std::ceil(m_title->heightForWidth(width)) + subtitle;
    }

    static std::string longestWord(const std::string& text)
    {
        std::string longest;
        size_t start = 0;
        while (start <= text.size()) {
            const size_t end = std::min(text.find(' ', start), text.size());
            if (end - start > longest.size())
                longest = text.substr(start, end - start);
            start = end + 1;
        }
        return longest;
    }

    static std::string subtitleOf(const EntryDetailData& entry)
    {
        for (const EntryDetailData::Field& field : entry.fields) {
            if (field.kind == EntryDetailData::Field::Kind::Url)
                return urlHost(field.value);
        }
        for (const EntryDetailData::Field& field : entry.fields) {
            if (field.kind == EntryDetailData::Field::Kind::UserName)
                return field.value;
        }
        return {};
    }

    LetterTile* m_tile;
    Label* m_title;
    Label* m_longestWord;
    Label* m_subtitle;
    Button* m_edit;
};

// When the entry was made and last changed, and its deletion, quietly under
// the cards.
class DetailFooter : public View
{
public:
    DetailFooter(const EntryDetailData& entry, std::function<void()> remove)
    {
        setName("detail:footer");
        setLayoutHints(fillingWidth());
        std::string text;
        if (entry.created > 0)
            text = format(tr("Created {date}"), {{"date", formattedTime(entry.created)}});
        if (entry.modified > 0) {
            if (!text.empty())
                text += "\n";
            text += format(tr("Modified {date}"), {{"date", formattedTime(entry.modified)}});
        }
        m_dates = addChild<Label>(std::move(text));
        m_dates->setName("detail:dates");
        m_dates->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        m_dates->setColor(ColorId::DisabledText);
        m_dates->setWrap(true);
        m_dates->setVisible(!m_dates->text().empty());
        m_delete = addChild<LinkLabel>(tr("Delete Entry"));
        m_delete->setName("detail:delete");
        m_delete->label()->setColor(ColorId::DestructiveAction);
        m_delete->onClicked = std::move(remove);
    }

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double width) const override
    {
        const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
        double height = std::ceil(m_delete->sizeHint().height);
        if (m_dates->isVisible())
            height += std::ceil(m_dates->heightForWidth(inner)) + metrics::sectionLabelSpacing;
        return height;
    }

protected:
    void layout() override
    {
        const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
        double y = 0;
        if (m_dates->isVisible()) {
            const double height = std::ceil(m_dates->heightForWidth(inner));
            m_dates->setGeometry({metrics::cardHorizontalPadding, y, inner, height});
            y += height + metrics::sectionLabelSpacing;
        }
        const SizeF link = m_delete->sizeHint();
        m_delete->setGeometry({metrics::cardHorizontalPadding, y, std::min(inner, std::ceil(link.width)),
                               std::ceil(link.height)});
    }

private:
    Label* m_dates;
    LinkLabel* m_delete;
};

// A titled card, set tightly so the title reads as belonging to the card.
static ColumnLayout* addSection(ColumnLayout* column, const std::string& title)
{
    auto* section = column->addChild<ColumnLayout>();
    section->setSpacing(metrics::sectionLabelSpacing);
    section->setLayoutHints(fillingWidth());
    section->addChild<SectionLabel>(title);
    return section;
}

EntryDetail::EntryDetail()
{
    setName("detail");
    m_scroll = addChild<ScrollView>();
    m_scroll->setName("detail:scroll");
    m_scroll->setVerticalBarPadding(metrics::headerHeight + ScrollBar::inset, ScrollBar::inset);
    m_scroll->setBottomCornerRadius(Theme::current().windowRadius);
    m_column = m_scroll->setContent<ColumnLayout>();
    m_column->setSpacing(metrics::sectionSpacing);
    m_column->setPadding({metrics::pagePadding, metrics::headerHeight + metrics::pageTopMargin, metrics::pagePadding,
                          metrics::pagePadding});
    m_backdrop = addChild<HeaderBackdrop>(m_scroll);
    m_backdrop->setSeparatorVisible(false);
    m_empty = addChild<EmptyState>();
    m_empty->setName("detail:empty");
    m_empty->setTopInset(metrics::headerHeight);
    retranslate();
    rebuild();
}

EntryDetail::~EntryDetail() = default;

void EntryDetail::setEntry(std::optional<EntryDetailData> entry)
{
    const bool another = !entry || !m_entry || entry->uuid != m_entry->uuid;
    if (another) {
        m_revealed.clear();
        m_code.clear();
        m_fraction = 0;
    }
    m_entry = std::move(entry);
    rebuild();
    if (another)
        m_scroll->setScrollPosition({0, 0});
}

void EntryDetail::setVerificationCode(std::string code, double fractionRemaining)
{
    m_code = std::move(code);
    m_fraction = fractionRemaining;
    if (m_codeRow)
        m_codeRow->setCode(m_code, m_fraction);
}

bool EntryDetail::isRevealed(const std::string& fieldKey) const
{
    return m_revealed.contains(fieldKey);
}

void EntryDetail::setRevealed(const std::string& fieldKey, bool revealed)
{
    if (revealed)
        m_revealed.insert(fieldKey);
    else
        m_revealed.erase(fieldKey);
    for (FieldRow* row : m_fieldRows) {
        if (row->key() == fieldKey)
            row->setRevealed(revealed);
    }
}

void EntryDetail::retranslate()
{
    m_empty->setTexts(tr("No Item Selected"), {});
    if (m_entry)
        rebuild();
}

void EntryDetail::rebuild()
{
    // A button inside the old content may be what asked for the new one; the
    // old views go once the event is done with them.
    std::vector<std::shared_ptr<View>> old;
    while (!m_column->children().empty())
        old.push_back(m_column->takeChild(m_column->children().front().get()));
    if (!old.empty()) {
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([old = std::move(old)] {});
    }
    m_fieldRows.clear();
    m_codeRow = nullptr;

    m_empty->setVisible(!m_entry);
    m_scroll->setVisible(m_entry.has_value());
    if (!m_entry) {
        requestLayout();
        return;
    }
    const EntryDetailData& entry = *m_entry;
    m_column->addChild<TitleBlock>(entry, [this] { editRequested.emit(); });

    std::vector<CardRow*> rows;
    Card* fields = nullptr;
    const auto card = [&] {
        if (!fields) {
            fields = m_column->addChild<Card>();
            fields->setName("detail:fields");
        }
        return fields;
    };
    const auto addCode = [&] {
        m_codeRow = card()->addChild<CodeRow>(tr("Verification Code"));
        m_codeRow->setCode(m_code, m_fraction);
        m_codeRow->onCopy = [this] { copyVerificationCodeRequested.emit(); };
        rows.push_back(m_codeRow);
    };
    bool codeAdded = false;
    for (const EntryDetailData::Field& field : entry.fields) {
        // The code follows the password, or comes first among the others.
        if (entry.hasVerificationCode && !codeAdded && field.kind != EntryDetailData::Field::Kind::UserName
            && field.kind != EntryDetailData::Field::Kind::Password) {
            addCode();
            codeAdded = true;
        }
        FieldRow* row = card()->addChild<FieldRow>(field.key, fieldLabel(field), field.value, field.isProtected);
        row->setRevealed(m_revealed.contains(field.key));
        const std::string key = field.key;
        row->onCopy = [this, key] { copyRequested.emit(key); };
        row->onRevealToggled = [this, key](bool revealed) {
            if (revealed)
                m_revealed.insert(key);
            else
                m_revealed.erase(key);
        };
        if (field.kind == EntryDetailData::Field::Kind::Url) {
            row->setOpenable(true);
            const std::string url = field.value;
            row->onOpen = [this, url] { openUrlRequested.emit(url); };
        }
        m_fieldRows.push_back(row);
        rows.push_back(row);
    }
    if (entry.hasVerificationCode && !codeAdded)
        addCode();
    if (!rows.empty())
        rows.back()->setSeparatorVisible(false);

    if (!entry.notes.empty()) {
        ColumnLayout* section = addSection(m_column, tr("Notes"));
        section->addChild<NotesCard>(entry.notes);
    }

    if (!entry.attachments.empty()) {
        ColumnLayout* section = addSection(m_column, tr("Attachments"));
        Card* attachments = section->addChild<Card>();
        attachments->setName("detail:attachments");
        AttachmentRow* last = nullptr;
        for (const EntryDetailData::Attachment& attachment : entry.attachments) {
            const std::string size = cutefish::base::Locale::system().formattedDataSize(int64_t(attachment.size), 1);
            last = attachments->addChild<AttachmentRow>(attachment.name, size);
            const std::string name = attachment.name;
            last->onSave = [this, name] { saveAttachmentRequested.emit(name); };
        }
        last->setSeparatorVisible(false);
    }

    m_column->addChild<DetailFooter>(entry, [this] { deleteRequested.emit(); });
    m_column->requestLayout();
    requestLayout();
}

void EntryDetail::layout()
{
    m_backdrop->setBaseColor(ColorId::Background);
    m_scroll->setGeometry(localRect());
    m_empty->setGeometry(localRect());
    m_backdrop->setGeometry({0, 0, geometry().width, metrics::headerHeight});
}

void EntryDetail::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
