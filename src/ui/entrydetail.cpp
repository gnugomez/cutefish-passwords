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
#include "ui/cell_layout.h"
#include "ui/color_provider.h"
#include "ui/header_backdrop.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/menu.h"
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
using cutefish::i18n::trn;

namespace passwords::ui {

// The placeholder while nothing is selected.
static constexpr double kEmptyGlyph = 44;
static constexpr double kEmptyTextWidth = 280;

static std::string fieldLabel(const EntryDetailData::Field& field)
{
    switch (field.kind) {
    case EntryDetailData::Field::Kind::UserName:
        return tr("User Name");
    case EntryDetailData::Field::Kind::Email:
        return tr("Email");
    case EntryDetailData::Field::Kind::Password:
        return tr("Password");
    case EntryDetailData::Field::Kind::Url:
    case EntryDetailData::Field::Kind::ExtraUrl:
        return tr("Website");
    case EntryDetailData::Field::Kind::Custom:
        return field.key;
    }
    return field.key;
}

static std::string formattedDate(model::Time time)
{
    using cutefish::base::DateTime;
    using cutefish::base::Locale;
    return Locale::system().toString(DateTime::fromSecondsSinceEpoch(time).date, Locale::FormatType::Short);
}

static std::string copyText(const EntryDetailData::Field& field)
{
    switch (field.kind) {
    case EntryDetailData::Field::Kind::UserName:
        return tr("Copy User Name");
    case EntryDetailData::Field::Kind::Email:
        return tr("Copy Email Address");
    case EntryDetailData::Field::Kind::Password:
        return tr("Copy Password");
    case EntryDetailData::Field::Kind::Url:
    case EntryDetailData::Field::Kind::ExtraUrl:
        return tr("Copy Website");
    case EntryDetailData::Field::Kind::Custom:
        return format(tr("Copy “{field}”"), {{"field", field.key}});
    }
    return tr("Copy");
}

static bool isWebsite(const EntryDetailData::Field& field)
{
    return field.kind == EntryDetailData::Field::Kind::Url || field.kind == EntryDetailData::Field::Kind::ExtraUrl;
}

// Why the password should be changed, after the heading.
static std::string recommendationText(const EntryDetailData& entry)
{
    if (entry.weakPassword && entry.reusedBy > 0)
        return trn("This password is easy to guess, and you use it for {n} other item too. Use a strong password "
                   "of its own for each account.",
                   "This password is easy to guess, and you use it for {n} other items too. Use a strong password "
                   "of its own for each account.",
                   uint64_t(entry.reusedBy));
    if (entry.reusedBy > 0)
        return trn("You use this password for {n} other item too. Use a password of its own for each account.",
                   "You use this password for {n} other items too. Use a password of its own for each account.",
                   uint64_t(entry.reusedBy));
    return tr("This password is easy to guess. Passwords can generate a strong one when you change it.");
}

// The entry's tile, its title and when it was last changed, and the star at
// its end; Edit, or Recover for an entry in Deleted, is in the window's header.
class TitleBlock : public View
{
public:
    TitleBlock(const EntryDetailData& entry, std::function<void()> favourite)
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
        // The title as two lines take it, measured without touching the
        // title itself, whose line count only layout() sets.
        m_twoLines = addChild<Label>(m_title->text());
        m_twoLines->setFontSize(metrics::titleSize);
        m_twoLines->setWeight(600);
        m_twoLines->setWrap(true);
        m_twoLines->setElide(Label::Elide::Right);
        m_twoLines->setMaximumLineCount(2);
        m_twoLines->setVisible(false);
        m_title->setMaximumLineCount(1);
        m_subtitle = addChild<Label>(subtitleOf(entry));
        m_subtitle->setName("detail:subtitle");
        m_subtitle->setFontSize(metrics::subtitleSize);
        m_subtitle->setColor(ColorId::DisabledText);
        m_subtitle->setElide(Label::Elide::Right);
        m_subtitle->setVisible(!m_subtitle->text().empty());
        m_favourite = addChild<GlyphButton>(entry.favourite ? "favourite-filled" : "favourite");
        m_favourite->setName("detail:favourite");
        m_favourite->setToolTip(entry.favourite ? tr("Remove from Favorites") : tr("Add to Favorites"));
        m_favourite->setColor(entry.favourite ? std::optional<ColorRecipe>(PasswordsColor::CategoryFavourites)
                                              : std::optional<ColorRecipe>(ColorId::DisabledText));
        m_favourite->setVisible(!entry.inRecentlyDeleted);
        m_favourite->onClicked = std::move(favourite);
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
        if (m_favourite->isVisible()) {
            // The glyph, not its plate, keeps the padding.
            const SizeF star = m_favourite->sizeHint();
            m_favourite->setGeometry({snap(width - metrics::cardHorizontalPadding + kStarInset - star.width, scale),
                                      snap((height - star.height) / 2, scale), star.width, star.height});
        }
        const double x = left + tile + metrics::rowSpacing;
        const double inner = textWidth(width);
        m_title->setMaximumLineCount(wrapsAt(inner) ? 2 : 1);
        const double titleHeight = titleHeightAt(inner);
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
        double end = width - metrics::cardHorizontalPadding;
        if (m_favourite->isVisible())
            end -= m_favourite->sizeHint().width - kStarInset + metrics::rowSpacing;
        return std::max(1.0, end - x);
    }

    // A second line only when it holds the longest word whole.
    bool wrapsAt(double width) const { return std::ceil(m_longestWord->sizeHint().width) <= width; }

    double titleHeightAt(double width) const
    {
        return std::ceil(wrapsAt(width) ? m_twoLines->heightForWidth(width) : m_longestWord->sizeHint().height);
    }

    double textHeight(double width) const
    {
        const double subtitle = m_subtitle->isVisible() ? std::ceil(m_subtitle->sizeHint().height) : 0;
        return titleHeightAt(width) + subtitle;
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
        if (entry.modified <= 0)
            return {};
        return format(tr("Last modified {date}"), {{"date", formattedDate(entry.modified)}});
    }

    LetterTile* m_tile;
    Label* m_title;
    Label* m_longestWord;
    Label* m_twoLines;
    static constexpr double kStarInset = (metrics::glyphButton - metrics::rowGlyph) / 2;

    Label* m_subtitle;
    GlyphButton* m_favourite;
};

// An entry in Deleted: deleting it for good, quietly under the cards.
class DetailFooter : public View
{
public:
    explicit DetailFooter(std::function<void()> remove)
    {
        setName("detail:footer");
        setLayoutHints(fillingWidth());
        m_delete = addChild<LinkLabel>(tr("Delete Permanently…"));
        m_delete->setName("detail:delete");
        m_delete->label()->setColor(ColorId::DestructiveAction);
        m_delete->onClicked = std::move(remove);
    }

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double) const override { return std::ceil(m_delete->sizeHint().height); }

protected:
    void layout() override
    {
        const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
        const SizeF link = m_delete->sizeHint();
        m_delete->setGeometry({metrics::cardHorizontalPadding, 0, std::min(inner, std::ceil(link.width)),
                               std::ceil(link.height)});
    }

private:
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
    m_empty->setGlyph("all-items", kEmptyGlyph);
    m_empty->setTextWidth(kEmptyTextWidth);
    m_empty->glyph()->setName("detail:emptyIcon");
    m_empty->title()->setName("detail:emptyTitle");
    m_empty->note()->setName("detail:emptyText");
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
    if (onEntryChanged)
        onEntryChanged();
}

void EntryDetail::requestEdit()
{
    if (!m_entry)
        return;
    if (m_entry->inRecentlyDeleted)
        recoverRequested.emit();
    else
        editRequested.emit();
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
    m_empty->setTexts(tr("No Item Selected"), tr("Select an item to see its details, or add one with the + button."));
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
    m_column->addChild<TitleBlock>(entry, [this] {
        if (m_entry)
            favouriteRequested.emit(!m_entry->favourite);
    });

    if ((entry.weakPassword || entry.reusedBy > 0) && !entry.inRecentlyDeleted) {
        auto* card = m_column->addChild<RecommendationCard>(tr("This password should be changed."),
                                                            recommendationText(entry), tr("Change Password…"));
        card->onAction = [this] { editRequested.emit(); };
        card->setSecondaryAction(tr("Hide Recommendation"), [this] { hideRecommendationRequested.emit(); });
    }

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
    const auto addPasskey = [&] {
        const EntryDetailData::Passkey& passkey = *entry.passkey;
        const std::string created = passkey.created > 0
                                        ? format(tr("Created {date}"), {{"date", formattedDate(passkey.created)}})
                                        : std::string(tr("Saved"));
        FieldRow* row = card()->addChild<FieldRow>(std::string(kPasskeyRowKey), tr("Passkey"), created, false);
        row->setToolTip(format(tr("{user} on {site}"), {{"user", passkey.userName}, {"site", passkey.site}}));
        row->onClicked = [this](PointF position) { openPasskeyMenu(position); };
        rows.push_back(row);
        // The passkey's account and site, when the rows above do not say them.
        const auto shows = [&entry](EntryDetailData::Field::Kind kind, const std::string& value) {
            return std::any_of(entry.fields.begin(), entry.fields.end(), [&](const EntryDetailData::Field& field) {
                return field.kind == kind
                       && (field.value == value || (isWebsite(field) && urlHost(field.value) == urlHost(value)));
            });
        };
        if (!passkey.userName.empty() && !shows(EntryDetailData::Field::Kind::UserName, passkey.userName))
            rows.push_back(card()->addChild<InfoRow>("passkeyUser", tr("Passkey User Name"), passkey.userName));
        if (!shows(EntryDetailData::Field::Kind::Url, passkey.site)
            && !shows(EntryDetailData::Field::Kind::ExtraUrl, passkey.site))
            rows.push_back(card()->addChild<InfoRow>("passkeySite", tr("Passkey Website"), passkey.site));
    };
    bool codeAdded = false;
    bool passkeyAdded = false;
    for (const EntryDetailData::Field& field : entry.fields) {
        using Kind = EntryDetailData::Field::Kind;
        // The passkey follows the password, or takes its place.
        if (entry.passkey && !passkeyAdded && field.kind != Kind::UserName && field.kind != Kind::Email
            && field.kind != Kind::Password) {
            addPasskey();
            passkeyAdded = true;
        }
        // The code follows the password, or comes first among the others.
        if (entry.hasVerificationCode && !codeAdded && field.kind != Kind::UserName && field.kind != Kind::Email
            && field.kind != Kind::Password) {
            addCode();
            codeAdded = true;
        }
        // A website shows its host; the whole address is in the tooltip, and
        // the menu copies and opens it.
        const bool url = isWebsite(field);
        FieldRow* row = card()->addChild<FieldRow>(field.key, fieldLabel(field), url ? urlHost(field.value) : field.value,
                                                   field.isProtected);
        if (url)
            row->setToolTip(field.value);
        row->setRevealed(m_revealed.contains(field.key));
        const std::string key = field.key;
        row->onClicked = [this, key](PointF position) { openFieldMenu(key, position); };
        m_fieldRows.push_back(row);
        rows.push_back(row);
    }
    if (entry.passkey && !passkeyAdded)
        addPasskey();
    if (entry.hasVerificationCode && !codeAdded)
        addCode();
    if (!entry.group.empty())
        rows.push_back(card()->addChild<InfoRow>("group", tr("Group"), entry.group));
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

    if (entry.appsWithAccess) {
        ColumnLayout* section = addSection(m_column, tr("Apps with Access"));
        if (!entry.appsWithAccess->empty()) {
            Card* apps = section->addChild<Card>();
            apps->setName("detail:apps");
            AppAccessRow* last = nullptr;
            for (size_t i = 0; i < entry.appsWithAccess->size(); ++i) {
                const EntryDetailData::AppAccess& app = (*entry.appsWithAccess)[i];
                last = apps->addChild<AppAccessRow>(i, app.name, app.detail, app.readOnly);
                const std::string key = app.key;
                last->onRemove = [this, key] { removeAppAccessRequested.emit(key); };
            }
            last->setSeparatorVisible(false);
        }
        Footnote* note = section->addChild<Footnote>(entry.appsWithAccess->empty()
                                                         ? std::string(tr("Every app asks before it uses this item."))
                                                         : std::string(tr("Other apps ask before they use this item.")));
        note->setName("detail:appsNote");
    }

    if (entry.inRecentlyDeleted)
        m_column->addChild<DetailFooter>([this] { deleteRequested.emit(); });
    m_column->requestLayout();
    requestLayout();
}

void EntryDetail::openFieldMenu(const std::string& key, PointF position)
{
    if (!m_entry || !window())
        return;
    const auto field = std::find_if(m_entry->fields.begin(), m_entry->fields.end(),
                                    [&key](const EntryDetailData::Field& item) { return item.key == key; });
    if (field == m_entry->fields.end())
        return;
    m_menu = std::make_unique<Menu>();
    m_menu->addItem(copyText(*field), [this, key] { copyRequested.emit(key); });
    if (field->isProtected) {
        const bool revealed = isRevealed(key);
        const bool password = field->kind == EntryDetailData::Field::Kind::Password;
        const std::string text = revealed ? (password ? tr("Hide Password") : tr("Hide"))
                                          : (password ? tr("Show Password") : tr("Show"));
        m_menu->addItem(text, [this, key, revealed] { setRevealed(key, !revealed); });
    }
    if (isWebsite(*field)) {
        const std::string url = field->value;
        m_menu->addItem(tr("Open Website"), [this, url] { openUrlRequested.emit(url); });
    }
    m_menu->popupAt(window(), position);
}

void EntryDetail::openPasskeyMenu(PointF position)
{
    if (!m_entry || !window())
        return;
    m_menu = std::make_unique<Menu>();
    const size_t remove = m_menu->addItem(tr("Delete Passkey…"), [this] { deletePasskeyRequested.emit(); });
    m_menu->setItemEnabled(remove, !m_entry->inRecentlyDeleted);
    m_menu->popupAt(window(), position);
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
