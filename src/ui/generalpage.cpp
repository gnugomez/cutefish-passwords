// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "base/locale.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::ui {

static constexpr double kDatabaseBadge = 48;

// The database at the top of the page: its badge, its name large, the
// path under it and a line of what the file is, and Show in Files at the
// end.
class DatabaseCard : public View
{
public:
    DatabaseCard()
    {
        setName("preferences:database");
        setLayoutHints(fillingWidth());
        badge = addChild<Badge>("settings-general", PasswordsColor::SettingsGeneral, kDatabaseBadge, 28);
        name = addChild<Label>();
        name->setName("preferences:databaseName");
        name->setWeight(600);
        name->setFontSize(metrics::points(11));
        name->setElide(Label::Elide::Right);
        path = addChild<Label>();
        path->setName("preferences:path");
        path->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        path->setElide(Label::Elide::Middle);
        summary = addChild<Label>();
        summary->setName("preferences:databaseSummary");
        summary->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        summary->setElide(Label::Elide::Right);
        reveal = addChild<Button>();
        reveal->setName("preferences:revealDatabase");
    }

    Badge* badge;
    Label* name;
    Label* path;
    Label* summary;
    Button* reveal;

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double) const override
    {
        const double text = std::ceil(name->sizeHint().height) + 2 + std::ceil(path->sizeHint().height)
                            + (summary->text().empty() ? 0 : std::ceil(summary->sizeHint().height));
        return snapUp(std::max(kDatabaseBadge, text) + 2 * metrics::cardHorizontalPadding, scaleOf(this));
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double padding = metrics::cardHorizontalPadding;
        const double width = geometry().width;
        const double height = geometry().height;
        badge->setGeometry({padding, snap((height - kDatabaseBadge) / 2, scale), kDatabaseBadge, kDatabaseBadge});
        double end = width - padding;
        if (reveal->isVisible()) {
            const SizeF size = reveal->sizeHint();
            const double buttonWidth = std::ceil(size.width);
            reveal->setGeometry({snap(end - buttonWidth, scale), snap((height - size.height) / 2, scale), buttonWidth,
                                 size.height});
            end -= buttonWidth + metrics::rowSpacing;
        }
        const double x = padding + kDatabaseBadge + metrics::rowSpacing;
        const double inner = std::max(0.0, end - x);
        const double nameHeight = std::ceil(name->sizeHint().height);
        const double pathHeight = std::ceil(path->sizeHint().height);
        const double summaryHeight = summary->text().empty() ? 0 : std::ceil(summary->sizeHint().height);
        double y = snap((height - nameHeight - 2 - pathHeight - summaryHeight) / 2, scale);
        name->setColor(ColorId::Text);
        path->setColor(ColorId::DisabledText);
        summary->setColor(ColorId::DisabledText);
        name->setGeometry({x, y, inner, nameHeight});
        y += nameHeight + 2;
        path->setGeometry({x, y, inner, pathHeight});
        summary->setGeometry({x, y + pathHeight, inner, summaryHeight});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
    }
};

GeneralPage::GeneralPage(SettingsContext& context)
    : SettingsPage(context, "page:general")
{
    m_database = add<DatabaseCard>();
    m_database->reveal->onClicked = [this] { m_context.revealDatabaseRequested.emit(); };

    m_detailsLabel = add<SectionLabel>();
    m_details = add<Card>();
    m_format = valueLabel(m_details->addChild<SettingRow>(std::string()), "preferences:format");
    m_cipher = valueLabel(m_details->addChild<SettingRow>(std::string()), "preferences:cipher");
    m_kdf = valueLabel(m_details->addChild<SettingRow>(std::string()), "preferences:kdf");
    auto* contents = m_details->addChild<SettingRow>(std::string());
    contents->setSeparatorVisible(false);
    m_contents = valueLabel(contents, "preferences:contents");
    m_lockedNote = add<Footnote>();
    m_lockedNote->setName("preferences:lockedNote");

    m_otherLabel = add<SectionLabel>();
    auto* actions = add<Card>();
    m_change = actions->addChild<DetailRow>("preferences:change");
    m_change->button()->onClicked = [this] { m_context.changeDatabaseRequested.emit(); };
    m_create = actions->addChild<DetailRow>("preferences:newDatabase");
    m_create->setSeparatorVisible(false);
    m_create->button()->onClicked = [this] { m_context.newDatabaseRequested.emit(); };
    m_syncNote = add<Footnote>();
    m_syncNote->setName("preferences:syncNote");
    retranslate();
}

std::string GeneralPage::title() const
{
    return tr("General");
}

static std::string savedText(int64_t seconds)
{
    using cutefish::base::DateTime;
    using cutefish::base::Locale;
    return Locale::system().toString(DateTime::fromSecondsSinceEpoch(seconds), Locale::FormatType::Short);
}

void GeneralPage::update()
{
    const PreferencesData& data = m_context.data;
    const DatabaseInfo& info = data.database;
    const bool database = !data.databasePath.empty();
    m_database->name->setText(database ? (info.name.empty() ? data.databasePath : info.name)
                                       : std::string(tr("No Database")));
    m_database->path->setText(database ? data.databasePath : std::string(tr("None")));
    std::string summary;
    if (database && info.sizeBytes) {
        summary = byteSizeText(*info.sizeBytes);
        if (info.modified)
            summary = format(tr("{size}, saved {date}"), {{"size", summary}, {"date", savedText(*info.modified)}});
    } else if (database) {
        summary = tr("The file can’t be read now.");
    }
    m_database->summary->setText(summary);
    m_database->reveal->setVisible(database && data.canRevealDatabase);
    m_database->requestLayout();

    m_format->setText(info.format);
    m_cipher->setText(info.cipher);
    const cutefish::base::Locale& locale = cutefish::base::Locale::system();
    if (info.keyDerivation == "AES-KDF") {
        m_kdf->setText(format(trn("{kdf}, {count} round", "{kdf}, {count} rounds", info.kdfIterations),
                              {{"kdf", info.keyDerivation}, {"count", locale.toString(int64_t(info.kdfIterations))}}));
    } else {
        const std::string memory =
            info.kdfMemoryBytes >= (1u << 20)
                ? format(tr("{count} MiB"), {{"count", locale.toString(int64_t(info.kdfMemoryBytes >> 20))}})
                : format(tr("{count} KiB"), {{"count", locale.toString(int64_t(info.kdfMemoryBytes >> 10))}});
        m_kdf->setText(format(trn("{kdf}, {memory}, {count} pass", "{kdf}, {memory}, {count} passes",
                                  info.kdfIterations),
                              {{"kdf", info.keyDerivation},
                               {"memory", memory},
                               {"count", locale.toString(int64_t(info.kdfIterations))}}));
    }
    const std::string entries = format(trn("{count} item", "{count} items", info.entries),
                                       {{"count", locale.toString(int64_t(info.entries))}});
    const std::string groups = format(trn("{count} group", "{count} groups", info.groups),
                                      {{"count", locale.toString(int64_t(info.groups))}});
    m_contents->setText(format(tr("{entries} in {groups}"), {{"entries", entries}, {"groups", groups}}));
    const bool details = database && info.unlocked;
    m_detailsLabel->setVisible(database);
    m_details->setVisible(details);
    m_lockedNote->setVisible(database && !details);

    m_change->title()->setText(database ? tr("Open Another Database") : tr("Open a Database"));
    m_change->button()->setText(database ? tr("Change…") : tr("Open…"));
    m_syncNote->setVisible(true);
    relayout();
}

void GeneralPage::retranslate()
{
    m_database->reveal->setText(tr("Show in Files"));
    m_detailsLabel->label()->setText(tr("Encryption"));
    static_cast<SettingRow*>(m_format->parent())->label()->setText(tr("Format"));
    static_cast<SettingRow*>(m_cipher->parent())->label()->setText(tr("Cipher"));
    static_cast<SettingRow*>(m_kdf->parent())->label()->setText(tr("Key Derivation"));
    static_cast<SettingRow*>(m_contents->parent())->label()->setText(tr("Contents"));
    m_lockedNote->setText(tr("Unlock the database to see how it is encrypted and what it holds."));
    m_otherLabel->label()->setText(tr("Other Databases"));
    m_change->detail()->setText(tr("Passwords works with one database at a time. The one open now stays as it is."));
    m_create->title()->setText(tr("New Database"));
    m_create->detail()->setText(tr("Make an empty database file, with a password of its own, and switch to it."));
    m_create->button()->setText(tr("New…"));
    m_syncNote->setText(tr("The database is a single file. To use it on other devices, keep it in a folder that a "
                           "sync service carries, and open the same file there with any app that reads KDBX."));
    update();
}

} // namespace passwords::ui
