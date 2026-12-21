// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "base/locale.h"
#include "ui/button.h"
#include "ui/label.h"
#include "ui/text_field.h"

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::ui {

static std::string trimmed(const std::string& text)
{
    const size_t first = text.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const size_t last = text.find_last_not_of(" \t");
    return text.substr(first, last - first + 1);
}

DatabaseGeneralPage::DatabaseGeneralPage(SettingsContext& context)
    : SettingsPage(context, "page:database")
{
    m_nameLabel = add<SectionLabel>();
    m_nameCard = add<FormCard>();
    m_name = m_nameCard->addChild<TextFormRow>(std::string());
    m_name->setSeparatorVisible(false);
    m_name->field()->setName("preferences:databaseNameField");
    m_name->field()->onEditingFinished = [this] { rename(); };
    m_nameNote = add<Footnote>();

    m_fileLabel = add<SectionLabel>();
    auto* fileCard = add<Card>();
    auto* location = fileCard->addChild<DetailRow>("preferences:revealFile");
    location->detail()->setName("preferences:file");
    location->setDetailIsPath(true);
    location->button()->onClicked = [this] { m_context.revealDatabaseRequested.emit(); };
    m_file = location->detail();
    m_size = valueLabel(fileCard->addChild<SettingRow>(std::string()), "preferences:size");
    auto* saved = fileCard->addChild<SettingRow>(std::string());
    saved->setSeparatorVisible(false);
    m_saved = valueLabel(saved, "preferences:saved");

    m_detailsLabel = add<SectionLabel>();
    auto* details = add<Card>();
    m_format = valueLabel(details->addChild<SettingRow>(std::string()), "preferences:format");
    m_cipher = valueLabel(details->addChild<SettingRow>(std::string()), "preferences:cipher");
    m_kdf = valueLabel(details->addChild<SettingRow>(std::string()), "preferences:kdf");
    auto* contents = details->addChild<SettingRow>(std::string());
    contents->setSeparatorVisible(false);
    m_contents = valueLabel(contents, "preferences:contents");
    retranslate();
}

std::string DatabaseGeneralPage::title() const
{
    return tr("General");
}

void DatabaseGeneralPage::rename()
{
    const std::string name = trimmed(m_name->field()->text());
    if (name.empty()) {
        m_name->field()->setText(m_context.data.database.databaseName);
        return;
    }
    if (name != m_context.data.database.databaseName)
        m_context.renameDatabaseRequested.emit(name);
}

void DatabaseGeneralPage::update()
{
    const PreferencesData& data = m_context.data;
    const DatabaseInfo& info = data.database;
    if (!m_name->field()->hasFocus() && m_name->field()->text() != info.databaseName)
        m_name->field()->setText(info.databaseName);

    m_file->setText(data.databasePath);
    auto* location = static_cast<DetailRow*>(m_file->parent());
    location->button()->setVisible(data.canRevealDatabase);
    location->requestLayout();
    m_size->setText(info.sizeBytes ? byteSizeText(*info.sizeBytes) : std::string(tr("Unknown")));
    m_saved->setText(info.modified ? savedDateText(*info.modified) : std::string(tr("Unknown")));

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
    relayout();
}

void DatabaseGeneralPage::retranslate()
{
    m_nameLabel->label()->setText(tr("Database"));
    m_name->label()->setText(tr("Name"));
    m_name->field()->setPlaceholder(tr("Database Name"));
    m_nameNote->setText(tr("Saved in the database, so that other apps that open it show the same name."));
    m_fileLabel->label()->setText(tr("File"));
    auto* location = static_cast<DetailRow*>(m_file->parent());
    location->title()->setText(tr("Location"));
    location->button()->setText(tr("Show in Files"));
    static_cast<SettingRow*>(m_size->parent())->label()->setText(tr("Size"));
    static_cast<SettingRow*>(m_saved->parent())->label()->setText(tr("Last Saved"));
    m_detailsLabel->label()->setText(tr("Encryption"));
    static_cast<SettingRow*>(m_format->parent())->label()->setText(tr("Format"));
    static_cast<SettingRow*>(m_cipher->parent())->label()->setText(tr("Cipher"));
    static_cast<SettingRow*>(m_kdf->parent())->label()->setText(tr("Key Derivation"));
    static_cast<SettingRow*>(m_contents->parent())->label()->setText(tr("Contents"));
    update();
}

} // namespace passwords::ui
