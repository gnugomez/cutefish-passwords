// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

PairingsPage::PairingsPage(SettingsContext& context)
    : SettingsPage(context, "page:database-browsers")
{
    m_label = add<SectionLabel>();
    m_card = add<Card>();
    m_card->setName("preferences:pairings");
    m_empty = add<Card>();
    auto* none = m_empty->addChild<DetailRow>("preferences:noPairingsButton");
    none->setName("preferences:noPairings");
    none->setSeparatorVisible(false);
    none->button()->setVisible(false);
    m_note = add<Footnote>();
    m_note->setName("preferences:pairingsNote");
    retranslate();
}

std::string PairingsPage::title() const
{
    return tr("Browsers");
}

void PairingsPage::rebuild()
{
    for (DetailRow* row : m_rows)
        removeLater(m_card, row);
    m_rows.clear();
    m_shown = data().pairings;
    for (size_t i = 0; i < m_shown.size(); ++i) {
        const std::string name = m_shown[i];
        auto* row = m_card->addChild<DetailRow>("preferences:pairing:" + name);
        row->title()->setText(name);
        row->button()->setText(tr("Remove…"));
        row->setSeparatorVisible(i + 1 < m_shown.size());
        row->button()->onClicked = [this, name] { m_context.forgetPairingRequested.emit(name); };
        m_rows.push_back(row);
    }
}

void PairingsPage::update()
{
    if (data().pairings != m_shown)
        rebuild();
    const bool any = !m_shown.empty();
    m_card->setVisible(any);
    m_note->setVisible(any);
    m_empty->setVisible(!any);
    m_card->requestLayout();
    relayout();
}

void PairingsPage::retranslate()
{
    m_label->label()->setText(tr("Paired with This Database"));
    auto* none = static_cast<DetailRow*>(m_empty->children().front().get());
    none->title()->setText(tr("No Paired Browsers"));
    none->detail()->setText(tr("A browser pairs with the database when its extension first connects to "
                               "Passwords."));
    m_note->setText(tr("A paired browser asks for logins without pairing again. Removing one makes it ask to pair "
                       "the next time it connects. The pairings are kept in the database, so they travel with it."));
    m_shown.clear();
    rebuild();
    update();
}

} // namespace passwords::ui
