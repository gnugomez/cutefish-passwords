// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/copying.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/clipboard_guard.h"
#include "app/session.h"

namespace passwords::shell {

std::optional<std::string> copyEntryField(Services& services, const model::Uuid& uuid, const std::string& key)
{
    if (services.session.state() != app::State::Unlocked)
        return std::nullopt;
    const model::Entry* entry = services.session.findEntry(uuid);
    if (!entry)
        return std::nullopt;
    const model::StringField* field = entry->field(key);
    if (!field || field->value.empty())
        return std::nullopt;
    const bool secret = field->isProtected || key == model::fields::Password;
    if (secret)
        services.clipboard.copySecret(field->value);
    else
        services.clipboard.copyPlain(field->value);
    return copiedText(key, secret, services.clipboard.clearAfterSeconds());
}

std::optional<std::string> copyVerificationCode(Services& services, const model::Uuid& uuid)
{
    if (services.session.state() != app::State::Unlocked)
        return std::nullopt;
    std::optional<app::OneTimeCode> code = services.session.oneTimeCode(uuid);
    if (!code || code->code.empty())
        return std::nullopt;
    services.clipboard.copySecret(std::move(code->code));
    return codeCopiedText(services.clipboard.clearAfterSeconds());
}

} // namespace passwords::shell
