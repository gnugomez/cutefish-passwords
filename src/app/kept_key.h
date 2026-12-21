// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace passwords::app {

// Holds one secret while the database is locked, for unlocking with the
// system's authentication: encrypted in this process's memory under a key
// that is kept outside it, so that the secret alone, found in memory or
// swap, is no use.
class KeptKeyStore
{
public:
    virtual ~KeptKeyStore() = default;

    // Whether anything can be kept at all.
    virtual bool isAvailable() const = 0;
    // Replaces what is held; false, holding nothing, when it cannot.
    virtual bool keep(std::string_view secret) = 0;
    // The secret, which the caller wipes; nullopt when nothing is held or
    // it no longer decrypts.
    virtual std::optional<std::string> read() const = 0;
    // Wipes what is held, the outside key included.
    virtual void forget() = 0;
    virtual bool holdsSecret() const = 0;
};

// The secret sealed with ChaCha20-Poly1305 under a random key held in the
// kernel's keyring of this process, which only this process possesses and
// which a child process or another program does not inherit. Unavailable
// where the kernel offers no such keyring.
std::unique_ptr<KeptKeyStore> kernelKeyringStore();

} // namespace passwords::app
