// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/kept_key.h"

#include <botan/aead.h>
#include <botan/mem_ops.h>
#include <botan/system_rng.h>

#include <linux/keyctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <string>

namespace passwords::app {

namespace {

constexpr const char* kCipher = "ChaCha20Poly1305";
constexpr size_t kKeyLength = 32;
constexpr size_t kNonceLength = 12;
constexpr std::string_view kAssociatedData = "cutefish-passwords kept key 1";

// The kernel's permission bits (keyutils' KEY_POS_*), absent from its
// uapi header: view, read, write, search and setattr for the possessor
// only, so that nothing else of the same user reads the key through its
// user's rights.
constexpr uint32_t kPossessorOnly = 0x01000000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x20000000;

using KeySerial = int32_t;

KeySerial addKey(const std::string& description, const uint8_t* payload, size_t length)
{
    return KeySerial(::syscall(SYS_add_key, "user", description.c_str(), payload, length, KEY_SPEC_PROCESS_KEYRING));
}

long keyctl(int operation, unsigned long a = 0, unsigned long b = 0, unsigned long c = 0)
{
    return ::syscall(SYS_keyctl, operation, a, b, c, 0UL);
}

class KernelKeyringStore final : public KeptKeyStore
{
public:
    KernelKeyringStore()
    {
        // Makes the process's keyring if it has none yet.
        m_available = keyctl(KEYCTL_GET_KEYRING_ID, static_cast<unsigned long>(KEY_SPEC_PROCESS_KEYRING), 1) > 0;
        static std::atomic<uint64_t> counter{0};
        m_description = "cutefish-passwords:kept-key:" + std::to_string(::getpid()) + ":" + std::to_string(++counter);
    }

    ~KernelKeyringStore() override { forget(); }

    bool isAvailable() const override { return m_available; }

    bool keep(std::string_view secret) override
    {
        forget();
        if (!m_available)
            return false;
        Botan::secure_vector<uint8_t> key(kKeyLength);
        Botan::system_rng().randomize(key.data(), key.size());
        const KeySerial serial = addKey(m_description, key.data(), key.size());
        if (serial <= 0)
            return false;
        m_serial = serial;
        if (keyctl(KEYCTL_SETPERM, static_cast<unsigned long>(serial), kPossessorOnly) != 0) {
            forget();
            return false;
        }

        Botan::secure_vector<uint8_t> sealed(kNonceLength);
        Botan::system_rng().randomize(sealed.data(), kNonceLength);
        Botan::secure_vector<uint8_t> text(secret.begin(), secret.end());
        try {
            auto cipher = Botan::AEAD_Mode::create_or_throw(kCipher, Botan::Cipher_Dir::Encryption);
            cipher->set_key(key);
            cipher->set_associated_data(reinterpret_cast<const uint8_t*>(kAssociatedData.data()),
                                        kAssociatedData.size());
            cipher->start(sealed.data(), kNonceLength);
            cipher->finish(text);
        } catch (const std::exception&) {
            forget();
            return false;
        }
        sealed.insert(sealed.end(), text.begin(), text.end());
        m_sealed = std::move(sealed);
        return true;
    }

    std::optional<std::string> read() const override
    {
        if (m_serial <= 0 || m_sealed.size() < kNonceLength)
            return std::nullopt;
        Botan::secure_vector<uint8_t> key(kKeyLength);
        const long length = keyctl(KEYCTL_READ, static_cast<unsigned long>(m_serial),
                                   reinterpret_cast<unsigned long>(key.data()), key.size());
        if (length != long(kKeyLength))
            return std::nullopt;
        Botan::secure_vector<uint8_t> text(m_sealed.begin() + kNonceLength, m_sealed.end());
        try {
            auto cipher = Botan::AEAD_Mode::create_or_throw(kCipher, Botan::Cipher_Dir::Decryption);
            cipher->set_key(key);
            cipher->set_associated_data(reinterpret_cast<const uint8_t*>(kAssociatedData.data()),
                                        kAssociatedData.size());
            cipher->start(m_sealed.data(), kNonceLength);
            cipher->finish(text);
        } catch (const std::exception&) {
            return std::nullopt;
        }
        std::string secret(text.begin(), text.end());
        return secret;
    }

    void forget() override
    {
        if (m_serial > 0) {
            // Invalidating takes the key out of every keyring at once; an
            // older kernel only unlinks it, which drops the last reference.
            if (keyctl(KEYCTL_INVALIDATE, static_cast<unsigned long>(m_serial)) != 0)
                keyctl(KEYCTL_UNLINK, static_cast<unsigned long>(m_serial),
                       static_cast<unsigned long>(KEY_SPEC_PROCESS_KEYRING));
        }
        m_serial = 0;
        Botan::secure_scrub_memory(m_sealed.data(), m_sealed.size());
        m_sealed.clear();
    }

    bool holdsSecret() const override { return m_serial > 0 && !m_sealed.empty(); }

private:
    bool m_available = false;
    std::string m_description;
    KeySerial m_serial = 0;
    // The nonce, then the ciphertext and its tag.
    Botan::secure_vector<uint8_t> m_sealed;
};

} // namespace

std::unique_ptr<KeptKeyStore> kernelKeyringStore()
{
    return std::make_unique<KernelKeyringStore>();
}

} // namespace passwords::app
