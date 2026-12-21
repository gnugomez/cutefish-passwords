// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/known_database.h"

#include "browser/client.h"
#include "browser/codec.h"

#include "base/json.h"

#include <algorithm>

using cutefish::base::json::Value;

namespace passwords::browser {

static constexpr int kFormat = 1;
static constexpr size_t kMaxPairings = 64;
static constexpr size_t kMaxNameBytes = 256;
static constexpr size_t kMaxPathBytes = 4096;
static constexpr size_t kDigestHexDigits = 64;

static std::string keyDigest(std::string_view key)
{
    return encodeHex(sha256Bytes(key));
}

static bool isDigest(std::string_view text)
{
    return text.size() == kDigestHexDigits
           && std::all_of(text.begin(), text.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

bool KnownDatabase::proves(std::string_view name, std::string_view key) const
{
    if (name.empty() || key.empty())
        return false;
    const std::string digest = keyDigest(key);
    for (const KnownPairing& pairing : pairings) {
        if (pairing.name == name)
            return constantTimeEquals(pairing.keyDigest, digest);
    }
    return false;
}

std::optional<KnownDatabase> knownDatabase(const model::Database& database, std::string path)
{
    KnownDatabase known;
    known.path = std::move(path);
    known.hash = encodeHex(sha256Bytes(uuidToHex(database.root.uuid)));
    for (const std::string& name : associationNames(database)) {
        if (name.size() > kMaxNameBytes || known.pairings.size() >= kMaxPairings)
            continue;
        const std::string key = associationKey(name);
        for (const model::CustomDataItem& item : database.meta.customData) {
            if (item.key == key && !item.value.empty())
                known.pairings.push_back({name, keyDigest(item.value)});
        }
    }
    if (known.pairings.empty())
        return std::nullopt;
    return known;
}

std::string serializeKnownDatabase(const KnownDatabase& known)
{
    Value::Array pairings;
    for (const KnownPairing& pairing : known.pairings) {
        Value item = Value::object();
        item.insert("name", pairing.name);
        item.insert("keyDigest", pairing.keyDigest);
        pairings.push_back(std::move(item));
    }
    Value json = Value::object();
    json.insert("format", kFormat);
    json.insert("path", known.path);
    json.insert("hash", known.hash);
    json.insert("pairings", Value(std::move(pairings)));
    return json.serialize(false) + "\n";
}

std::optional<KnownDatabase> parseKnownDatabase(std::string_view text)
{
    const std::optional<Value> json = Value::parse(text);
    if (!json || !json->isObject() || (*json)["format"].toInt() != kFormat)
        return std::nullopt;
    KnownDatabase known;
    known.path = (*json)["path"].toString();
    known.hash = (*json)["hash"].toString();
    const Value& pairings = (*json)["pairings"];
    if (known.path.empty() || known.path.size() > kMaxPathBytes || !isDigest(known.hash) || !pairings.isArray()
        || pairings.size() == 0 || pairings.size() > kMaxPairings)
        return std::nullopt;
    for (const Value& item : pairings.toArray()) {
        KnownPairing pairing{item["name"].toString(), item["keyDigest"].toString()};
        if (pairing.name.empty() || pairing.name.size() > kMaxNameBytes || !isDigest(pairing.keyDigest))
            return std::nullopt;
        known.pairings.push_back(std::move(pairing));
    }
    return known;
}

} // namespace passwords::browser
