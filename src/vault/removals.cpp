// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/removals.h"

#include <algorithm>
#include <charconv>
#include <limits>

namespace passwords::vault {

static constexpr model::Time kNever = std::numeric_limits<model::Time>::min();

static auto findItem(std::vector<model::CustomDataItem>& items, std::string_view key)
{
    return std::find_if(items.begin(), items.end(), [&](const model::CustomDataItem& item) {
        return item.key == key;
    });
}

CustomDataRemovals customDataRemovals(const std::vector<model::CustomDataItem>& items)
{
    CustomDataRemovals removals;
    for (const model::CustomDataItem& item : items) {
        if (item.key != kRemovedCustomDataKey)
            continue;
        std::string_view rest = item.value;
        while (!rest.empty()) {
            const size_t end = rest.find('\n');
            const std::string_view line = rest.substr(0, end);
            rest = end == std::string_view::npos ? std::string_view() : rest.substr(end + 1);
            const size_t space = line.find(' ');
            if (space == std::string_view::npos || space + 1 >= line.size())
                continue;
            model::Time time = 0;
            const auto [next, error] = std::from_chars(line.data(), line.data() + space, time);
            if (error != std::errc() || next != line.data() + space)
                continue;
            const std::string key(line.substr(space + 1));
            if (key == kRemovedCustomDataKey)
                continue;
            const auto [found, inserted] = removals.try_emplace(key, time);
            if (!inserted)
                found->second = std::max(found->second, time);
        }
    }
    return removals;
}

void addRemovals(CustomDataRemovals& removals, const CustomDataRemovals& others)
{
    for (const auto& [key, time] : others) {
        const auto [found, inserted] = removals.try_emplace(key, time);
        if (!inserted)
            found->second = std::max(found->second, time);
    }
}

static void writeRemovals(std::vector<model::CustomDataItem>& items, const CustomDataRemovals& removals)
{
    std::string value;
    model::Time latest = kNever;
    for (const auto& [key, time] : removals) {
        value += std::to_string(time);
        value += ' ';
        value += key;
        value += '\n';
        latest = std::max(latest, time);
    }
    const auto record = findItem(items, kRemovedCustomDataKey);
    if (removals.empty()) {
        if (record != items.end())
            items.erase(record);
        return;
    }
    if (record == items.end()) {
        items.push_back({std::string(kRemovedCustomDataKey), std::move(value), latest});
        return;
    }
    record->value = std::move(value);
    record->lastModification = latest;
    // Two records in one list are read as one; the first is kept.
    items.erase(std::remove_if(record + 1, items.end(),
                               [](const model::CustomDataItem& item) { return item.key == kRemovedCustomDataKey; }),
                items.end());
}

void applyRemovals(std::vector<model::CustomDataItem>& items, CustomDataRemovals removals)
{
    items.erase(std::remove_if(items.begin(), items.end(),
                               [&](const model::CustomDataItem& item) {
                                   if (item.key == kRemovedCustomDataKey)
                                       return false;
                                   const auto removal = removals.find(item.key);
                                   if (removal == removals.end())
                                       return false;
                                   if (removal->second >= item.lastModification.value_or(kNever))
                                       return true;
                                   removals.erase(removal);
                                   return false;
                               }),
                items.end());
    writeRemovals(items, removals);
}

bool setCustomDataItem(std::vector<model::CustomDataItem>& items, const std::string& key,
                       const std::optional<std::string>& value, model::Time now)
{
    if (key == kRemovedCustomDataKey)
        return false;
    CustomDataRemovals removals = customDataRemovals(items);
    std::erase_if(removals, [&](const auto& removal) { return removal.second < now - kRemovalLifetime; });
    const auto removal = removals.find(key);
    const auto found = findItem(items, key);
    model::Time time = now;
    if (found != items.end() && found->lastModification)
        time = std::max(time, *found->lastModification + 1);
    if (removal != removals.end())
        time = std::max(time, removal->second + 1);

    if (!value) {
        if (found == items.end())
            return false;
        items.erase(found);
        // A key the record cannot hold on one line is removed unrecorded.
        if (key.empty() || key.find('\n') != std::string::npos)
            return true;
        removals[key] = time;
        writeRemovals(items, removals);
        return true;
    }
    if (found != items.end() && found->value == *value)
        return false;
    if (removal != removals.end())
        removals.erase(removal);
    writeRemovals(items, removals);
    // Writing the record may have moved the items.
    const auto item = findItem(items, key);
    if (item == items.end()) {
        items.push_back({key, *value, time});
        return true;
    }
    item->value = *value;
    item->lastModification = time;
    return true;
}

std::vector<std::string> liveCustomDataKeys(const std::vector<model::CustomDataItem>& items)
{
    std::vector<std::string> keys;
    for (const model::CustomDataItem& item : items) {
        if (item.key != kRemovedCustomDataKey)
            keys.push_back(item.key);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    return keys;
}

} // namespace passwords::vault
