// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <chrono>
#include <iostream>
#include <random>

using namespace passwords;
using namespace passwords::vault;

static constexpr int kEntries = 5000;
static constexpr int kGroups = 50;

static const char* const kWords[] = {
    "mail", "bank", "cloud", "forum", "shop", "news", "photo", "music", "video", "game", "work", "school", "router", "server",
    "wiki", "chat", "travel", "health", "tax", "insurance", "energy", "phone", "café", "Ελλάδα", "почта", "büro", "store",
};

static std::string word(std::mt19937& random)
{
    return kWords[random() % std::size(kWords)];
}

static model::Database makeDatabase()
{
    std::mt19937 random(42);
    model::Database database;
    database.root.uuid = test::uuidOf(900000);
    for (int g = 0; g < kGroups; ++g) {
        model::Group group;
        group.uuid = test::uuidOf(800000 + g);
        group.name = word(random) + " " + std::to_string(g);
        database.root.groups.push_back(group);
    }
    for (int i = 0; i < kEntries; ++i) {
        model::Entry entry = test::makeEntry(word(random) + " " + word(random) + " " + std::to_string(i),
                                             "user" + std::to_string(i) + "@" + word(random) + ".example.com",
                                             "https://www." + word(random) + std::to_string(i % 97) + ".example.org/login");
        entry.uuid = test::uuidOf(i + 1);
        std::string notes;
        for (int w = 0; w < 15; ++w)
            notes += word(random) + " ";
        entry.setValue(model::fields::Notes, notes);
        entry.setValue("Security question", "first " + word(random));
        entry.setValue("Recovery code", "ABCD-EFGH-" + std::to_string(i), true);
        entry.tags = {word(random)};
        database.root.groups[size_t(i % kGroups)].entries.push_back(entry);
    }
    return database;
}

// Microseconds per call, averaged.
template<typename Call>
static double timeIt(int repetitions, Call&& call)
{
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < repetitions; ++i)
        call();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return std::chrono::duration<double, std::micro>(elapsed).count() / repetitions;
}

TEST(SearchBenchmark, KeystrokesOverFiveThousandEntries)
{
    const model::Database database = makeDatabase();
    // Typing "insurance", then a second term, keystroke by keystroke.
    const std::vector<std::string> keystrokes = {"i", "in", "ins", "insu", "insur", "insura", "insuran", "insuranc", "insurance",
                                                 "insurance b", "insurance ba", "insurance ban", "insurance bank"};
    const int repetitions = 20;

    double worst = 0;
    double total = 0;
    for (const std::string& query : keystrokes) {
        size_t results = 0;
        const double micros = timeIt(repetitions, [&] {
            results = search(database, query).size();
        });
        std::cout << "query \"" << query << "\": " << results << " results, " << micros << " us\n";
        worst = std::max(worst, micros);
        total += micros;
    }
    const double listAll = timeIt(repetitions, [&] {
        EXPECT_EQ(search(database, "").size(), size_t(kEntries));
    });
    const double miss = timeIt(repetitions, [&] {
        EXPECT_TRUE(search(database, "zzzzzz").empty());
    });
    std::cout << "average keystroke " << total / double(keystrokes.size()) << " us, worst " << worst << " us\n"
              << "empty query (all " << kEntries << ", sorted) " << listAll << " us\n"
              << "no match (every field folded) " << miss << " us\n";
    RecordProperty("average_keystroke_us", int(total / double(keystrokes.size())));
    RecordProperty("worst_keystroke_us", int(worst));

    // A generous bound, to catch a regression by an order of magnitude
    // rather than to measure on a busy machine.
    EXPECT_LT(worst, 50000.0);
}
