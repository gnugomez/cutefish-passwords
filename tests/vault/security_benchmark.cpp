// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/security.h"

#include "support.h"

#include <gtest/gtest.h>

#include <chrono>
#include <iostream>
#include <random>

using namespace passwords;
using namespace passwords::vault;

static constexpr int kEntries = 5000;

// Generated passwords of 20 characters, one in ten weak and one in twenty
// shared with another entry: the work is in estimating every password and
// grouping them.
static model::Database makeDatabase()
{
    static constexpr std::string_view kAlphabet =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&*+-=?@^_";
    std::mt19937 random(7);
    model::Database database;
    database.root.uuid = test::uuidOf(900000);
    for (int i = 0; i < kEntries; ++i) {
        model::Entry entry = test::makeEntry("Entry " + std::to_string(i), "user" + std::to_string(i));
        entry.uuid = test::uuidOf(i + 1);
        std::string password;
        if (i % 10 == 0) {
            password = "summer" + std::to_string(i % 100);
        } else if (i % 20 == 1) {
            password = "shared-" + std::to_string(i / 40) + "-Kq8#vX2!pL";
        } else {
            for (int c = 0; c < 20; ++c)
                password.push_back(kAlphabet[random() % kAlphabet.size()]);
        }
        entry.setValue(model::fields::Password, password, true);
        database.root.entries.push_back(entry);
    }
    return database;
}

TEST(SecurityBenchmark, FiveThousandEntries)
{
    const model::Database database = makeDatabase();
    const int repetitions = 20;
    size_t issues = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < repetitions; ++i)
        issues = analyzeSecurity(database).issues.size();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const double micros = std::chrono::duration<double, std::micro>(elapsed).count() / repetitions;
    std::cout << "analyzeSecurity over " << kEntries << " entries: " << issues << " with an issue, " << micros
              << " us\n";
    RecordProperty("analysis_us", int(micros));
    EXPECT_GT(issues, size_t(kEntries / 10));
    // A generous bound, to catch a regression by an order of magnitude.
    EXPECT_LT(micros, 50000.0);
}
