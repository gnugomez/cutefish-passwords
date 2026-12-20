// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string_view>

namespace passwords::browser::test {

// A few rules in the list's own format, standing in for the system's list,
// which is not always installed.
inline constexpr std::string_view kSuffixFixture = R"(// Test rules.
// ===BEGIN ICANN DOMAINS===
com
org
net
uk
co.uk
org.uk
jp
io
*.kawasaki.jp
!city.kawasaki.jp
*.ck
!www.ck
// Unicode rules are skipped.
公司.cn
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
pages.example.io
users.example.org
// ===END PRIVATE DOMAINS===
)";

} // namespace passwords::browser::test
