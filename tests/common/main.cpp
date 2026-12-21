// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The test programs' main, built in three forms (tests/CMakeLists.txt):
// PASSWORDS_TEST_PRIVATE_BUS refuses to run a test unless the session bus
// is the launcher's private one; PASSWORDS_TEST_HEADLESS runs the tests in
// a headless toolkit application.

#ifdef PASSWORDS_TEST_PRIVATE_BUS
#include "common/private_bus.h"
#endif

#ifdef PASSWORDS_TEST_HEADLESS
#include "ui/application.h"
#endif

#include <gtest/gtest.h>

#include <cstdio>
#include <string>

int main(int argc, char** argv)
{
    testing::InitGoogleTest(&argc, argv);
#ifdef PASSWORDS_TEST_PRIVATE_BUS
    // Listing the tests, as the build does, touches no bus.
    if (!GTEST_FLAG_GET(list_tests)) {
        const std::string problem = passwords::test::privateBusProblem();
        if (!problem.empty()) {
            std::fprintf(stderr, "refusing to run: %s\nRun the tests through ctest.\n", problem.c_str());
            return 2;
        }
    }
#endif
#ifdef PASSWORDS_TEST_HEADLESS
    cutefish::ui::Application application(argc, argv, cutefish::ui::Application::Platform::Headless);
#endif
    return RUN_ALL_TESTS();
}
