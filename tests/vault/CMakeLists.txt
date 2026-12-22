# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

passwords_add_test(passwords-vault-tests logic
    SOURCES
        casefold_test.cpp
        csv_test.cpp
        editing_test.cpp
        generator_test.cpp
        import_test.cpp
        merge_test.cpp
        merge_property_test.cpp
        merge_rewrite_test.cpp
        merge_safety_test.cpp
        passphrase_test.cpp
        search_test.cpp
        security_test.cpp
        storage_test.cpp
        totp_test.cpp
    LIBRARIES passwords-vault)

# Wall-clock limits, which hold only on a machine as fast as expected.
if(PASSWORDS_BENCHMARKS)
    passwords_add_test(passwords-vault-benchmark benchmark
        SOURCES search_benchmark.cpp security_benchmark.cpp
        LIBRARIES passwords-vault)
endif()
