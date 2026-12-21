# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

passwords_add_test(passwords-hardware-tests logic
    SOURCES
        keys_test.cpp
        otp_protocol_test.cpp
        software_keys_test.cpp
    LIBRARIES passwords-hardware PkgConfig::Botan)
