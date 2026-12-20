// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/keys.h"

namespace passwords::hardware {

std::unique_ptr<HardwareKeys> systemKeys()
{
    return std::make_unique<UnsupportedKeys>();
}

} // namespace passwords::hardware
