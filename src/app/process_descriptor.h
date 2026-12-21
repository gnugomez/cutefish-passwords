// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <optional>

namespace passwords::app {

// The process a process descriptor (pidfd) refers to, from the kernel's
// fdinfo; -1 once it exited, nullopt when that cannot be read.
std::optional<long> pidOfDescriptor(int fd);

} // namespace passwords::app
