// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"
#include "model/model.h"

#include <string>

// Overwriting decrypted content before it is freed, with Botan's secure
// scrubbing, which the compiler may not optimise away.
//
// What this does not do: copies made earlier stay where they were. Every
// time a std::string grew, was copied or moved out of its small buffer,
// the old buffer went back to the allocator unwiped; so did the buffers of
// the XML parser, the toolkit's text views and the clipboard. Pages may
// have been swapped out or written into a core dump. Attachment bytes are
// shared and immutable: those read from a file scrub themselves when their
// last holder lets go (kdbx::sharedScrubbed); others are only freed. This
// shortens how long the
// database's own strings stay readable in this process; it is no
// guarantee that no copy remains.
namespace passwords::app {

// Scrubs the string's whole buffer, then empties it.
void wipe(std::string& text);
void wipe(model::Entry& entry);
void wipe(model::Group& group);
// Every field value, name, note, tag and custom datum, histories included;
// leaves an empty database.
void wipe(model::Database& database);
void wipe(kdbx::TransformedKey& key);

} // namespace passwords::app
