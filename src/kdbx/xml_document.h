// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/inner_header.h"
#include "kdbx/xml_node.h"
#include "model/model.h"

#include <vector>

// The KeePassFile XML document and the database model, both ways. Elements
// the model has no field for go into the nearest unknown list as XML.
namespace passwords::kdbx {

// Attachments refer into the pool by index. Throws a FormatError
// (Corrupted) for a document that is not a KeePassFile or refers outside
// the pool.
model::Database databaseFromXml(const XmlNode& root, const std::vector<PoolItem>& pool);

// Fills the pool with one item per distinct attachment content, in the
// order entries first refer to them. Throws a FormatError (Corrupted) for
// an unknown element that is not well-formed XML.
XmlNode xmlFromDatabase(const model::Database& database, std::vector<PoolItem>& pool);

// Whether the database holds anything that only KDBX 4.1 can store.
bool needsMinorVersion1(const model::Database& database);

} // namespace passwords::kdbx
