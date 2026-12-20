// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

// Reconciling two versions of one database.
//
// The result depends only on the two versions, not on which one is local,
// except for what the local file keeps as its own: sibling order (local
// order first, then remote order), the order of deleted-object records,
// custom data and custom icons, Meta's generator, last selected and top
// visible group and unknown XML, the unknown root children, the container
// settings (cipher, compression, version, public custom data), and the form
// of an entry or group whose two versions are equal but for their form (see
// below). Merging the result with either version again changes nothing.
//
// Rules:
// - Entries and groups are matched by UUID anywhere in the tree. Their
//   states are compared in canonical form (digest.h): other programs
//   rewrite every object on each save, reordering tags, custom data and
//   attachments, changing field protection, dropping empty fields, unknown
//   XML and more, without changing the modification time. When both sides
//   have one, the state with the later last modification wins; equal times
//   fall to the larger digest of the state, so every device picks the same
//   one. Equal states keep the richer form (detail::Richness: the one that
//   kept more of what a rewrite drops), and the local form of two equally
//   rich ones. Last access and usage count take the larger value.
// - A losing entry state goes into the history unless an equal state is
//   there, or it is older and differs from the winner only in custom data.
//   Histories are unioned without duplicates (of equal states the richer,
//   then the local copy is kept), ordered by modification time, and trimmed
//   to the merged Meta's limits.
// - The parent comes from the side with the later locationChanged (ties:
//   larger parent UUID, then previous parent UUID). Moves that would make a
//   cycle put the group of the cycle with the oldest move at the root, with
//   a location change one second after that move's.
// - deletedObjects are unioned, latest time per UUID. An object is removed
//   when a record is later than both its last modification and its
//   locationChanged (a change in the same second survives); an object in a
//   removed group goes with it, with a record of its own, unless it changed
//   at or after that group's removal. A removed group that still holds a
//   surviving object is kept, and the records of every surviving object
//   are dropped.
// - Meta's name, description, default user name, recycle bin and entry
//   templates group follow their own changed times (ties: larger value);
//   masterKeyChanged takes the later time. Settings without a time of their
//   own follow settingsChanged, except memory protection, which some
//   programs lose on every save without changing settingsChanged: it
//   follows a strictly later settingsChanged, and at an equal one the side
//   that sets more fields apart from the defaults. Custom data items follow their last
//   modification (ties: larger value); custom icons are unioned by UUID.
// - Other programs write some database custom data items anew on every save
//   (the time of the save, random padding). A difference in the database's
//   custom data alone is therefore no change: it leaves `changed` false, so
//   it never causes a save, while the items still converge as above.
// - An object that is an entry on one side and a group on the other keeps
//   the local kind. When the root groups differ, the one with the smaller
//   UUID is the root and the other becomes a group in it.
namespace passwords::vault {

struct MergeReport
{
    // Entries and groups the local side gained, lost, or holds with other
    // content (an entry's history included) or in another group. Taking
    // another form of an equal state (a richer one) is not an update.
    int added = 0;
    int updated = 0;
    int moved = 0;
    int deleted = 0;
    // Anything of the local database differs, counted above or not, but
    // for the database's custom data alone. False for a remote that is only
    // a rewrite of what the local side holds.
    bool changed = false;
};

MergeReport merge(model::Database& local, const model::Database& remote);

} // namespace passwords::vault
