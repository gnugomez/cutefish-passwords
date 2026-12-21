// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <string_view>

// Names an independent KDBX program uses when it serves the Secret Service
// from the same kind of file. They are reproduced so that a file opened by
// both keeps one keyring: an item it stored reads the same here, and the
// other way round. Nothing else in this layer may spell them.
namespace passwords::secrets::compat {

// Meta custom data: the UUID of the group served, written as
// "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" and read with or without braces.
inline constexpr std::string_view ExposedGroupKey = "FDO_SECRETS_EXPOSED_GROUP";

// A secret that is not text is kept as this attachment, with its content
// type in this string field and the password left empty.
inline constexpr std::string_view DataAttachment = "FDO_SECRETS_DATA";
inline constexpr std::string_view ContentTypeField = "FDO_SECRETS_CONTENT_TYPE";

// Attributes it reports and never stores: the entry's UUID in hex, its
// path below the served group ("/Sub/Title"), its current one-time code.
inline constexpr std::string_view UuidAttribute = "Uuid";
inline constexpr std::string_view PathAttribute = "Path";
inline constexpr std::string_view TotpAttribute = "TOTP";

// A field reference that program resolves in a value; refused in what
// clients write, so a stored value cannot pull another entry's password
// through it there.
inline constexpr std::string_view ReferencePrefix = "{REF:";

} // namespace passwords::secrets::compat

// File names (without trailing version digits) of programs that run
// another program for the one that asked, so that the asker is found above
// them: what the access lists of the keyring name (see program.h). Data
// only; nothing else in this layer may spell them.
namespace passwords::secrets::compat {

inline constexpr std::array<std::string_view, 10> Shells = {"sh",  "ash", "bash", "dash", "ksh",
                                                            "mksh", "zsh", "fish", "csh",  "tcsh"};
inline constexpr std::array<std::string_view, 14> Interpreters = {
    "python", "pypy", "perl", "ruby", "node", "nodejs", "lua", "luajit", "php", "tclsh", "wish", "guile", "gjs", "Rscript"};
// The Secret Service's command-line client, and launchers that only run
// another program.
inline constexpr std::array<std::string_view, 12> Helpers = {
    "secret-tool", "env", "nohup", "setsid", "timeout", "nice", "ionice", "stdbuf", "chrt", "taskset", "xargs", "flock"};
inline constexpr std::array<std::string_view, 2> ServiceManagers = {"systemd", "init"};

} // namespace passwords::secrets::compat
