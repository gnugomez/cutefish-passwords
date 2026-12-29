// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/dbus.h"
#include "base/signal.h"

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace cutefish::base {
class EventLoop;
}

// Moving the secrets of another Secret Service provider into the store:
// a client of that provider on the bus connection given. It reads every
// collection's items (label, attributes, secret, content type, times),
// unlocking a locked collection through the provider's own prompt, over
// an encrypted session when the provider offers one, and writes them with
// the same mapping the server uses (secrets/mapping.h), keeping the times
// the source recorded. It never deletes or changes anything in the
// source.
//
// Running it again changes nothing that is already here: an item matches
// an entry with the same label and attributes that came from the same
// source collection or from no import at all. The newer of the two wins;
// an entry here that is newer, or holds the same, is left alone.
//
// Everything happens on the event loop, one call at a time, so a window
// stays live; `progress` comes after each item and `finished` once.
namespace passwords::secrets {

class Store;

// Entry custom data naming the source collection an imported entry came
// from (its object path), no history item made.
// Databases hold this name, so it stays when the application's changes.
inline constexpr const char* ImportSourceKey = "org.cutefish.Passwords.SecretServiceSource";

struct ImportOptions
{
    // The provider to read: a well-known name, resolved to its owner once
    // at the start, so that every call goes to that one connection.
    std::string busName = "org.freedesktop.secrets";
    // For a call to the provider; a prompt waits as long as the user does.
    std::chrono::milliseconds callTimeout{25000};
    // Given to the provider's prompts.
    std::string windowId;
};

struct ImportFailure
{
    std::string collection;
    std::string label;
    // In English, for a log or a details view.
    std::string reason;
};

struct ImportReport
{
    size_t imported = 0;
    size_t updated = 0;
    size_t unchanged = 0;
    size_t failed = 0;
    std::vector<ImportFailure> failures;
    // Set when nothing could be read at all (no provider, the provider is
    // this one, the database is locked, cancelled).
    std::string error;
};

struct ImportProgress
{
    std::string collection;
    size_t collectionIndex = 0;
    size_t collectionCount = 0;
    size_t itemIndex = 0;
    size_t itemCount = 0;
};

class Importer
{
public:
    // The loop is the calling thread's when none is given.
    Importer(Store& store, cutefish::base::dbus::Connection* bus, ImportOptions options = {},
             cutefish::base::EventLoop* loop = nullptr);
    // Cancels: dismisses a prompt of the source still open; `finished`
    // does not come.
    ~Importer();

    Importer(const Importer&) = delete;
    Importer& operator=(const Importer&) = delete;

    // False when already running.
    bool start();
    // Stops after the item in hand; `finished` comes with the error set.
    void cancel();
    bool isRunning() const;

    cutefish::base::Signal<const ImportProgress&> progress;
    cutefish::base::Signal<const ImportReport&> finished;

    struct Impl;

private:
    std::unique_ptr<Impl> d;
};

} // namespace passwords::secrets
