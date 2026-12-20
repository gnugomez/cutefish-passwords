// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "secrets/prompter.h"

#include "base/dbus.h"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>

namespace cutefish::base {
class EventLoop;
}

// The freedesktop Secret Service (org.freedesktop.secrets) served from the
// open database, so that programs that keep secrets in the desktop's
// keyring keep them in the user's one KDBX file.
//
// Objects:
//   /org/freedesktop/secrets                       Service
//   /org/freedesktop/secrets/collection/<id>       Collection: the served
//       group (secrets/session_store.h); <id> is "login" by default, the
//       name other providers give the keyring programs expect
//   /org/freedesktop/secrets/aliases/default       the same collection,
//   /org/freedesktop/secrets/aliases/login         as clients call
//                                                  CreateItem on the alias
//   /org/freedesktop/secrets/collection/<id>/<uuid> Item: an entry, by its
//       UUID in hex, so a path never changes
//   /org/freedesktop/secrets/session/<n>           Session of one client
//   /org/freedesktop/secrets/prompt/<n>            Prompt of one client
//
// "default" and "login" name the collection; "session" (a keyring kept in
// memory until logout) is not served, so ReadAlias answers "/" for it.
// CreateCollection answers the collection for those aliases and is not
// supported otherwise; the collection cannot be deleted from the bus.
//
// Locked. A locked database holds nothing decrypted, so the provider does
// not know which items exist: the collection reports Locked and no items,
// and item objects are gone until the database unlocks. What would need
// the items waits for one shared unlock instead of answering wrongly:
//   - SearchItems (both) holds its reply, asks the Prompter once, and
//     answers the real result when the user unlocks, or IsLocked when the
//     user dismisses or after `lookupWait` (less than a client's usual 25
//     second call timeout). Answering "nothing found" instead would make a
//     program that keeps a key in the keyring create and store a new one,
//     losing what the old one protected.
//   - Unlock, and CreateItem while locked, return a Prompt; its Prompt()
//     joins the same shared unlock. Dismiss() and a dismissed card end it
//     with dismissed=true.
//   - However many programs ask at once (at login, many do), the user sees
//     one card. After a dismissal nothing asks again for
//     `quietAfterDismiss`: requests meanwhile fail at once with IsLocked or
//     a dismissed prompt, so no program can bring the card back in a loop.
//     Unlocking by any other way (the main window) answers every waiter.
//
// Writes. A change goes through the store's normal save. With
// `waitForSave` its reply waits until the file is written; a failed save,
// or none within `saveWait`, answers org.freedesktop.DBus.Error.Failed,
// saying that the change is kept in memory and written with the next save.
//
// Trust. Any process of the user on the session bus may call the provider,
// and once the database is unlocked may read every served item: that is
// the Secret Service's design, and why only one group is served. A
// process's identity on the bus is its connection; its executable can be
// read from /proc, pinned by the bus's process descriptor so that a reused
// process id is not mistaken, and is shown in the unlock card. It is no
// basis for per-program confirmation: a process of the same user can
// ptrace another, preload code into it, run the same executable with its
// own script or settings (every script runs as its interpreter), or write
// into its configuration, so a confirmation keyed on the executable only
// stops honest programs. Isolation needs a sandbox the program cannot
// leave, whose identity the desktop portal's secret interface then
// reports.
//
// Portal. With `servePortal` the same connection serves
// org.freedesktop.impl.portal.Secret at /org/freedesktop/portal/desktop,
// where the desktop portal looks for it on the provider's name: its
// RetrieveSecret gives a sandboxed app its own master secret, written raw
// to the descriptor the portal passes. The secret is an ordinary item with
// the attribute app_id=<the app's id> (and xdg:schema
// org.freedesktop.portal.Secret when made here), as the reference provider
// stores it, so an imported one keeps opening the app's data; a missing one
// is made of 64 random bytes and written to disk before it is handed out.
// While locked the call joins the shared unlock, the card naming the app;
// the portal's Close on the request, a dismissal or the quiet time answer
// 1 (cancelled), anything that fails 2. An empty app id (a program that is
// not sandboxed) is answered 2: it has the Secret Service itself. The
// portal is trusted as any process on the bus is: what tells one app from
// another is the sandbox, which only the portal sees.
namespace passwords::secrets {

class Store;

struct ServerOptions
{
    // The collection's last path element.
    std::string collectionId = "login";
    // How long a search waits for an unlock while locked.
    std::chrono::milliseconds lookupWait{20000};
    // How long nothing asks the user again after a dismissal.
    std::chrono::milliseconds quietAfterDismiss{60000};
    bool waitForSave = true;
    std::chrono::milliseconds saveWait{10000};
    // Whether Lock() from a client locks the database.
    bool allowLock = true;
    // Serve the desktop portal's secret backend too (see below).
    bool servePortal = true;
    // Per client connection.
    size_t maxSessions = 32;
    size_t maxPrompts = 32;
    size_t maxWaitingCalls = 64;
    app::TimerFactory timers = app::loopTimers();
    // Describes a caller for the Prompter; null: from the bus's credentials
    // and /proc (secrets/caller.h).
    std::function<cutefish::base::dbus::PendingCall(const std::string& busName, std::function<void(Caller)> done)>
        identify;
};

class Server
{
public:
    enum class Claim {
        // This connection owns the name.
        Owned,
        // Another connection owns it and did not let it go.
        Taken,
        // No bus, or the objects are not published.
        Failed,
    };

    // The loop is the calling thread's when none is given.
    Server(Store& store, Prompter& prompter, cutefish::base::dbus::Connection* bus, ServerOptions options = {},
           cutefish::base::EventLoop* loop = nullptr);
    // Withdraws the unlock card, answers every waiting call with an error,
    // and releases the name when this owns it.
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // Exports the objects. False without a bus or when a path is taken.
    bool publish();
    // Requests the bus name (protocol::BusName unless given), without
    // queueing. With `replace`, takes it from an owner that allows it.
    Claim claim(const std::string& name = {}, bool replace = false);
    // The name's owner, "" when none: for telling the user which program
    // provides the Secret Service when the claim was refused.
    std::string nameOwner(const std::string& name = {}) const;
    void release();

    std::string collectionPath() const;
    size_t clientCount() const;
    size_t sessionCount() const;
    // Sessions opened so far with each algorithm.
    size_t sessionsOpened(bool encrypted) const;
    size_t promptCount() const;
    // Calls holding their reply: searches waiting for an unlock, writes
    // waiting for the save.
    size_t waitingCallCount() const;
    bool isAskingToUnlock() const;
    // Portal requests waiting for an unlock or a save.
    size_t portalRequestCount() const;

    struct Impl;

private:
    std::unique_ptr<Impl> d;
};

} // namespace passwords::secrets
