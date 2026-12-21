// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "secrets/program.h"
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
// supported otherwise; the collection cannot be deleted from the bus, nor
// its Label (the group's name) set: a set answers InvalidArgs.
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
//     When every waiter's client disconnected (or the portal closed its
//     request), the card is withdrawn, with no quiet time after it.
//
// Writes. A change goes through the store's normal save. With
// `waitForSave` its reply waits until the file is written; a failed save,
// or none within `saveWait`, answers org.freedesktop.DBus.Error.Failed,
// saying that the change is kept in memory and written with the next save.
//
// Trust. Any process of the user on the session bus may call the provider.
// With `askBeforeAccess`, each item has an access list (secrets/access.h):
// the programs (secrets/program.h) that may use its secret without asking.
// The program that creates an item is on it; any other is asked about
// through Prompter::access(), one card at a time, however many programs
// and items wait (a call's items share one card, and a program's requests
// queued behind another's join its card). Only what gives out or replaces
// a secret asks; reading labels and attributes and searching never do, as
// clients search first:
//   - SearchItems (the service's) reports the items the caller may not use
//     as locked, and Item.Locked says the same to that caller. Unlock of
//     such items returns a Prompt whose Prompt() shows the card: the
//     specification's way to unlock single items, which the reference
//     client library takes before it asks for the secret; it completes
//     with the items allowed, dismissed when none is.
//   - GetSecret, GetSecrets, SetSecret, Delete, and CreateItem replacing
//     an item that is not the caller's, hold their reply while the card is
//     up, at most `accessWait` (under a client's usual 25 second timeout).
//     A refused or unanswered item fails with IsLocked (GetSecret),
//     AccessDenied (changes), or is left out (GetSecrets); a card still up
//     stays, and its answer counts for the next call.
//   - Setting Label or Attributes is refused without asking: a property
//     has no reply to hold.
// What is allowed is what was asked: Always Allow from a card about
// reading lets the program read, and a change or deletion asks again;
// from a card about changing or deleting it may do all three
// (secrets/access.h). Allow Once lets that connection use the items for
// `allowOnceGrace`, the same way, so
// the secret read that follows a prompt, and an immediate second read, do
// not ask again; another process of the same program still asks. Deny
// keeps the program from asking about those items for `quietAfterDeny`;
// its calls fail at once meanwhile. A program that cannot be told
// (Program::Kind::Unknown, and a service) always asks and is never
// remembered. Cards waiting are bounded per program and for all unknown
// programs together; a request past that fails as a denial does. Locking
// withdraws the card and forgets every Allow Once. The caller is found
// off the loop (secrets/caller.h), once per connection, and checked again
// from /proc at each call: a process that started another program since
// is unknown from then on.
//
// None of this stops a program that means harm: any process of the same
// user can ptrace another, preload code into it, run its executable with
// its own script or settings, or start a helper from wherever it likes.
// It stops one ordinary program from reading or replacing what another
// stored. Isolation needs a sandbox, whose identity the portal reports.
//
// Portal. With `servePortal` the same connection serves
// org.freedesktop.impl.portal.Secret at /org/freedesktop/portal/desktop,
// where the desktop portal looks for it on the provider's name: its
// RetrieveSecret gives a sandboxed app its own master secret, written raw
// to the descriptor the portal passes, without ever waiting on it: a full
// pipe or socket, or one nobody reads any more, fails the request. The secret is an ordinary item with
// the attribute app_id=<the app's id> (and xdg:schema
// org.freedesktop.portal.Secret when made here), as the reference provider
// stores it, so an imported one keeps opening the app's data; a missing one
// is made of 64 random bytes and written to disk before it is handed out.
// That item is the app's own by its app_id attribute: the portal's call
// never asks, while a program on the bus reading it asks as for any other
// item. While locked the call joins the shared unlock, the card naming the app;
// the portal's Close on the request, a dismissal or the quiet time answer
// 1 (cancelled), anything that fails 2. An empty app id (a program that is
// not sandboxed) is answered 2: it has the Secret Service itself. Only the
// current owner of org.freedesktop.portal.Desktop is answered, as only it
// sees the sandbox that tells one app from another; the owner is followed
// with a name watch, calls that come before the bus said who it is wait for
// that answer, and any other caller gets AccessDenied before anything is
// asked or made. The access lists never take an app id from a bus caller
// as the portal's: Program::Kind::App comes only from the portal's
// request, and a sandboxed bus caller is Program::Kind::Sandboxed, by the
// app id its sandbox claims, unverified.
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
    // What the access lists' Allow Once and Deny expire by.
    std::function<std::chrono::steady_clock::time_point()> clock = [] { return std::chrono::steady_clock::now(); };
    // Describes a caller for the Prompter; null: from the bus's credentials
    // and /proc, off the loop (secrets/caller.h). `done` may still come
    // after the returned call is dropped.
    std::function<cutefish::base::dbus::PendingCall(const std::string& busName, std::function<void(Caller)> done)>
        identify;
    // How the default `identify` tells the program behind a helper.
    ProgramRules programRules = ProgramRules::standard();
    // A caller not described by then is an unknown program for that
    // connection.
    std::chrono::milliseconds identifyWait{5000};
    // Per-item access lists, as above. Off: every program may use every
    // item.
    bool askBeforeAccess = false;
    std::chrono::milliseconds accessWait{20000};
    std::chrono::milliseconds allowOnceGrace{30000};
    std::chrono::milliseconds quietAfterDeny{60000};
    // Access cards waiting, the one shown included: per program, and for
    // all unknown programs together (each connection of one is a program
    // of its own). A request past these is refused at once.
    size_t maxCardsPerProgram = 4;
    size_t maxUnknownCards = 8;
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

    // Turned off, every waiting call is answered as allowed.
    void setAskBeforeAccess(bool ask);
    bool isAskingForAccess() const;
    // Access questions waiting, the one shown included.
    size_t accessQueueLength() const;

    struct Impl;

private:
    std::unique_ptr<Impl> d;
};

} // namespace passwords::secrets
