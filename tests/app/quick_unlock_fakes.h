// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/authorization.h"
#include "app/environment.h"
#include "app/kept_key.h"

#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// The system's authorization and the kept key's store as a test drives
// them: nothing reaches the system bus or the kernel's keyring.
namespace passwords::app::test {

class FakeAuthorizer final : public SystemAuthorizer
{
public:
    bool isAvailable() const override { return available; }
    bool authorize(std::function<void(Authorization)> done) override
    {
        if (m_done || !available)
            return false;
        ++asked;
        m_done = std::move(done);
        return true;
    }
    void cancel() override
    {
        if (!m_done)
            return;
        m_done = nullptr;
        ++cancelled;
    }
    bool isAsking() const override { return m_done != nullptr; }
    // Answered at once with `policy`, or kept for answerPolicy() while
    // `holdPolicyChecks` is set.
    void checkPolicy(std::function<void(AuthorizationPolicy)> done) override
    {
        ++policyChecks;
        if (holdPolicyChecks)
            m_policyChecks.push_back(std::move(done));
        else
            done(policy);
    }
    // Answers the policy checks kept; false when none was.
    bool answerPolicy()
    {
        if (m_policyChecks.empty())
            return false;
        std::vector<std::function<void(AuthorizationPolicy)>> waiting = std::move(m_policyChecks);
        m_policyChecks.clear();
        for (auto& done : waiting)
            done(policy);
        return true;
    }

    // The system's answer to the question asked; false when none is.
    bool answer(Authorization authorization)
    {
        if (!m_done)
            return false;
        std::function<void(Authorization)> done = std::move(m_done);
        m_done = nullptr;
        done(authorization);
        return true;
    }
    void setAvailable(bool value)
    {
        available = value;
        if (availabilityChanged)
            availabilityChanged();
    }

    bool available = true;
    int asked = 0;
    int cancelled = 0;
    // What the system's rules say when nobody may be asked: a rule that
    // answers yes without a question is AsksNobody.
    AuthorizationPolicy policy = AuthorizationPolicy::AsksTheUser;
    bool holdPolicyChecks = false;
    int policyChecks = 0;

private:
    std::function<void(Authorization)> m_done;
    std::vector<std::function<void(AuthorizationPolicy)>> m_policyChecks;
};

class FakeKeptKeyStore final : public KeptKeyStore
{
public:
    bool isAvailable() const override { return available; }
    bool keep(std::string_view secret) override
    {
        forget();
        if (!available)
            return false;
        m_secret = std::string(secret);
        ++kept;
        return true;
    }
    std::optional<std::string> read() const override
    {
        if (!m_secret || unreadable)
            return std::nullopt;
        return m_secret;
    }
    void forget() override
    {
        if (m_secret)
            ++forgotten;
        m_secret.reset();
    }
    bool holdsSecret() const override { return m_secret.has_value(); }

    const std::optional<std::string>& secret() const { return m_secret; }

    bool available = true;
    // read() fails, as when the outside key went away.
    bool unreadable = false;
    int kept = 0;
    int forgotten = 0;

private:
    std::optional<std::string> m_secret;
};

// Time since boot as the test sets it, sleep included.
struct FakeElapsed
{
    ElapsedClock clock()
    {
        return [this] { return now; };
    }

    std::chrono::milliseconds now{std::chrono::hours(3)};
};

} // namespace passwords::app::test
