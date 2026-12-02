// Copyright (c) 2026 Judica, Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>

#if defined(__has_include)
#if __has_include(<expected>)
#include <expected>
#endif
#endif

#include "test_harness.hpp"
#include "purify/expected.hpp"

namespace {

struct ThrowOnMove {
    static bool g_throw_on_move;

    explicit ThrowOnMove(int v) : value(v) {}

    ThrowOnMove(const ThrowOnMove&) = delete;
    ThrowOnMove& operator=(const ThrowOnMove&) = delete;

    ThrowOnMove(ThrowOnMove&& other)
    {
        if (g_throw_on_move) {
            throw std::runtime_error("ThrowOnMove move");
        }
        value = other.value;
        other.value = -1;
    }

    ThrowOnMove& operator=(ThrowOnMove&& other)
    {
        if (g_throw_on_move) {
            throw std::runtime_error("ThrowOnMove move assign");
        }
        value = other.value;
        other.value = -1;
        return *this;
    }

    int value{0};
};

bool ThrowOnMove::g_throw_on_move = false;

void test_expected_assignment_preserves_error_state(purify_test::TestContext& ctx)
{
    purify::Expected<ThrowOnMove, int> target(purify::Unexpected<int>(7));

    ThrowOnMove::g_throw_on_move = false;
    purify::Expected<ThrowOnMove, int> source(ThrowOnMove{9});

    bool threw = false;
    ThrowOnMove::g_throw_on_move = true;
    try {
        target = std::move(source);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    ThrowOnMove::g_throw_on_move = false;

    ctx.expect(threw, "Expected move assignment surfaces the throwing value move");
    ctx.expect(!target.has_value(), "Expected remains on the error alternative after a failed cross-alternative move");
    if (!target.has_value()) {
        ctx.expect(target.error() == 7, "Expected preserves the prior error payload after a failed cross-alternative move");
    }
}

struct PlainValue {
    int value = 0;
};

// A result whose value has its own truth value cannot be tested as a
// condition: the test would read only has_value() and take a false verdict
// for success.
static_assert(!std::is_constructible_v<bool, purify::Expected<bool, int>>);
static_assert(!std::is_constructible_v<bool, purify::Expected<int, int>>);
static_assert(!std::is_constructible_v<bool, purify::Expected<std::optional<int>, int>>);
static_assert(std::is_constructible_v<bool, purify::Expected<PlainValue, int>>);
static_assert(std::is_constructible_v<bool, purify::Expected<void, int>>);
static_assert(purify::detail::is_bool_result_v<purify::Expected<bool, int>>);
static_assert(!purify::detail::is_bool_result_v<purify::Expected<int, int>>);

void test_expected_value_or_reads_both_steps(purify_test::TestContext& ctx)
{
    const purify::Expected<bool, int> accepted(true);
    const purify::Expected<bool, int> rejected(false);
    const purify::Expected<bool, int> failed(purify::Unexpected<int>(7));
    ctx.expect(accepted.value_or(false), "value_or returns a held true verdict");
    ctx.expect(!rejected.value_or(true), "value_or returns a held false verdict");
    ctx.expect(!failed.value_or(false), "value_or returns the fallback for an error");
    ctx.expect(purify::Expected<int, int>(purify::Unexpected<int>(1)).value_or(5) == 5,
               "rvalue value_or returns the fallback for an error");
    ctx.expect(purify::Expected<int, int>(3).value_or(5) == 3,
               "rvalue value_or returns the held value");
}

void test_expected_stays_on_purify_abi(purify_test::TestContext& ctx)
{
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
    ctx.expect(!std::is_same_v<purify::Expected<int, int>, std::expected<int, int>>,
               "Public Expected remains Purify's fallback type even when std::expected is available");
#else
    ctx.expect(true, "std::expected is unavailable; Public Expected uses Purify's fallback type");
#endif
}

} // namespace

void run_expected_tests(purify_test::TestContext& ctx)
{
    test_expected_stays_on_purify_abi(ctx);
    test_expected_assignment_preserves_error_state(ctx);
    test_expected_value_or_reads_both_steps(ctx);
}
