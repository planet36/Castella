// SPDX-FileCopyrightText: Steven Ward
// SPDX-License-Identifier: MPL-2.0

/// An assertion that stays active under NDEBUG
/**
* \file
* \author Steven Ward
*/

#pragma once

#include <cstdio>
#include <cstdlib>
#include <print>

/// Abort with a diagnostic if the expression is false, in every build
/**
* Unlike \c assert, it does not depend on \c NDEBUG, and unlike the library's
* own assertions, it does not depend on \c DEBUG.  So a benchmark can verify
* its results before timing anything without arming either one, and a
* \c -DNDEBUG build cannot drop the verification.
*
* It is a macro rather than a function, so that a failure names the expression
* rather than the parameter.  It is variadic, so that a comma inside a template
* argument list or a braced initializer does not split the expression.
*/
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define ALWAYS_ASSERT(...)                                               \
    do                                                                   \
    {                                                                    \
        if (!(__VA_ARGS__))                                              \
        {                                                                \
            std::println(stderr, "{}:{}: {}: Assertion `{}' failed.",    \
                         __FILE__, __LINE__, __PRETTY_FUNCTION__,        \
                         #__VA_ARGS__);                                  \
            std::abort();                                                \
        }                                                                \
    }                                                                    \
    while (false)
