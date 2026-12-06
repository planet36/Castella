// SPDX-FileCopyrightText: Steven Ward
// SPDX-License-Identifier: MPL-2.0

/// Quote the string for a POSIX shell
/**
* \file
* \author Steven Ward
* \sa https://en.cppreference.com/w/cpp/io/manip/quoted
* \sa https://www.gnu.org/software/bash/manual/bash.html#Single-Quotes
*
* \note Only \c std::string_view and \c std::string are supported.
*/

#pragma once

#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>

/// Quote the string for a POSIX shell
/**
* \param s the string to quote
* \return \a s quoted for a POSIX shell
* \sa https://www.gnu.org/software/bash/manual/bash.html#Single-Quotes
* <blockquote>
Enclosing characters in single quotes (‘'’) preserves the literal value of each
character within the quotes. A single quote may not occur between single
quotes, even when preceded by a backslash.
</blockquote>
*/
[[nodiscard]] inline std::string
quote_shell_always(std::string_view s)
{
    constexpr char BACKSLASH = '\\';
    constexpr char SINGLE_QUOTE = '\'';

    constexpr char delim = SINGLE_QUOTE;

    std::string result;
    result.reserve(std::size(s) + 2);

    result += delim;

    for (const auto c : s)
    {
        if (c == delim)
        {
            result += SINGLE_QUOTE;
            result += BACKSLASH;
            result += SINGLE_QUOTE;
            result += SINGLE_QUOTE;
        }
        else
        {
            result += c;
        }
    }

    result += delim;

    return result;
}

/// Quote the string for a POSIX shell as <code>$'...'</code>, escaping every control character
/**
* Each control character (a byte from 0x00 to 0x1F, or 0x7F) becomes a
* three-digit octal escape, such as `\012` for a newline.  A backslash or a
* single quote is escaped with a backslash.  Every other byte is copied
* unchanged.  The result never contains a raw control character, so it is safe
* to print to a terminal, and a shell reads it back as the original bytes.
*
* The escapes must stay octal.  POSIX lets `\x` take more than two hexadecimal
* digits and leaves the result unspecified when it does, so a newline written
* as `\x0a` followed by the letter `b` would be read as `\x0ab`.  An octal
* escape ends after three digits.  A null byte becomes `\000`, which POSIX also
* leaves unspecified, though a file name cannot hold one.
*
* \param s the string to quote
* \return \a s quoted for a POSIX shell
* \sa https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html
*     (section 2.2.4, Dollar-Single-Quotes)
*/
[[nodiscard]] inline std::string
quote_shell_dollar_always(std::string_view s)
{
    constexpr char BACKSLASH = '\\';
    constexpr char SINGLE_QUOTE = '\'';
    constexpr std::byte OCTAL_DIGIT_MASK{0b111};

    std::string result;
    result.reserve(std::size(s) + 3);

    result += "$'";

    for (const auto c : s)
    {
        const auto byte = static_cast<std::byte>(c);

        if ((byte < std::byte{0x20}) || (byte == std::byte{0x7F}))
        {
            result += BACKSLASH;

            for (const int shift : {6, 3, 0})
            {
                const auto digit = std::to_integer<int>((byte >> shift) & OCTAL_DIGIT_MASK);
                result += static_cast<char>('0' + digit);
            }
        }
        else if ((c == BACKSLASH) || (c == SINGLE_QUOTE))
        {
            result += BACKSLASH;
            result += c;
        }
        else
        {
            result += c;
        }
    }

    result += SINGLE_QUOTE;

    return result;
}
