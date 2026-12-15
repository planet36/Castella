// SPDX-FileCopyrightText: Steven Ward
// SPDX-License-Identifier: MPL-2.0

/// Helpers shared by the hash programs' digest lines and digest-verification (--check) modes
/**
* \file
* \author Steven Ward
*
* The program-specific parts of a check mode, recognizing its own line formats
* and recomputing a digest, live in each program.
*
* This header holds the format-neutral parts: constant-time digest comparison
* and the consume-style line parsing primitives.  It also holds the
* checkfile-driving loop, with its cksum-style accounting and exit status.
*
* The rule for what a digest line may contain is here too.  It applies when a
* line is written as well as when it is read.
*/

#pragma once

#include "quote_shell_always.hpp"

#include <algorithm>
#include <charconv>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <err.h>
#include <fstream>
#include <iostream>
#include <istream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/// Whether \a s contains a control character
/**
* A control character is a byte from 0x00 to 0x1F, or 0x7F (DEL).  No digest
* line may contain one.  That keeps each digest line on one line of the file,
* and it keeps terminal control sequences out of the programs' output.  Bytes
* 0x80 and above are allowed, so a string need not be valid UTF-8.
*
* The ranges are tested directly because \c std::iscntrl depends on the locale.
*/
[[nodiscard]] constexpr bool
contains_control_char(const std::string_view s) noexcept
{
    return std::ranges::any_of(s, [](const char c) noexcept
    {
        const auto byte = static_cast<std::byte>(c);
        return (byte < std::byte{0x20}) || (byte == std::byte{0x7F});
    });
}

/// Compare two byte spans of equal size with no early exit on the first difference
/**
* Use this in place of \c operator== or \c std::memcmp when either operand is secret.
*
* Every byte is examined whatever the contents, so the time to compare does not reveal how
* many leading bytes matched.
*
* Spans of unequal size compare unequal immediately, so a difference in length is not
* concealed.  This function is for data whose length is not secret.
*
* C++ cannot express a timing guarantee.  \c diff is \c volatile so the compiler must perform
* every accumulation, in order, rather than stop at the first difference.
*/
[[nodiscard]] inline bool
equal_constant_time(const std::span<const std::byte> a,
                    const std::span<const std::byte> b) noexcept
{
    if (std::size(a) != std::size(b))
        return false;

    volatile unsigned int diff = 0;

    for (decltype(std::size(a)) i = 0; i < std::size(a); ++i)
    {
        diff |= std::to_integer<unsigned int>(a[i] ^ b[i]);
    }

    return diff == 0;
}

/// Consume \a prefix from the front of \a s
/**
* \retval true \a s started with \a prefix, which was removed
* \retval false \a s is unchanged
*/
[[nodiscard]] inline bool
consume_prefix(std::string_view& s, const std::string_view prefix) noexcept
{
    if (!s.starts_with(prefix))
        return false;

    s.remove_prefix(std::size(prefix));
    return true;
}

/// Consume a decimal integer in <code>[min, max]</code> from the front of \a s
/**
* \retval true an in-range integer was parsed into \a value and consumed
* \retval false \a s is unchanged
*/
[[nodiscard]] inline bool
consume_int(std::string_view& s, const int min, const int max, int& value) noexcept
{
    int parsed = 0;
    const auto [ptr, ec] = std::from_chars(std::data(s), std::data(s) + std::size(s), parsed);

    if ((ec != std::errc{}) || (parsed < min) || (parsed > max))
        return false;

    s.remove_prefix(ptr - std::data(s));
    value = parsed;
    return true;
}

/// Consume a shell-quoted string (the \c quote_shell_always encoding) from the front of \a s
/**
* The inverse of \c quote_shell_always.  The input is a single-quoted string
* in which every embedded single quote is encoded as <code>'\''</code>
* (close, escaped quote, reopen).
*
* Decoding only removes quoting, so every byte appended to \a out also appears
* in \a s.  \c run_check_files relies on that.  It refuses a line holding a
* control character before parsing it, so its filter sees only the line, never
* a decoded field.  An escape that builds a byte from other characters, as
* `\n` or `\x00` would, could put a control character into a path that passed
* the filter.
*
* \param s the input, with the quoted string removed from its front on success
* \param out the decoded string is appended to it
* \retval true a complete quoted string was consumed
* \retval false \a s is unchanged (though \a out may have been appended to)
*/
[[nodiscard]] inline bool
consume_shell_quoted(std::string_view& s, std::string& out)
{
    constexpr char SINGLE_QUOTE = '\'';

    std::string_view rest = s;

    // Scan to the next single quote, which either closes the string or opens
    // the '\'' escape.  The three characters after it decide which.  Work on
    // rest, a scratch copy, so s is left untouched unless the whole quoted
    // string parses.

    if (!consume_prefix(rest, "'"))
        return false;

    for (;;)
    {
        const auto pos = rest.find(SINGLE_QUOTE);

        if (pos == std::string_view::npos)
            return false; // unterminated single quote

        out.append(rest.substr(0, pos));
        rest.remove_prefix(pos + 1);

        if (consume_prefix(rest, R"(\'')")) // backslash, single quote, single quote
        {
            out += SINGLE_QUOTE;
        }
        else
        {
            s = rest;
            return true;
        }
    }
}

/// The cksum-style accounting of one --check run
struct verification_totals final
{
    int64_t num_matched = 0;
    int64_t num_mismatched = 0;
    int64_t num_unreadable = 0;
    int64_t num_malformed = 0;

    /// Whether every line was properly formatted, and every listed file was read and matched
    /**
    * An improperly formatted line fails the run, as it does under
    * <code>cksum --strict</code>.  A line that cannot be parsed may name a file
    * that then goes unverified, so it must not pass quietly.
    */
    [[nodiscard]] bool all_ok() const noexcept
    {
        return (num_mismatched == 0) && (num_unreadable == 0) && (num_malformed == 0);
    }
};

/// The --check main loop, reading each checkfile and verifying its lines
/**
* A checkfile whose name contains a control character is refused, and counts
* as one that could not be opened.
*
* One trailing carriage return is removed from each line, so a checkfile with
* CRLF line endings verifies.  Then empty lines and lines starting with '#' are
* skipped.  A line containing a control character is counted as malformed.
* Every other line goes to \a parse_line.  A line it rejects is counted as
* malformed, which fails the run, and nothing else happens to it.  A line it
* accepts goes to \a verify_line, which recomputes the digest, prints the
* per-file OK/FAILED result, and updates the totals.  After all checkfiles, the
* cksum-style summary warnings are printed to stderr.
*
* \param checkfile_paths the files containing the lines to verify, where "-"
*        means standard input
* \param parse_line callable as <code>parse_line(std::string_view line)</code>,
*        returning an optional holding the line's fields, empty when the line
*        is malformed
* \param verify_line callable taking what \a parse_line returned, as
*        <code>verify_line(const auto& cl_fields, verification_totals& totals)</code>
* \return the program exit status, which is \c EXIT_SUCCESS only if every
*         checkfile was readable, every line was properly formatted, every
*         listed file matched, and at least one properly formatted line was
*         found in each checkfile
*/
[[nodiscard]] int
run_check_files(const std::vector<std::string>& checkfile_paths,
                const auto& parse_line,
                const auto& verify_line)
{
    verification_totals totals;
    bool any_checkfile_failed = false;

    for (const auto& path : checkfile_paths)
    {
        if (contains_control_char(path))
        {
            warnx("%s: checkfile name contains a control character",
                  quote_shell_dollar_always(path).c_str());
            any_checkfile_failed = true;
            continue;
        }

        std::ifstream file;

        if (path != "-")
        {
            file.open(path, std::ios::binary);

            if (!file.is_open())
            {
                warnx("%s: could not open checkfile", path.c_str());
                any_checkfile_failed = true;
                continue;
            }
        }

        // "-" reads the checkfile from standard input.  That is how a digest
        // is verified without a temporary file, as in
        // "castella --tag FILE | castella --check -".
        std::istream& input = (path == "-") ? std::cin : file;

        bool found_valid_line = false;
        int64_t num_malformed_this_file = 0;

        std::string line;
        while (std::getline(input, line))
        {
            // A checkfile copied through Windows ends each line in CRLF.  No
            // digest line ends in a carriage return, since neither a file name
            // nor a --custom string may hold one, so removing it is unambiguous.
            if (line.ends_with('\r'))
                line.pop_back();

            if (std::empty(line) || line.starts_with('#'))
                continue;

            // Neither program ever writes a control character into a digest
            // line, so a line holding one is malformed, however it would parse.
            // That keeps such bytes out of the OK and FAILED output.  It also
            // keeps a NUL in a path from making open() read a shorter path than
            // the one printed.  The check covers the parsed fields too, because
            // consume_shell_quoted only removes quoting.
            if (contains_control_char(line))
            {
                ++totals.num_malformed;
                ++num_malformed_this_file;
                continue;
            }

            auto cl_fields = parse_line(std::string_view{line});

            if (cl_fields)
            {
                verify_line(*cl_fields, totals);
                found_valid_line = true;
            }
            else
            {
                ++totals.num_malformed;
                ++num_malformed_this_file;
            }
        }

        if (!found_valid_line)
        {
            warnx("%s: no properly formatted checksum lines found", path.c_str());
            any_checkfile_failed = true;
        }
        else if (num_malformed_this_file > 0)
        {
            warnx("WARNING: %" PRId64 " line(s) improperly formatted",
                  num_malformed_this_file);
        }
    }

    if (totals.num_unreadable > 0)
    {
        warnx("WARNING: %" PRId64 " listed file(s) could not be read", totals.num_unreadable);
    }

    if (totals.num_mismatched > 0)
    {
        warnx("WARNING: %" PRId64 " computed checksum(s) did NOT match",
              totals.num_mismatched);
    }

    return (!any_checkfile_failed && totals.all_ok()) ? EXIT_SUCCESS : EXIT_FAILURE;
}
