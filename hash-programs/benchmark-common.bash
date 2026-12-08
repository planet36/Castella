# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# shellcheck disable=SC2034

export LC_ALL=C

SCRIPT_NAME="$(basename -- "${BASH_SOURCE[-1]}")"

if [[ "${BASH_ARGV0}" == "${BASH_SOURCE[0]}" ]]
then
    printf '%q: this file must be sourced within bash\n' "$SCRIPT_NAME" 1>&2
    exit 1
fi

FILE_SIZE=${FILE_SIZE:-500M}

# A private directory per run, so concurrent runs cannot delete each other's
# inputs.  mktemp honors $TMPDIR and creates the directory 0700.
CASTELLA_TMP=$(mktemp --directory) || exit

# Remove the generated input files at the end of every run.
trap 'rm --recursive --force --one-file-system -- "${CASTELLA_TMP:?}"' EXIT

LINE='0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'

yes "$LINE" | head --bytes "$FILE_SIZE" > "${CASTELLA_TMP}/test.txt" || exit

OUTPUT_DIR=results
DATETIME=$(date -u +'%Y%m%dT%H%M%S')

mkdir --verbose --parents -- "$OUTPUT_DIR" || exit

# Optional low-noise mode for the parameter-sweep scripts, which default to all
# cores.  CPU_LIST pins the run via taskset and NUM_THREADS becomes
# --num-threads.  Pair them, for example:
#   CPU_LIST=0 NUM_THREADS=1 bash benchmark.castella.rounds.bash
#
# CPU_LIST also selects the core for PIN below, which is not opt-in, so setting
# it moves benchmark.hash-programs.bash's single-threaded rows too.
#
# Core 0 is the default, not the recommendation.  It is the boot CPU and takes
# the tick, RCU housekeeping, and most interrupts.  Prefer a non-zero core
# whose SMT sibling is idle.
NUM_THREADS=${NUM_THREADS:-0}
PIN_CMD=()
if [[ -n "${CPU_LIST:-}" ]] && command -v taskset > /dev/null
then
    PIN_CMD=(taskset -c "$CPU_LIST")
fi

# Pins an individual single-threaded command to one core.  This is spliced into
# a command string that hyperfine, running no shell by default, splits on
# whitespace, so CPU_LIST must contain no spaces.  4 and 4,5 work, '4, 5' does not.
PIN=
command -v taskset > /dev/null && PIN="taskset -c ${CPU_LIST:-0} "

# Print a summary of the exported CSV results of hyperfine.
# The output is sorted by median time.
function print_hyperfine_summary_csv
{
    local CSV="$1"

    # Field 1 is "command"
    # Field 5 is "time_wall_clock_median"
    # Field 2 is "time_wall_clock_unit"
    #
    # hyperfine quotes a command that contains a comma, as with CPU_LIST=4,5,
    # so FPAT keeps a quoted field whole where -F ',' would split it.
    # Only gawk has FPAT.
    {
        printf 'command\tmedian\n' ;
        gawk -v FPAT='([^,]*)|("([^"]|"")+")' '
            NR>1 {
                if ($1 ~ /^"/) { $1 = substr($1, 2, length($1) - 2); gsub(/""/, "\"", $1) }
                printf "%s\t%0.3f %s\n", $1, $5, $2
            }' "$CSV" |
            sort --field-separator=$'\t' --key 2 --general-numeric-sort ;
    } | column --table --input-separator=$'\t'
}
