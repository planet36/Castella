#!/usr/bin/bash
# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# shellcheck disable=SC1091
source ./benchmark-common.bash

# shellcheck disable=SC2043
for prog in castella
do
    if ! test -x "$prog"
    then
        printf '%q: ./%s is not executable\n' "$SCRIPT_NAME" "$prog" 1>&2
        exit 1
    fi
done

# Vary --rounds
CSV="${OUTPUT_DIR}/benchmark.castella.rounds.${DATETIME}.csv"
"${PIN_CMD[@]}" hyperfine --metrics=time_wall_clock:ms --style=color --warmup=5 \
    --export-csv "$CSV" \
    --parameter-scan ROUNDS 3 16 \
    "./castella --rounds={ROUNDS} --num-threads=${NUM_THREADS} ${CASTELLA_TMP}/test.txt" || exit

print_hyperfine_summary_csv "$CSV"

printf '\nExported results: %q\n' "$CSV"
