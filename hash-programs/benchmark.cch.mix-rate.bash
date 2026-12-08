#!/usr/bin/bash
# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# shellcheck disable=SC1091
source ./benchmark-common.bash

# shellcheck disable=SC2043
for prog in ./cch
do
    if ! test -x "$prog"
    then
        printf '%q: %q is not executable\n' "$SCRIPT_NAME" "$prog" 1>&2
        exit 1
    fi
done

# Vary --mix-rate
#
# At the default 64 KiB chunk, a leaf takes 257 absorptions, so a higher rate
# never mixes in a leaf, and those rows should match --mix-rate=0.
CSV="${OUTPUT_DIR}/benchmark.cch.mix-rate.${DATETIME}.csv"
"${PIN_CMD[@]}" hyperfine --metrics=time_wall_clock:ms --style=color --warmup=5 \
    --export-csv "$CSV" \
    --parameter-list MIX-RATE 1,2,3,4,6,8,12,16,24,32,48,64,96,128,192,256,384,512,768,1024,1536,2048,0 \
    "./cch --mix-rate={MIX-RATE} --num-threads=${NUM_THREADS} ${CASTELLA_TMP}/test.txt" || exit

print_hyperfine_summary_csv "$CSV"

printf '\nExported results: %q\n' "$CSV"
