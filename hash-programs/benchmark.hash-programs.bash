#!/usr/bin/bash
# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# shellcheck disable=SC1091
source ./benchmark-common.bash

for prog in ./castella ./cch
do
    if ! test -x "$prog"
    then
        printf '%q: %q is not executable\n' "$SCRIPT_NAME" "$prog" 1>&2
        exit 1
    fi
done

# hyperfine stops at a program it cannot start, losing every row timed so far.
for prog in hyperfine gawk column cksum uu-cksum openssl b3sum xxhsum
do
    if ! command -v "$prog" > /dev/null
    then
        printf '%q: %q is not in PATH\n' "$SCRIPT_NAME" "$prog" 1>&2
        exit 1
    fi
done

# The single-threaded rows are prefixed with ${PIN} to reduce scheduler noise.
# The multithreaded rows stay unpinned.

# To get the cksum algorithms, process by hand the contents of
# `man cksum` ("DIGEST").

# To get the uu-cksum algorithms, process by hand the contents of
# `man uu-cksum` ("Possible values:").

# To get the openssl digest algorithms, process by hand the output of
# `openssl list -digest-algorithms` ("Provided").
#
# When choosing between multiple equivalent names, like (KECCAK-KMAC-128 and CSHAKE-KECCAK-128)
# or (SHA-1 and SHA1), use the one that's shown in the tagged output of the command.

# To get the xxhsum hash types, process by hand the contents of
# `man xxhsum` ("-HHASHTYPE").

# Takes about 8:15
CSV="${OUTPUT_DIR}/benchmark.all.${DATETIME}.csv"
time hyperfine --metrics=time_wall_clock:ms --style=color --warmup=1 \
    --export-csv "$CSV" \
    --ignore-failure \
"${PIN}cksum --algorithm blake2b           ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm bsd               ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm crc               ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm crc32b            ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm md5               ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha1              ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha2 --length 224 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha2 --length 256 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha2 --length 384 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha2 --length 512 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha3 --length 224 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha3 --length 256 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha3 --length 384 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sha3 --length 512 ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sm3               ${CASTELLA_TMP}/test.txt" \
"${PIN}cksum --algorithm sysv              ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm blake2b               ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm blake3                ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm bsd                   ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm crc                   ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm crc32b                ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm md5                   ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha1                  ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha2 --length 224     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha2 --length 256     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha2 --length 384     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha2 --length 512     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha3 --length 224     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha3 --length 256     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha3 --length 384     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sha3 --length 512     ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm shake128 --length 256 ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm shake256 --length 512 ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sm3                   ${CASTELLA_TMP}/test.txt" \
"${PIN}uu-cksum --algorithm sysv                  ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -BLAKE2B-512                  ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -BLAKE2S-256                  ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -CSHAKE-128 -xoflen 32        ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -CSHAKE-256 -xoflen 64        ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -CSHAKE-KECCAK-128 -xoflen 32 ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -CSHAKE-KECCAK-256 -xoflen 64 ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -KECCAK-224                   ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -KECCAK-256                   ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -KECCAK-384                   ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -KECCAK-512                   ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -MD5                          ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -MD5-SHA1                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -RIPEMD-160                   ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA1                         ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-224                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-256                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-256/192                 ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-384                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-512                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-512/224                 ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA2-512/256                 ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA3-224                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA3-256                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA3-384                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHA3-512                     ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHAKE-128 -xoflen 32         ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SHAKE-256 -xoflen 64         ${CASTELLA_TMP}/test.txt" \
"${PIN}openssl dgst -SM3                          ${CASTELLA_TMP}/test.txt" \
"${PIN}./castella --num-threads=1 ${CASTELLA_TMP}/test.txt" \
"./castella --size=32 ${CASTELLA_TMP}/test.txt" \
"./castella --size=48 ${CASTELLA_TMP}/test.txt" \
"./castella --size=64 ${CASTELLA_TMP}/test.txt" \
"./castella --chunk-size=131072 --rounds=3 ${CASTELLA_TMP}/test.txt" \
"${PIN}./cch --num-threads=1      ${CASTELLA_TMP}/test.txt" \
"./cch ${CASTELLA_TMP}/test.txt" \
"./cch --chunk-size=131072 --mix-rate=0 ${CASTELLA_TMP}/test.txt" \
"b3sum --tag ${CASTELLA_TMP}/test.txt" \
"${PIN}b3sum --tag --no-mmap       ${CASTELLA_TMP}/test.txt" \
"${PIN}b3sum --tag --num-threads=1 ${CASTELLA_TMP}/test.txt" \
"${PIN}xxhsum --tag -H0 ${CASTELLA_TMP}/test.txt" \
"${PIN}xxhsum --tag -H1 ${CASTELLA_TMP}/test.txt" \
"${PIN}xxhsum --tag -H2 ${CASTELLA_TMP}/test.txt" \
"${PIN}xxhsum --tag -H3 ${CASTELLA_TMP}/test.txt" || exit

print_hyperfine_summary_csv "$CSV"

printf '\nExported results: %q\n' "$CSV"

# Example of most recent output (nproc=8)
:<<EOT

command                                                                               median
./cch --chunk-size=131072 --mix-rate=0 /tmp/tmp.pyJV19TJZ4/test.txt                   13.251 ms
./cch /tmp/tmp.pyJV19TJZ4/test.txt                                                    14.112 ms
./castella --chunk-size=131072 --rounds=3 /tmp/tmp.pyJV19TJZ4/test.txt                19.312 ms
b3sum --tag /tmp/tmp.pyJV19TJZ4/test.txt                                              27.347 ms
./castella --size=32 /tmp/tmp.pyJV19TJZ4/test.txt                                     34.459 ms
taskset -c 0 ./cch --num-threads=1      /tmp/tmp.pyJV19TJZ4/test.txt                  35.562 ms
./castella --size=48 /tmp/tmp.pyJV19TJZ4/test.txt                                     40.495 ms
taskset -c 0 xxhsum --tag -H2 /tmp/tmp.pyJV19TJZ4/test.txt                            40.707 ms
taskset -c 0 xxhsum --tag -H3 /tmp/tmp.pyJV19TJZ4/test.txt                            41.730 ms
taskset -c 0 uu-cksum --algorithm crc32b                /tmp/tmp.pyJV19TJZ4/test.txt  46.518 ms
taskset -c 0 uu-cksum --algorithm crc                   /tmp/tmp.pyJV19TJZ4/test.txt  46.616 ms
taskset -c 0 cksum --algorithm crc               /tmp/tmp.pyJV19TJZ4/test.txt         47.175 ms
taskset -c 0 cksum --algorithm crc32b            /tmp/tmp.pyJV19TJZ4/test.txt         47.561 ms
./castella --size=64 /tmp/tmp.pyJV19TJZ4/test.txt                                     48.008 ms
taskset -c 0 cksum --algorithm sysv              /tmp/tmp.pyJV19TJZ4/test.txt         56.311 ms
taskset -c 0 xxhsum --tag -H1 /tmp/tmp.pyJV19TJZ4/test.txt                            60.267 ms
taskset -c 0 uu-cksum --algorithm sysv                  /tmp/tmp.pyJV19TJZ4/test.txt  60.584 ms
taskset -c 0 b3sum --tag --num-threads=1 /tmp/tmp.pyJV19TJZ4/test.txt                 124.582 ms
taskset -c 0 uu-cksum --algorithm blake3                /tmp/tmp.pyJV19TJZ4/test.txt  129.668 ms
taskset -c 0 b3sum --tag --no-mmap       /tmp/tmp.pyJV19TJZ4/test.txt                 129.782 ms
taskset -c 0 xxhsum --tag -H0 /tmp/tmp.pyJV19TJZ4/test.txt                            146.475 ms
taskset -c 0 ./castella --num-threads=1 /tmp/tmp.pyJV19TJZ4/test.txt                  171.092 ms
taskset -c 0 uu-cksum --algorithm sha1                  /tmp/tmp.pyJV19TJZ4/test.txt  221.120 ms
taskset -c 0 cksum --algorithm sha1              /tmp/tmp.pyJV19TJZ4/test.txt         225.806 ms
taskset -c 0 openssl dgst -SHA1                         /tmp/tmp.pyJV19TJZ4/test.txt  231.911 ms
taskset -c 0 uu-cksum --algorithm bsd                   /tmp/tmp.pyJV19TJZ4/test.txt  232.778 ms
taskset -c 0 cksum --algorithm sha2 --length 256 /tmp/tmp.pyJV19TJZ4/test.txt         244.703 ms
taskset -c 0 uu-cksum --algorithm sha2 --length 224     /tmp/tmp.pyJV19TJZ4/test.txt  244.941 ms
taskset -c 0 uu-cksum --algorithm sha2 --length 256     /tmp/tmp.pyJV19TJZ4/test.txt  245.901 ms
taskset -c 0 cksum --algorithm sha2 --length 224 /tmp/tmp.pyJV19TJZ4/test.txt         248.685 ms
taskset -c 0 openssl dgst -SHA2-256/192                 /tmp/tmp.pyJV19TJZ4/test.txt  254.625 ms
taskset -c 0 openssl dgst -SHA2-224                     /tmp/tmp.pyJV19TJZ4/test.txt  256.093 ms
taskset -c 0 openssl dgst -SHA2-256                     /tmp/tmp.pyJV19TJZ4/test.txt  256.249 ms
taskset -c 0 uu-cksum --algorithm blake2b               /tmp/tmp.pyJV19TJZ4/test.txt  344.455 ms
taskset -c 0 openssl dgst -BLAKE2B-512                  /tmp/tmp.pyJV19TJZ4/test.txt  439.824 ms
taskset -c 0 cksum --algorithm blake2b           /tmp/tmp.pyJV19TJZ4/test.txt         444.213 ms
taskset -c 0 uu-cksum --algorithm md5                   /tmp/tmp.pyJV19TJZ4/test.txt  487.381 ms
taskset -c 0 cksum --algorithm md5               /tmp/tmp.pyJV19TJZ4/test.txt         490.989 ms
taskset -c 0 openssl dgst -MD5                          /tmp/tmp.pyJV19TJZ4/test.txt  497.143 ms
taskset -c 0 uu-cksum --algorithm sha2 --length 512     /tmp/tmp.pyJV19TJZ4/test.txt  522.417 ms
taskset -c 0 uu-cksum --algorithm sha2 --length 384     /tmp/tmp.pyJV19TJZ4/test.txt  523.929 ms
taskset -c 0 openssl dgst -SHA2-384                     /tmp/tmp.pyJV19TJZ4/test.txt  526.762 ms
taskset -c 0 openssl dgst -SHA2-512                     /tmp/tmp.pyJV19TJZ4/test.txt  528.646 ms
taskset -c 0 openssl dgst -SHA2-512/256                 /tmp/tmp.pyJV19TJZ4/test.txt  532.827 ms
taskset -c 0 openssl dgst -SHA2-512/224                 /tmp/tmp.pyJV19TJZ4/test.txt  533.516 ms
taskset -c 0 cksum --algorithm sha2 --length 384 /tmp/tmp.pyJV19TJZ4/test.txt         541.454 ms
taskset -c 0 cksum --algorithm sha2 --length 512 /tmp/tmp.pyJV19TJZ4/test.txt         544.397 ms
taskset -c 0 cksum --algorithm bsd               /tmp/tmp.pyJV19TJZ4/test.txt         558.798 ms
taskset -c 0 openssl dgst -SHAKE-128 -xoflen 32         /tmp/tmp.pyJV19TJZ4/test.txt  635.073 ms
taskset -c 0 openssl dgst -CSHAKE-KECCAK-128 -xoflen 32 /tmp/tmp.pyJV19TJZ4/test.txt  654.500 ms
taskset -c 0 openssl dgst -CSHAKE-128 -xoflen 32        /tmp/tmp.pyJV19TJZ4/test.txt  661.614 ms
taskset -c 0 openssl dgst -BLAKE2S-256                  /tmp/tmp.pyJV19TJZ4/test.txt  676.099 ms
taskset -c 0 openssl dgst -MD5-SHA1                     /tmp/tmp.pyJV19TJZ4/test.txt  686.210 ms
taskset -c 0 openssl dgst -SHA3-224                     /tmp/tmp.pyJV19TJZ4/test.txt  729.928 ms
taskset -c 0 openssl dgst -KECCAK-224                   /tmp/tmp.pyJV19TJZ4/test.txt  743.421 ms
taskset -c 0 uu-cksum --algorithm shake128 --length 256 /tmp/tmp.pyJV19TJZ4/test.txt  747.428 ms
taskset -c 0 cksum --algorithm sha3 --length 224 /tmp/tmp.pyJV19TJZ4/test.txt         753.654 ms
taskset -c 0 openssl dgst -SHA3-256                     /tmp/tmp.pyJV19TJZ4/test.txt  771.854 ms
taskset -c 0 openssl dgst -CSHAKE-KECCAK-256 -xoflen 64 /tmp/tmp.pyJV19TJZ4/test.txt  776.622 ms
taskset -c 0 openssl dgst -KECCAK-256                   /tmp/tmp.pyJV19TJZ4/test.txt  784.229 ms
taskset -c 0 openssl dgst -SHAKE-256 -xoflen 64         /tmp/tmp.pyJV19TJZ4/test.txt  785.654 ms
taskset -c 0 openssl dgst -CSHAKE-256 -xoflen 64        /tmp/tmp.pyJV19TJZ4/test.txt  785.831 ms
taskset -c 0 cksum --algorithm sha3 --length 256 /tmp/tmp.pyJV19TJZ4/test.txt         794.259 ms
taskset -c 0 uu-cksum --algorithm sha3 --length 224     /tmp/tmp.pyJV19TJZ4/test.txt  888.443 ms
taskset -c 0 uu-cksum --algorithm shake256 --length 512 /tmp/tmp.pyJV19TJZ4/test.txt  928.834 ms
taskset -c 0 uu-cksum --algorithm sha3 --length 256     /tmp/tmp.pyJV19TJZ4/test.txt  945.537 ms
taskset -c 0 uu-cksum --algorithm sm3                   /tmp/tmp.pyJV19TJZ4/test.txt  971.710 ms
taskset -c 0 openssl dgst -KECCAK-384                   /tmp/tmp.pyJV19TJZ4/test.txt  998.670 ms
taskset -c 0 openssl dgst -SHA3-384                     /tmp/tmp.pyJV19TJZ4/test.txt  1008.559 ms
taskset -c 0 cksum --algorithm sha3 --length 384 /tmp/tmp.pyJV19TJZ4/test.txt         1050.132 ms
taskset -c 0 openssl dgst -SM3                          /tmp/tmp.pyJV19TJZ4/test.txt  1052.056 ms
taskset -c 0 cksum --algorithm sm3               /tmp/tmp.pyJV19TJZ4/test.txt         1089.925 ms
taskset -c 0 uu-cksum --algorithm sha3 --length 384     /tmp/tmp.pyJV19TJZ4/test.txt  1194.139 ms
taskset -c 0 openssl dgst -RIPEMD-160                   /tmp/tmp.pyJV19TJZ4/test.txt  1264.651 ms
taskset -c 0 openssl dgst -KECCAK-512                   /tmp/tmp.pyJV19TJZ4/test.txt  1413.373 ms
taskset -c 0 openssl dgst -SHA3-512                     /tmp/tmp.pyJV19TJZ4/test.txt  1438.362 ms
taskset -c 0 cksum --algorithm sha3 --length 512 /tmp/tmp.pyJV19TJZ4/test.txt         1458.881 ms
taskset -c 0 uu-cksum --algorithm sha3 --length 512     /tmp/tmp.pyJV19TJZ4/test.txt  1728.938 ms

EOT
