# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# pylint: disable=invalid-name
# pylint: disable=missing-module-docstring

__author__ = 'Steven Ward'
__license__ = 'MPL-2.0'
__version__ = '2026-06-08'

import argparse
import csv

import matplotlib.pyplot as plt

parser = argparse.ArgumentParser()

parser.add_argument(
        '--xlog',
        action='store_true',
        help='Make the X-axis logarithmic'
        )

parser.add_argument(
        '-c', '--column',
        choices=['mean', 'median', 'min', 'max'],
        default='median',
        help='The results column to plot for the Y-axis (default: median)'
        )

parser.add_argument(
        'FILE',
        help='The CSV results file'
        )

args = parser.parse_args()

try:
    with open(args.FILE, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        if not reader.fieldnames:
            parser.error(f"{args.FILE}: empty or missing header row")
        fieldnames = list(reader.fieldnames)
        x_axis_col = fieldnames[-1]  # The parameter that varied is the last column.
        if not x_axis_col.startswith('parameter_'):
            parser.error(f"{args.FILE}: last column {x_axis_col!r} is not a 'parameter_*' "
                         f"column; this CSV has no swept parameter to plot against")
        if not rows:
            parser.error(f"{args.FILE}: no data rows")
except OSError as e:
    parser.error(f"{args.FILE}: {e.strerror}")
except (UnicodeDecodeError, csv.Error) as e:
    parser.error(f"{args.FILE}: {e}")

y_axis_col = 'time_wall_clock_' + args.column
unit_col = 'time_wall_clock_unit'

for col in (y_axis_col, unit_col):
    if col not in fieldnames:
        parser.error(f"{args.FILE}: no {col!r} column "
                     f"(have: {', '.join(fieldnames)})")

xlabel = x_axis_col.removeprefix('parameter_').title()
ylabel = args.column.title() + f' Time ({rows[0][unit_col]})'

try:
    x_data = [float(row[x_axis_col]) for row in rows]
    y_data = [float(row[y_axis_col]) for row in rows]
except (TypeError, ValueError) as e:
    parser.error(f"{args.FILE}: malformed numeric data: {e}")

plt.scatter(x_data, y_data)

if args.xlog:
    plt.xscale('symlog', base=2)

plt.title(xlabel + ' vs ' + ylabel)
plt.xlabel(xlabel)
plt.ylabel(ylabel)
plt.minorticks_on()
plt.grid()
plt.grid(which='minor', linestyle=':')
plt.show()
