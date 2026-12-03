#!/usr/bin/env python3
"""Tables and figures for one benchmark run.

    python3 scripts/plot.py runs/<id>

Reads `meta.json` and the measurements (`micro.jsonl`, `revocation.jsonl`, `scaling.jsonl`,
`calls.jsonl`, `churn.jsonl`, `macro.jsonl`, `setup.jsonl`, `kernel-stats.jsonl`) from the run
directory, as `tessera bench` wrote them, and writes into the same directory:

    micro.md, micro.png, micro.svg              what each operation costs under each condition
    revocation.md, revocation.png, revocation.svg   how long a revocation and a grant take
    scaling.md, scaling.png, scaling.svg        an open with more capabilities and longer paths
    calls.md, calls.png, calls.svg              the harness's own work on a call, by capabilities
    churn.md                                    what a process saw while other capabilities changed
    macro.md, macro.png, macro.svg              whole programs, and a tool call around nothing
    kernel-stats.md                             the kernel's own count of the programs' run time

Every number in the thesis that comes from a benchmark is copied from these files, never typed.

The statistics are made over rounds. A round goes through the conditions once; its timed runs
share a process, a load of the programs and a moment on the machine, so they are not
independent of each other, and treating them as if they were makes intervals too narrow. A
round therefore counts as one observation: the median of its runs. A difference between two
conditions is taken inside each round, where both were measured within the same minute, and
the differences are treated the same way. Intervals are 95% bootstrap intervals of the median,
drawn over rounds with a fixed seed, so the same run directory always gives the same tables.
"""

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

RESAMPLES = 10_000
SEED = 20261202

# With fewer rounds than this no interval is given. Five differences that all have the same
# sign turn up by chance once in sixteen times; six, once in thirty-two.
MIN_ROUNDS = 6

# A whole program that runs for less than this is mostly the start of a process, and the
# timer's own error is a good part of what is measured.
SHORT_RUN_NS = 50e6

# The order of the tables and of the bars.
OPERATIONS = ["open", "open-denied", "connect", "send", "spawn"]
CONDITIONS = ["unloaded", "outside", "inside", "landlock"]
OPERATION_NAMES = {
    "open": "open and close a file",
    "open-denied": "open, refused",
    "connect": "connect to a local listener",
    "send": "send a byte on a connected socket",
    "spawn": "start /usr/bin/true and wait",
}
WORKLOADS = ["unpack", "search", "run-per-file", "compute"]
WORKLOAD_NAMES = {
    "unpack": "unpack an archive",
    "search": "search a tree (grep -r)",
    "run-per-file": "start a program per file",
    "compute": "compute in Python",
}
CONDITION_NAMES = {
    "unloaded": "not loaded",
    "outside": "loaded,\noutside",
    "inside": "loaded,\ninside",
    "landlock": "Landlock",
}

# Three hues that stay apart for colour-blind readers (checked, all pairs). Two of them are
# pale against white, so every bar also carries its condition as a label and its value as text.
COLOURS = {"unloaded": "#257de0", "outside": "#f47230", "inside": "#00b894", "landlock": "#8e5bd0"}
TEXT = "#191919"
QUIET = "#666666"
GRID = "#e6e6e6"

ROUNDS_NOTE = (
    "A round gives one number, the median of its timed runs. The table has the median of "
    "those numbers over the rounds, with a 95% bootstrap interval drawn over rounds. A "
    "difference is taken inside each round and treated the same way; \"not distinguishable "
    "from zero\" means that its interval includes zero. With fewer than "
    f"{MIN_ROUNDS} rounds there is no interval: the table then has the smallest and the "
    "largest round, and a difference stands without one."
)


def read_lines(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def per_round(values_by_round):
    """One number per round: the median of what was measured in it."""
    return {
        number: float(np.median(values)) for number, values in sorted(values_by_round.items())
    }


def median_interval(values, rng):
    """The median of `values`, one per round, and a 95% bootstrap interval of it. With too few
    rounds to draw from, the smallest and the largest stand in for the interval."""
    values = np.asarray(list(values), dtype=float)
    if len(values) < MIN_ROUNDS:
        return float(np.median(values)), float(values.min()), float(values.max())
    picks = rng.integers(0, len(values), size=(RESAMPLES, len(values)))
    medians = np.median(values[picks], axis=1)
    low, high = np.percentile(medians, [2.5, 97.5])
    return float(np.median(values)), float(low), float(high)


def paired(ours, theirs):
    """The differences between two conditions, one per round both were measured in."""
    return [ours[number] - theirs[number] for number in sorted(ours) if number in theirs]


def against(ours, theirs, rng):
    """How `ours` differs from `theirs`, both as one number per round: a table cell."""
    differences = paired(ours, theirs)
    if not differences:
        return "no round in common"
    delta, low, high = median_interval(differences, rng)
    share = 100 * delta / float(np.median(list(theirs.values())))
    cell = f"{duration(delta, signed=True)} ({share:+.1f}%)"
    if len(differences) < MIN_ROUNDS:
        rounds = "one round" if len(differences) == 1 else f"{len(differences)} rounds"
        return cell + f", {rounds}: too few for an interval"
    cell += f", interval {duration(low, signed=True)} to {duration(high, signed=True)}"
    if low <= 0 <= high:
        cell += ", not distinguishable from zero"
    return cell


def group(rows, key, value):
    """`rows` as {key(row): {round: [value(row), ...]}}."""
    cells = {}
    for row in rows:
        cells.setdefault(key(row), {}).setdefault(row["round"], []).append(value(row))
    return cells


def duration(nanoseconds, signed=False):
    """A duration with a unit that keeps three or four digits in front."""
    sign = "+" if signed and nanoseconds >= 0 else ""
    size = abs(nanoseconds)
    if size >= 1e6:
        return f"{sign}{nanoseconds / 1e6:.2f} ms"
    if size >= 1e3:
        return f"{sign}{nanoseconds / 1e3:.2f} µs"
    return f"{sign}{nanoseconds:.0f} ns"


def machine_line(meta):
    """What a reader must know before believing a number: one line on top of every table."""
    machine = meta.get("machine", {})
    yes_no = {True: "yes", False: "no", None: "unknown"}
    parts = [
        f"Machine: {machine.get('cpu_model') or 'unknown processor'}",
        f"kernel {meta.get('kernel', '?')}",
        f"virtual machine: {yes_no[machine.get('virtual')]}",
        f"governor: {machine.get('governor') or 'unknown'}",
        f"turbo off: {yes_no[machine.get('no_turbo')]}",
        f"probe pinned to CPU {machine.get('pinned_cpu', '?')}",
        f"test files on {machine.get('test_files_on') or 'an unknown file system'}",
        f"{meta.get('profile', '?')} build of commit {meta.get('commit', '?')}",
    ]
    line = ", ".join(parts) + "."
    warnings = []
    if machine.get("virtual"):
        warnings.append("measured in a virtual machine")
    if meta.get("quick"):
        warnings.append("a quick run with few repetitions")
    if meta.get("kernel_stats"):
        warnings.append("the kernel was counting the run time of every BPF program")
    if warnings:
        line += f"\n\n**Not a result: {' and '.join(warnings)}.**"
    return line


def clean(axis):
    """Axes that stay in the background."""
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    for side in ("left", "bottom"):
        axis.spines[side].set_color(GRID)
    axis.tick_params(which="both", colors=QUIET, length=0)
    axis.yaxis.grid(True, color=GRID, linewidth=0.8)
    axis.set_axisbelow(True)


def micro(run, meta, samples):
    rng = np.random.default_rng(SEED)
    cells = group(
        samples,
        lambda sample: (sample["operation"], sample["condition"]),
        lambda sample: sample["nanoseconds"] / sample["iterations"],
    )
    cells = {key: per_round(rounds) for key, rounds in cells.items()}
    reported = {}
    for sample in samples:
        if "reported" in sample:
            key = (sample["operation"], sample["condition"])
            seen, asked = reported.get(key, (0, 0))
            reported[key] = (seen + sample["reported"], asked + sample["iterations"])

    rows = []
    stats = {}
    for operation in OPERATIONS:
        # A refused open is compared with the same open where it is allowed.
        base_operation = "open" if operation == "open-denied" else operation
        for condition in CONDITIONS:
            values = cells.get((operation, condition))
            if not values:
                continue
            median, low, high = median_interval(values.values(), rng)
            stats[(operation, condition)] = (median, low, high)
            compared = []
            for baseline in ("unloaded", "outside"):
                theirs = cells.get((base_operation, baseline))
                if (operation, condition) == (base_operation, baseline):
                    compared.append("baseline")
                elif (condition, baseline) == ("landlock", "outside"):
                    # Under `landlock` no eBPF program is loaded: there is no "outside" of it.
                    compared.append("")
                elif theirs and CONDITIONS.index(baseline) < CONDITIONS.index(condition):
                    compared.append(against(values, theirs, rng))
                else:
                    compared.append("")
            rows.append(
                f"| {OPERATION_NAMES[operation]} | `{condition}` | {duration(median)} | "
                f"{duration(low)} to {duration(high)} | {compared[0]} | {compared[1]} | "
                f"{len(values)} |"
            )

    table = [
        machine_line(meta),
        "",
        "Time per operation. `unloaded`: no eBPF program is loaded. `outside`: the programs "
        "are loaded and the measured process is in a cgroup they were not told about. "
        "`inside`: it is in a tool call's cgroup, in enforce mode, holding the capabilities it "
        "needs. `inside` against `outside` is what the lookup costs; `outside` against "
        "`unloaded` is what every other process on the machine pays.",
        *(
            [
                "",
                "`landlock` is the comparison: no eBPF program is loaded, and the process is "
                "confined by Landlock rules made from the same capabilities. Only opens are "
                "measured under it. Landlock reports nothing to the harness, so the time of an "
                "open it refuses holds no report.",
            ]
            if any(condition == "landlock" for _, condition in stats)
            else []
        ),
        "",
        ROUNDS_NOTE,
        "",
        "| Operation | Condition | Median | 95% interval | Against `unloaded` | "
        "Against `outside` | Rounds |",
        "|---|---|---|---|---|---|---|",
        *rows,
    ]
    for (operation, condition), (seen, asked) in sorted(reported.items()):
        if operation == "open-denied":
            table += [
                "",
                f"Of {asked} refused opens under `{condition}`, the kernel reported {seen} to "
                "the harness. The time of a refused open includes writing that report.",
            ]
    (run / "micro.md").write_text("\n".join(table) + "\n")

    # One panel per operation: their times differ a thousandfold, and no single axis shows
    # them all. A refused open sits beside the allowed ones, hatched.
    panels = []
    for operation in ("open", "connect", "send", "spawn"):
        if (operation, "unloaded") not in stats:
            continue
        bars = [(operation, condition) for condition in CONDITIONS if (operation, condition) in stats]
        for confined in ("inside", "landlock"):
            if operation == "open" and ("open-denied", confined) in stats:
                bars.append(("open-denied", confined))
        drawn = [
            (condition, stats[(operation_, condition)], operation_ == "open-denied")
            for operation_, condition in bars
        ]
        panels.append((OPERATION_NAMES[operation], "operation", drawn))
    bar_panels(run / "micro", panels)
    return cells


def bar_panels(stem, panels):
    """One panel of bars per entry of `panels`: a title, what one bar's time is "per", and
    the bars as (condition, (median, low, high) in nanoseconds, whether hatched)."""
    if not panels:
        return
    # A panel is as wide as its bars need: a label under each bar takes the same room in
    # every panel, also where there are six bars.
    slots = [max(len(bars), 3) for _, _, bars in panels]
    figure, axes = plt.subplots(
        1, len(panels), figsize=(1.14 * sum(slots), 3.6), squeeze=False, width_ratios=slots,
    )
    for axis, (title, per, bars) in zip(axes[0], panels):
        top = max(high for _, (_, _, high), _ in bars)
        unit, scale = ("ms", 1e6) if top >= 1e6 else ("µs", 1e3) if top >= 1e4 else ("ns", 1.0)
        for position, (condition, values, hatched) in enumerate(bars):
            median, low, high = (value / scale for value in values)
            axis.bar(
                position,
                median,
                width=0.56,
                color=COLOURS[condition],
                hatch="///" if hatched else None,
                edgecolor="white",
                linewidth=0.8,
            )
            axis.errorbar(
                position, median, yerr=[[median - low], [high - median]],
                color=TEXT, linewidth=1, capsize=3,
            )
            axis.annotate(
                three_digits(median), (position, high), xytext=(0, 4), textcoords="offset points",
                ha="center", va="bottom", fontsize=9, color=TEXT,
            )
        names = [
            CONDITION_NAMES[condition] + ("\n(refused)" if hatched else "")
            for condition, _, hatched in bars
        ]
        axis.set_xticks(range(len(bars)), names, fontsize=8.5)
        # Two bars get the room of three, in the middle of it, so that bars are equally wide
        # in every panel.
        spare = max(3 - len(bars), 0) / 2
        axis.set_xlim(-0.6 - spare, len(bars) - 0.4 + spare)
        axis.set_ylim(0, top / scale * 1.18)
        axis.set_ylabel(f"{unit} per {per}", color=QUIET, fontsize=9)
        axis.set_title(title, fontsize=10, color=TEXT, loc="left")
        clean(axis)
    figure.tight_layout()
    figure.savefig(f"{stem}.png", dpi=200)
    figure.savefig(f"{stem}.svg")
    plt.close(figure)


def three_digits(value):
    return f"{value:.0f}" if value >= 100 else f"{value:.1f}" if value >= 10 else f"{value:.2f}"


def end_labels(figure, axis, labels):
    """Writes a label to the right of the last point of each line: `labels` is a list of
    (x, y, text). Lines that end close together would have their labels on top of each
    other, so the labels are moved apart, and each stays as near to its line as that allows.
    Call it when the limits and scales of the axis are set."""
    gap = 11  # points between the middles of two labels: a line of this text and a little air
    figure.canvas.draw()
    to_points = 72 / figure.dpi
    placed = []
    for x, y, text in sorted(labels, key=lambda label: label[1]):
        at = axis.transData.transform((x, y))[1] * to_points
        shown = at if not placed else max(at, placed[-1] + gap)
        placed.append(shown)
        axis.annotate(
            text, (x, y), xytext=(8, shown - at), textcoords="offset points", ha="left",
            va="center", fontsize=8.5, color=TEXT,
        )


def scaling(run, meta, samples):
    rng = np.random.default_rng(SEED)
    cells = group(
        samples,
        lambda sample: (sample.get("path_bytes"), sample["capabilities"]),
        lambda sample: sample["nanoseconds"] / sample["iterations"],
    )
    cells = {key: per_round(rounds) for key, rounds in cells.items()}
    # A run from before paths of several lengths were measured has one series, of no stated
    # length.
    lengths = sorted({length for length, _ in cells}, key=lambda length: length or 0)
    sizes = sorted({size for _, size in cells})
    stats = {key: median_interval(values.values(), rng) for key, values in cells.items()}
    rows = []
    for length in lengths:
        for size in sizes:
            if (length, size) not in cells:
                continue
            median, low, high = stats[(length, size)]
            base = cells.get((length, sizes[0]))
            compared = (
                "baseline" if size == sizes[0] else against(cells[(length, size)], base, rng)
            )
            rows.append(
                f"| {length or 'not recorded'} | {size} | {duration(median)} | "
                f"{duration(low)} to {duration(high)} | {compared} | "
                f"{len(cells[(length, size)])} |"
            )
    table = [
        machine_line(meta),
        "",
        "Time to open and close one allowed file, in a tool call's cgroup in enforce mode, by "
        "the length of the file's path and the number of capabilities the call holds. The "
        f"capabilities beyond the first {sizes[0]} are the directories above the file, one "
        "rule each, and rules that agree with the file's path up to some byte and differ "
        "after it, the byte moving along the whole path: the rules a lookup of this path "
        "cannot step around.",
        "",
        ROUNDS_NOTE,
        "",
        f"| Path, bytes | Capabilities held | Median | 95% interval | Against {sizes[0]} held "
        "| Rounds |",
        "|---|---|---|---|---|---|",
        *rows,
    ]
    (run / "scaling.md").write_text("\n".join(table) + "\n")

    # Lines from zero: the question is whether they rise, and a cut axis would make any
    # wobble look like a slope. The sizes are a decade apart, so the size axis is logarithmic.
    # One line per length of path, told apart by its marker and by a label at its end.
    figure, axis = plt.subplots(figsize=(5.6, 3.6))
    hues = [COLOURS["unloaded"], COLOURS["outside"], COLOURS["inside"]]
    markers = ["o", "s", "^"]
    labels = []
    for index, length in enumerate(lengths):
        drawn = [size for size in sizes if (length, size) in stats]
        medians = [stats[(length, size)][0] for size in drawn]
        lows = [stats[(length, size)][0] - stats[(length, size)][1] for size in drawn]
        highs = [stats[(length, size)][2] - stats[(length, size)][0] for size in drawn]
        axis.errorbar(
            drawn, medians, yerr=[lows, highs], color=hues[index % 3], ecolor=TEXT,
            linewidth=2, elinewidth=1, capsize=3, marker=markers[index % 3], markersize=6,
        )
        name = f"{length} bytes" if length else "path"
        labels.append((drawn[-1], medians[-1], f"{name}: {duration(medians[-1])}"))
    axis.set_xscale("log")
    axis.set_xticks(sizes, [f"{size:,}" for size in sizes])
    axis.minorticks_off()
    axis.set_xlim(sizes[0] / 1.6, sizes[-1] * 6)
    axis.set_ylim(0, max(high for _, _, high in stats.values()) * 1.25)
    end_labels(figure, axis, labels)
    axis.set_xlabel("capabilities held by the call", color=QUIET, fontsize=9)
    axis.set_ylabel("ns per open and close", color=QUIET, fontsize=9)
    axis.set_title(
        "An allowed open, by capabilities held and length of path", fontsize=10, color=TEXT,
        loc="left",
    )
    clean(axis)
    figure.tight_layout()
    figure.savefig(run / "scaling.png", dpi=200)
    figure.savefig(run / "scaling.svg")
    plt.close(figure)


def call_costs(run, meta, calls):
    steps = [
        ("begin_ns", "Begin the call"),
        ("revoke_ns", "Revoke one capability"),
        ("grant_ns", "Grant one capability"),
        ("end_ns", "End the call"),
    ]
    sizes = sorted({call["capabilities"] for call in calls})
    values = {
        (size, key): np.array(
            [call[key] for call in calls if call["capabilities"] == size], dtype=float
        )
        for size in sizes
        for key, _ in steps
    }
    table = [
        machine_line(meta),
        "",
        "The harness's own work on one tool call, by the number of capabilities the call "
        "holds. No process runs in the call. Beginning it makes a cgroup and writes every "
        "rule to the kernel; a revocation or a grant works out the rules of the call again "
        "and writes what changed. The median over the calls, and the 99th percentile in "
        "brackets.",
        "",
        "| Capabilities held | " + " | ".join(name for _, name in steps) + " | Calls |",
        "|---|---|---|---|---|---|",
    ]
    for size in sizes:
        cells = [
            f"{duration(np.median(values[(size, key)]))} "
            f"({duration(np.percentile(values[(size, key)], 99))})"
            for key, _ in steps
        ]
        table.append(f"| {size} | " + " | ".join(cells) + f" | {len(values[(size, 'begin_ns')])} |")
    (run / "calls.md").write_text("\n".join(table) + "\n")

    # Both axes logarithmic: the sizes are a decade apart, and the question is by what power
    # of the size the time grows. A slope of one decade per decade is linear growth.
    figure, axis = plt.subplots(figsize=(5.6, 3.6))
    drawn = [("begin_ns", "begin", "o", COLOURS["unloaded"]), ("revoke_ns", "revoke one", "s", COLOURS["outside"])]
    labels = []
    for key, name, marker, colour in drawn:
        medians = [np.median(values[(size, key)]) / 1e3 for size in sizes]
        axis.plot(sizes, medians, color=colour, linewidth=2, marker=marker, markersize=6)
        labels.append((sizes[-1], medians[-1], f"{name}: {duration(medians[-1] * 1e3)}"))
    axis.set_xscale("log")
    axis.set_yscale("log")
    axis.set_xticks(sizes, [f"{size:,}" for size in sizes])
    axis.minorticks_off()
    axis.set_xlim(sizes[0] / 1.6, sizes[-1] * 12)
    end_labels(figure, axis, labels)
    axis.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    axis.set_xlabel("capabilities held by the call", color=QUIET, fontsize=9)
    axis.set_ylabel("µs, logarithmic", color=QUIET, fontsize=9)
    axis.set_title("The harness's work on a call", fontsize=10, color=TEXT, loc="left")
    clean(axis)
    figure.tight_layout()
    figure.savefig(run / "calls.png", dpi=200)
    figure.savefig(run / "calls.svg")
    plt.close(figure)


def churn(run, meta, rows):
    names = {
        "unrelated": "a capability for a file beside the process's own",
        "overlapping": "a capability for the whole directory, execute only",
    }
    table = [
        machine_line(meta),
        "",
        "A process opens a file it may read, again and again, and now and then a file it may "
        "not, while another capability of the same call is granted and revoked. A change is "
        "several writes to the kernel's table of rules, and the process can be judged between "
        "two of them. An open of the first file that is refused, or one of the second that "
        "works, would be a change that reached something it had nothing to do with.",
        "",
        "| What came and went | Capabilities held | Changes | Opens of the allowed file | "
        "Wrongly refused | Tries of the other file | Wrongly allowed |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        table.append(
            f"| {names.get(row['change'], row['change'])} | {row['capabilities']} | "
            f"{row['changes']:,} | {row['opens']:,} | {row['wrong_refusals']} | "
            f"{row['denied_tries']:,} | {row['wrong_allows']} |"
        )
    (run / "churn.md").write_text("\n".join(table) + "\n")


def whole_programs(run, meta, rows, setups):
    rng = np.random.default_rng(SEED)
    cells = {}
    commands = {}
    for row in rows:
        key = (row["workload"], row["condition"])
        cells.setdefault(key, {}).setdefault(row["round"], []).extend(
            seconds * 1e9 for seconds in row["seconds"]
        )
        commands[row["workload"]] = row["command"]
    cells = {key: per_round(rounds) for key, rounds in cells.items()}

    table = [machine_line(meta), ""]
    panels = []
    short = []
    if cells:
        table += [
            "Whole programs, each run timed by `hyperfine`, which itself runs as a tool does. "
            "The first three do little but make system calls on a tree of small text files, "
            "and every one of those calls passes the kernel side: they are an upper bound on "
            "what enforcement costs a program, not typical work. The last one computes. "
            "`unloaded`: no eBPF program is loaded, the program in a cgroup of its own. "
            "`inside`: in a tool call's cgroup, in enforce mode, holding what the program "
            "needs.",
            "",
            ROUNDS_NOTE,
            "",
            "| Program | Condition | Median | 95% interval | Against `unloaded` | Rounds |",
            "|---|---|---|---|---|---|",
        ]
        for workload in WORKLOADS:
            bars = []
            for condition in CONDITIONS:
                values = cells.get((workload, condition))
                if not values:
                    continue
                stats = median_interval(values.values(), rng)
                baseline = cells.get((workload, "unloaded"))
                compared = (
                    against(values, baseline, rng)
                    if baseline and condition != "unloaded"
                    else "baseline"
                )
                table.append(
                    f"| {WORKLOAD_NAMES[workload]} | `{condition}` | {duration(stats[0])} | "
                    f"{duration(stats[1])} to {duration(stats[2])} | {compared} | {len(values)} |"
                )
                bars.append((condition, stats, False))
                if condition == "unloaded" and stats[0] < SHORT_RUN_NS:
                    short.append(WORKLOAD_NAMES[workload])
            if bars:
                panels.append((WORKLOAD_NAMES[workload], "run", bars))
        table.append("")
        for workload in WORKLOADS:
            if workload in commands:
                table.append(f"- {WORKLOAD_NAMES[workload]}: `{commands[workload]}`")
        table.append("")
        if short:
            table += [
                f"**Too short to measure: {', '.join(short)}.** A run of less than "
                f"{SHORT_RUN_NS / 1e6:.0f} ms is mostly the start of a process.",
                "",
            ]

    steps = [
        ("begin_ns", "Begin the call"),
        ("run_ns", "Run `/usr/bin/true`"),
        ("end_ns", "End the call"),
    ]
    by_condition = {}
    for setup in setups:
        by_condition.setdefault(setup["condition"], []).append(setup)
    if by_condition:
        table += [
            "A tool call around a program that does nothing. Under `unloaded` there is no "
            "call to begin or end, and what is left is the start of a program. Under "
            "`inside` the call gets a cgroup and its capabilities are written before the "
            "program starts, and both are removed after it. The steps are medians over all "
            "calls; the whole call is treated by rounds like the programs above."
            + (
                " Under `landlock`, the comparison, the call gets a cgroup as well, its "
                "capabilities become Landlock rules (each needs its file opened), and the "
                "program applies them to itself before it runs."
                if "landlock" in by_condition
                else ""
            ),
            "",
            "| Condition | " + " | ".join(name for _, name in steps) + " | Whole call | "
            "Against `unloaded` | Rounds |",
            "|---|---|---|---|---|---|---|",
        ]
        # A run from before the calls were made in rounds counts as one round.
        whole = group(
            [{"round": 1, **setup} for setup in setups],
            lambda setup: setup["condition"],
            lambda setup: sum(setup[key] for key, _ in steps),
        )
        whole = {condition: per_round(rounds) for condition, rounds in whole.items()}
        bars = []
        for condition in CONDITIONS:
            calls = by_condition.get(condition)
            if not calls:
                continue
            medians = [duration(np.median([setup[key] for setup in calls])) for key, _ in steps]
            stats = median_interval(whole[condition].values(), rng)
            compared = (
                against(whole[condition], whole["unloaded"], rng)
                if "unloaded" in whole and condition != "unloaded"
                else "baseline"
            )
            table.append(
                f"| `{condition}` | " + " | ".join(medians) + f" | {duration(stats[0])} "
                f"({duration(stats[1])} to {duration(stats[2])}) | {compared} | "
                f"{len(whole[condition])} |"
            )
            bars.append((condition, stats, False))
        panels.append(("a tool call around `true`", "call", bars))
    (run / "macro.md").write_text("\n".join(table).rstrip() + "\n")
    bar_panels(run / "macro", panels)


def revocation(run, meta, flips):
    latencies = [flip for flip in flips if flip["kind"] == "latency"]
    stale = [flip for flip in flips if flip["kind"] == "stale"]
    series = [
        ("revoke_ns", "Revocation: from asking until the first refused open"),
        ("revoke_update_ns", "Revocation: the enforcer's own work"),
        ("grant_ns", "Grant: from asking until the first successful open"),
        ("grant_update_ns", "Grant: the enforcer's own work"),
    ]
    # A run from before this was measured with several numbers of capabilities has one, of
    # no stated size.
    sizes = sorted({flip.get("capabilities") for flip in latencies}, key=lambda size: size or 0)
    table = [machine_line(meta), ""]
    if latencies:
        table += [
            "A capability revoked and granted again while a process opens the file without "
            "pause, by the number of capabilities the call holds. Every change makes the "
            "harness work out all the rules of the call again.",
            "",
            "| Capabilities held | | Median | 99th percentile | Smallest | Largest | Changes |",
            "|---|---|---|---|---|---|---|",
        ]
        for size in sizes:
            of_size = [flip for flip in latencies if flip.get("capabilities") == size]
            for key, name in series:
                values = np.array([flip[key] for flip in of_size], dtype=float)
                table.append(
                    f"| {size or 'not recorded'} | {name} | {duration(np.median(values))} | "
                    f"{duration(np.percentile(values, 99))} | {duration(values.min())} | "
                    f"{duration(values.max())} | {len(values)} |"
                )
        table.append("")
    for flip in stale:
        seen = "an open was refused" if flip["refused"] else "no open was refused"
        table.append(
            f"Without the kernel side (enforcer `{flip['enforcer']}`), the same revocation "
            f"was followed for {flip['waited_ns'] / 1e6:.0f} ms: {seen}. The process keeps "
            "what it had for as long as it runs."
        )
    (run / "revocation.md").write_text("\n".join(table) + "\n")
    if not latencies:
        return

    # Two panels on one time axis, for the call that holds least: the others are in the
    # table. The axis is logarithmic: most changes arrive within a narrow band and a few take
    # many times longer, and both must be visible.
    latencies = [flip for flip in latencies if flip.get("capabilities") == sizes[0]]
    held = f", {sizes[0]} capabilities held" if sizes[0] else ""
    shown = [("revoke_ns", "Revocation"), ("grant_ns", "Grant")]
    values = {key: np.array([flip[key] for flip in latencies], dtype=float) / 1e3 for key, _ in shown}
    low = min(series.min() for series in values.values())
    high = max(series.max() for series in values.values())
    bins = np.logspace(np.log10(low * 0.9), np.log10(high * 1.1), 50)
    figure, axes = plt.subplots(2, 1, figsize=(6.4, 4.4), sharex=True)
    for axis, (key, name) in zip(axes, shown):
        axis.hist(values[key], bins=bins, color=COLOURS["unloaded"], edgecolor="white", linewidth=0.4)
        axis.set_xscale("log")
        marks = [("median", np.median(values[key])), ("99th percentile", np.percentile(values[key], 99))]
        for index, (label, at) in enumerate(marks):
            axis.axvline(at, color=TEXT, linewidth=1, linestyle="--" if index else "-")
            # The second label sits lower, so the two never share a line, and a label near
            # the right edge is written to the left of its mark.
            leftward = at > np.sqrt(bins[0] * bins[-1])
            axis.annotate(
                f"{label}\n{at:.1f} µs", (at, 1), xycoords=("data", "axes fraction"),
                xytext=(-4 if leftward else 4, -4 - 30 * index), textcoords="offset points",
                ha="right" if leftward else "left", va="top", fontsize=8.5, color=TEXT,
            )
        axis.set_title(
            f"{name}: time until the running process sees it{held}", fontsize=10, color=TEXT,
            loc="left",
        )
        axis.set_ylabel("repetitions", color=QUIET, fontsize=9)
        # Plain numbers on the time axis: 10, 20, 50, not powers of ten.
        axis.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
        axis.xaxis.set_minor_formatter(
            FuncFormatter(lambda value, _: f"{value:g}" if f"{value:e}"[0] in "25" else "")
        )
        clean(axis)
    axes[-1].set_xlabel("µs, logarithmic", color=QUIET, fontsize=9)
    figure.tight_layout()
    figure.savefig(run / "revocation.png", dpi=200)
    figure.savefig(run / "revocation.svg")
    plt.close(figure)


def kernel_stats(run, meta, counted, measured):
    """The kernel's own account of the programs' run time beside what the probe measured."""
    rng = np.random.default_rng(SEED)
    table = [
        machine_line(meta),
        "",
        "While an operation was measured under `inside`, the kernel counted how often each "
        "BPF program on an LSM hook ran and for how long (`kernel.bpf_stats_enabled`). The "
        "count is of every run of the program on the machine in that time, the measured "
        "process's and everybody else's, and it covers the program alone: not the way into "
        "it, and not the cost of counting, which this whole run paid. So the two columns on "
        "the right are two measurements of nearly the same thing by different clocks, and "
        "should agree in size, not to the nanosecond.",
        "",
        "| Operation | Program | Runs per operation | Time per run | Time per operation |",
        "|---|---|---|---|---|",
    ]
    totals = {}
    for operation in OPERATIONS:
        rows = [row for row in counted if row["operation"] == operation]
        for program in sorted({row["program"] for row in rows}):
            of_program = [row for row in rows if row["program"] == program]
            operations = sum(row["operations"] for row in of_program)
            runs = sum(row["run_count"] for row in of_program)
            time = sum(row["run_time_ns"] for row in of_program)
            totals[operation] = totals.get(operation, 0.0) + time / operations
            table.append(
                f"| {OPERATION_NAMES[operation]} | `{program}` | {runs / operations:.2f} | "
                f"{duration(time / runs)} | {duration(time / operations)} |"
            )
    table += [
        "",
        "| Operation | All programs, by the kernel's count | `inside` against `outside`, as "
        "the probe measured it in this run |",
        "|---|---|---|",
    ]
    for operation in OPERATIONS:
        if operation not in totals:
            continue
        base_operation = "open" if operation == "open-denied" else operation
        ours = measured.get((operation, "inside"))
        theirs = measured.get((base_operation, "outside"))
        compared = against(ours, theirs, rng) if ours and theirs else "not measured"
        table.append(
            f"| {OPERATION_NAMES[operation]} | {duration(totals[operation])} | {compared} |"
        )
    (run / "kernel-stats.md").write_text("\n".join(table) + "\n")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: plot.py <run directory>")
    run = Path(sys.argv[1])
    meta_file = run / "meta.json"
    if not meta_file.is_file():
        sys.exit(f"{run} is not a run directory: it has no meta.json")
    meta = json.loads(meta_file.read_text())
    if meta.get("kind") != "bench":
        sys.exit(f"{run} is not a benchmark run")
    samples = read_lines(run / "micro.jsonl")
    flips = read_lines(run / "revocation.jsonl")
    held = read_lines(run / "scaling.jsonl")
    calls = read_lines(run / "calls.jsonl")
    changes = read_lines(run / "churn.jsonl")
    programs = read_lines(run / "macro.jsonl")
    setups = read_lines(run / "setup.jsonl")
    counted = read_lines(run / "kernel-stats.jsonl")
    measured = micro(run, meta, samples) if samples else {}
    if flips:
        revocation(run, meta, flips)
    if held:
        scaling(run, meta, held)
    if calls:
        call_costs(run, meta, calls)
    if changes:
        churn(run, meta, changes)
    if programs or setups:
        whole_programs(run, meta, programs, setups)
    if counted:
        kernel_stats(run, meta, counted, measured)
    if not (samples or flips or held or calls or changes or programs or setups):
        sys.exit(f"{run} holds no measurements")


if __name__ == "__main__":
    main()
