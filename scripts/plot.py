#!/usr/bin/env python3
"""Tables and figures for one benchmark run.

    python3 scripts/plot.py runs/<id>

Reads `meta.json` and the measurements (`micro.jsonl`, `revocation.jsonl`, `scaling.jsonl`,
`macro.jsonl`, `setup.jsonl`) from the run directory, as `tessera bench` wrote them, and writes
into the same directory:

    micro.md, micro.png, micro.svg              what each operation costs under each condition
    revocation.md, revocation.png, revocation.svg   how long a revocation and a grant take
    scaling.md, scaling.png, scaling.svg        an open with more and more capabilities held
    macro.md, macro.png, macro.svg              whole programs, and a tool call around nothing

Every number in the thesis that comes from a benchmark is copied from these files, never typed.
The intervals are 95% bootstrap intervals of the median, with a fixed seed, so the same run
directory always gives the same tables.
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

# The order of the tables and of the bars.
OPERATIONS = ["open", "open-denied", "connect", "spawn"]
CONDITIONS = ["unloaded", "outside", "inside"]
OPERATION_NAMES = {
    "open": "open and close a file",
    "open-denied": "open, refused",
    "connect": "connect to a local listener",
    "spawn": "start /usr/bin/true and wait",
}
WORKLOADS = ["unpack", "search", "run-per-file"]
WORKLOAD_NAMES = {
    "unpack": "unpack an archive",
    "search": "search a tree (grep -r)",
    "run-per-file": "start a program per file",
}
CONDITION_NAMES = {
    "unloaded": "not loaded",
    "outside": "loaded,\noutside",
    "inside": "loaded,\ninside",
}

# Three hues that stay apart for colour-blind readers (checked, all pairs). Two of them are
# pale against white, so every bar also carries its condition as a label and its value as text.
COLOURS = {"unloaded": "#257de0", "outside": "#f47230", "inside": "#00b894"}
TEXT = "#191919"
QUIET = "#666666"
GRID = "#e6e6e6"


def read_lines(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def median_interval(values, rng):
    """The median of `values` and a 95% bootstrap interval of it."""
    values = np.asarray(values, dtype=float)
    picks = rng.integers(0, len(values), size=(RESAMPLES, len(values)))
    medians = np.median(values[picks], axis=1)
    low, high = np.percentile(medians, [2.5, 97.5])
    return float(np.median(values)), float(low), float(high)


def difference_interval(values, baseline, rng):
    """The difference of two medians and a 95% bootstrap interval of it."""
    values = np.asarray(values, dtype=float)
    baseline = np.asarray(baseline, dtype=float)
    ours = np.median(values[rng.integers(0, len(values), size=(RESAMPLES, len(values)))], axis=1)
    theirs = np.median(
        baseline[rng.integers(0, len(baseline), size=(RESAMPLES, len(baseline)))], axis=1
    )
    low, high = np.percentile(ours - theirs, [2.5, 97.5])
    return float(np.median(values) - np.median(baseline)), float(low), float(high)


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
    cells = {}
    reported = {}
    for sample in samples:
        key = (sample["operation"], sample["condition"])
        cells.setdefault(key, []).append(sample["nanoseconds"] / sample["iterations"])
        if "reported" in sample:
            seen, asked = reported.get(key, (0, 0))
            reported[key] = (seen + sample["reported"], asked + sample["iterations"])

    rows = []
    stats = {}
    for operation in OPERATIONS:
        for condition in CONDITIONS:
            values = cells.get((operation, condition))
            if not values:
                continue
            median, low, high = median_interval(values, rng)
            stats[(operation, condition)] = (median, low, high)
            # A refused open is compared with the same open where nothing is loaded.
            base_operation = "open" if operation == "open-denied" else operation
            baseline = cells.get((base_operation, "unloaded"))
            if baseline and (operation, condition) != (base_operation, "unloaded"):
                compared = against(values, baseline, rng)
            else:
                compared = "baseline"
            rows.append(
                f"| {OPERATION_NAMES[operation]} | `{condition}` | {duration(median)} | "
                f"{duration(low)} to {duration(high)} | {compared} | {len(values)} |"
            )

    table = [
        machine_line(meta),
        "",
        "Time per operation: the median over the timed runs, with a 95% bootstrap interval of "
        "the median. `unloaded`: no eBPF program is loaded. `outside`: the programs are loaded "
        "and the measured process is in no managed cgroup. `inside`: it is in a tool call's "
        "cgroup, in enforce mode, holding the capabilities it needs.",
        "",
        "| Operation | Condition | Median | 95% interval | Against `unloaded` | Runs |",
        "|---|---|---|---|---|---|",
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
    for operation in ("open", "connect", "spawn"):
        if (operation, "unloaded") not in stats:
            continue
        bars = [(operation, condition) for condition in CONDITIONS if (operation, condition) in stats]
        if operation == "open" and ("open-denied", "inside") in stats:
            bars.append(("open-denied", "inside"))
        drawn = [
            (condition, stats[(operation_, condition)], operation_ == "open-denied")
            for operation_, condition in bars
        ]
        panels.append((OPERATION_NAMES[operation], "operation", drawn))
    bar_panels(run / "micro", panels)


def bar_panels(stem, panels):
    """One panel of bars per entry of `panels`: a title, what one bar's time is "per", and
    the bars as (condition, (median, low, high) in nanoseconds, whether hatched)."""
    if not panels:
        return
    figure, axes = plt.subplots(1, len(panels), figsize=(3.4 * len(panels), 3.6), squeeze=False)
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


def against(values, baseline, rng):
    """The difference of the medians of `values` and `baseline`, as a table cell."""
    delta, low, high = difference_interval(values, baseline, rng)
    share = 100 * delta / float(np.median(baseline))
    return (
        f"{duration(delta, signed=True)} ({share:+.1f}%), "
        f"interval {duration(low, signed=True)} to {duration(high, signed=True)}"
    )


def scaling(run, meta, samples):
    rng = np.random.default_rng(SEED)
    cells = {}
    for sample in samples:
        per_open = sample["nanoseconds"] / sample["iterations"]
        cells.setdefault(sample["capabilities"], []).append(per_open)
    sizes = sorted(cells)
    stats = {size: median_interval(cells[size], rng) for size in sizes}
    rows = []
    for size in sizes:
        median, low, high = stats[size]
        compared = "baseline" if size == sizes[0] else against(cells[size], cells[sizes[0]], rng)
        rows.append(
            f"| {size} | {duration(median)} | {duration(low)} to {duration(high)} | "
            f"{compared} | {len(cells[size])} |"
        )
    table = [
        machine_line(meta),
        "",
        "Time to open and close one allowed file, in a tool call's cgroup in enforce mode, by "
        "the number of capabilities the call holds. The capabilities beyond the first "
        f"{sizes[0]} are for files in the same directory as the one that is opened. The "
        "median over the timed runs, with a 95% bootstrap interval of the median.",
        "",
        f"| Capabilities held | Median | 95% interval | Against {sizes[0]} held | Runs |",
        "|---|---|---|---|---|",
        *rows,
    ]
    (run / "scaling.md").write_text("\n".join(table) + "\n")

    # A line from zero: the question is whether it rises, and a cut axis would make any
    # wobble look like a slope. The sizes are a decade apart, so the size axis is logarithmic.
    medians = [stats[size][0] for size in sizes]
    lows = [stats[size][0] - stats[size][1] for size in sizes]
    highs = [stats[size][2] - stats[size][0] for size in sizes]
    figure, axis = plt.subplots(figsize=(5.2, 3.4))
    axis.errorbar(
        sizes, medians, yerr=[lows, highs], color=COLOURS["inside"], ecolor=TEXT,
        linewidth=2, elinewidth=1, capsize=3, marker="o", markersize=6,
    )
    for size, median, high in zip(sizes, medians, highs):
        axis.annotate(
            three_digits(median), (size, median + high), xytext=(0, 5),
            textcoords="offset points", ha="center", va="bottom", fontsize=9, color=TEXT,
        )
    axis.set_xscale("log")
    axis.set_xticks(sizes, [f"{size:,}" for size in sizes])
    axis.minorticks_off()
    axis.set_xlim(sizes[0] / 1.6, sizes[-1] * 1.6)
    axis.set_ylim(0, max(stats[size][2] for size in sizes) * 1.25)
    axis.set_xlabel("capabilities held by the call", color=QUIET, fontsize=9)
    axis.set_ylabel("ns per open and close", color=QUIET, fontsize=9)
    axis.set_title("An allowed open, by capabilities held", fontsize=10, color=TEXT, loc="left")
    clean(axis)
    figure.tight_layout()
    figure.savefig(run / "scaling.png", dpi=200)
    figure.savefig(run / "scaling.svg")
    plt.close(figure)


def whole_programs(run, meta, rows, setups):
    rng = np.random.default_rng(SEED)
    cells = {}
    commands = {}
    for row in rows:
        key = (row["workload"], row["condition"])
        cells.setdefault(key, []).extend(seconds * 1e9 for seconds in row["seconds"])
        commands[row["workload"]] = row["command"]

    table = [machine_line(meta), ""]
    panels = []
    if cells:
        table += [
            "Whole programs on a tree of small text files, each run timed by `hyperfine`, "
            "which itself runs as a tool does. `unloaded`: no eBPF program is loaded. "
            "`inside`: in a tool call's cgroup, in enforce mode, holding what the program "
            "needs. The median over the timed runs, with a 95% bootstrap interval of the "
            "median.",
            "",
            "| Program | Condition | Median | 95% interval | Against `unloaded` | Runs |",
            "|---|---|---|---|---|---|",
        ]
        for workload in WORKLOADS:
            bars = []
            for condition in CONDITIONS:
                values = cells.get((workload, condition))
                if not values:
                    continue
                stats = median_interval(values, rng)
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
            if bars:
                panels.append((WORKLOAD_NAMES[workload], "run", bars))
        table.append("")
        for workload in WORKLOADS:
            if workload in commands:
                table.append(f"- {WORKLOAD_NAMES[workload]}: `{commands[workload]}`")
        table.append("")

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
            "A tool call around a program that does nothing. Under `unloaded` beginning and "
            "ending a call do nothing, and what is left is the start of a program. Under "
            "`inside` the call gets a cgroup and its capabilities are written before the "
            "program starts, and both are removed after it.",
            "",
            "| Condition | " + " | ".join(name for _, name in steps) + " | Whole call | "
            "Against `unloaded` | Calls |",
            "|---|---|---|---|---|---|---|",
        ]
        whole = {
            condition: [sum(setup[key] for key, _ in steps) for setup in calls]
            for condition, calls in by_condition.items()
        }
        bars = []
        for condition in CONDITIONS:
            calls = by_condition.get(condition)
            if not calls:
                continue
            medians = [duration(np.median([setup[key] for setup in calls])) for key, _ in steps]
            stats = median_interval(whole[condition], rng)
            compared = (
                against(whole[condition], whole["unloaded"], rng)
                if "unloaded" in whole and condition != "unloaded"
                else "baseline"
            )
            table.append(
                f"| `{condition}` | " + " | ".join(medians) + f" | {duration(stats[0])} "
                f"({duration(stats[1])} to {duration(stats[2])}) | {compared} | {len(calls)} |"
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
    table = [machine_line(meta), ""]
    if latencies:
        table += [
            f"A capability revoked and granted again {len(latencies)} times while a process "
            "opens the file without pause.",
            "",
            "| | Median | 99th percentile | Smallest | Largest |",
            "|---|---|---|---|---|",
        ]
        for key, name in series:
            values = np.array([flip[key] for flip in latencies], dtype=float)
            table.append(
                f"| {name} | {duration(np.median(values))} | "
                f"{duration(np.percentile(values, 99))} | {duration(values.min())} | "
                f"{duration(values.max())} |"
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

    # Two panels on one time axis. The axis is logarithmic: most changes arrive within a
    # narrow band and a few take many times longer, and both must be visible.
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
            f"{name}: time until the running process sees it", fontsize=10, color=TEXT, loc="left"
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
    programs = read_lines(run / "macro.jsonl")
    setups = read_lines(run / "setup.jsonl")
    if samples:
        micro(run, meta, samples)
    if flips:
        revocation(run, meta, flips)
    if held:
        scaling(run, meta, held)
    if programs or setups:
        whole_programs(run, meta, programs, setups)
    if not (samples or flips or held or programs or setups):
        sys.exit(f"{run} holds no measurements")


if __name__ == "__main__":
    main()
