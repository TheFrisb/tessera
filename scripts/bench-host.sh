#!/bin/sh
# Runs a command with the processor held steady: every CPU on the `performance` governor and,
# on Intel, turbo off. Both are put back when the command ends, however it ends.
#
# Must run as root: `sudo scripts/bench-host.sh <command> [arguments]`. `just bench` does that.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "bench-host.sh: must run as root" >&2
    exit 1
fi

saved=$(mktemp)
no_turbo=/sys/devices/system/cpu/intel_pstate/no_turbo
turbo_before=""

restore() {
    while read -r file governor; do
        echo "$governor" > "$file" || true
    done < "$saved"
    if [ -n "$turbo_before" ]; then
        echo "$turbo_before" > "$no_turbo" || true
    fi
    rm -f "$saved"
}
trap restore EXIT
trap 'exit 130' INT TERM

for file in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
    [ -w "$file" ] || continue
    echo "$file $(cat "$file")" >> "$saved"
    echo performance > "$file"
done
if [ -w "$no_turbo" ]; then
    turbo_before=$(cat "$no_turbo")
    echo 1 > "$no_turbo"
fi

"$@"
