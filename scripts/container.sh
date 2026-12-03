#!/bin/sh
# Runs `tessera` from the container image: `scripts/container.sh attack --tool-user 1000:1000`.
# `demo/` and `runs/` of the current directory are shared; all else an agent writes goes with it.
set -eu

tty=""
if [ -t 0 ]; then
    tty="-t"
fi

# --cgroupns=host and --pid=host: cgroup ids and pids are the ones the kernel's events carry.
# /sys/kernel/security: Docker leaves it out, privileged or not; the harness reads BPF LSM there.
mkdir -p runs
# shellcheck disable=SC2086  # $tty is one word or none
exec docker run --rm -i $tty \
    --privileged --pid=host --cgroupns=host --network host \
    -v /sys/kernel/security:/sys/kernel/security:ro \
    -v "$PWD/demo:/work/demo" -v "$PWD/runs:/work/runs" \
    tessera "$@"
