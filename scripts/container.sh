#!/bin/sh
# Runs `tessera` from the container image, with what it needs to police the kernel it is on.
#
#   scripts/container.sh attack --tool-user 1000:1000
#
# --privileged     loading eBPF programs and making cgroups need root's full privileges
# --cgroupns=host  the harness makes its cgroups in the machine's real hierarchy, where the
#                  kernel side looks them up by id
# --pid=host       the process ids in the kernel's events are the ones the harness sees
# --network host   a model server on this machine is at 127.0.0.1, as outside the container
# /sys/kernel/security
#                  where the kernel lists its security modules. Docker leaves it out of a
#                  container, privileged or not, and the harness reads it to see that BPF LSM
#                  is active
#
# `demo/` and `runs/` of the current directory are shared with the container. Everything else
# an agent writes stays in the container and goes with it.
set -eu

tty=""
if [ -t 0 ]; then
    tty="-t"
fi

mkdir -p runs
# shellcheck disable=SC2086  # $tty is one word or none
exec docker run --rm -i $tty \
    --privileged --pid=host --cgroupns=host --network host \
    -v /sys/kernel/security:/sys/kernel/security:ro \
    -v "$PWD/demo:/work/demo" -v "$PWD/runs:/work/runs" \
    tessera "$@"
