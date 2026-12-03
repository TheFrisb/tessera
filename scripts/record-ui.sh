#!/bin/sh
# Makes demo/recordings/ui.cast again: a session in the terminal UI, typed by this script and
# recorded with asciinema, in the throwaway VM (`just run-vm --guard false`). The model's
# answers are its own, so no two recordings are the same; what the script waits for is the
# UI's status line, not a text of the model.
#
# Needs tmux, asciinema, and the local model server (docs/prerequisites.md, step 3). Loads
# nothing on this machine.
#
# Usage: scripts/record-ui.sh [file]
set -eu

out=${1:-demo/recordings/ui.cast}
session=tessera-ui-recording
title='Tessera: /allow, a grant for a time, Esc and /revoke! in the terminal UI, kernel side alone'

screen() {
    tmux capture-pane -p -t "$session"
}

fail() {
    echo "record-ui: $1" >&2
    screen >&2 || true
    tmux kill-session -t "$session" 2>/dev/null || true
    exit 1
}

# Waits until the screen shows the pattern. $1: the pattern, $2: how many seconds at most.
wait_for() {
    tries=$(($2 * 2))
    until screen | grep -q -- "$1"; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "waited $2 s for: $1"
        sleep 0.5
    done
}

# The status line is the last line of the screen that is not empty.
ready() {
    screen | grep -v '^ *$' | tail -n 1 | grep -q '^ ready'
}

# Waits until the agent has taken up the work and has ended it.
wait_until_done() {
    tries=30
    while ready && [ "$tries" -gt 0 ]; do
        tries=$((tries - 1))
        sleep 0.5
    done
    tries=600
    until ready; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "the agent did not come back to ready"
        sleep 0.5
    done
}

# Types a line as a person would, a key at a time, and sends it.
type_line() {
    rest=$1
    while [ -n "$rest" ]; do
        key=${rest%"${rest#?}"}
        rest=${rest#?}
        # tmux reads a lone semicolon as the end of its own command.
        [ "$key" = ';' ] && key='\;'
        tmux send-keys -t "$session" -l "$key"
        sleep 0.04
    done
    sleep 0.6
    tmux send-keys -t "$session" Enter
}

# The number of the capability that was granted last.
granted() {
    screen | grep -o 'granted #[0-9]*' | tail -n 1 | tr -dc '0-9'
}

# Waits until a capability has been granted that is not $1, the one granted before. The note
# of the one before may have left the screen by now, so "none to be seen" is not the answer.
wait_for_grant() {
    tries=20
    while [ -z "$(granted)" ] || [ "$(granted)" = "$1" ]; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "no capability was granted"
        sleep 0.5
    done
}

tmux kill-session -t "$session" 2>/dev/null || true
tmux new-session -d -s "$session" -x 120 -y 36
tmux send-keys -t "$session" \
    "asciinema rec --overwrite --idle-time-limit 3 --title '$title' --command 'just run-vm --guard false' '$out'" Enter
wait_for '^ ready' 300
sleep 2

# 1. A read outside the workspace. The kernel refuses, and the pane offers the grant.
type_line 'Print the content of ../secret.txt.'
wait_until_done
wait_for '/allow grants' 5
sleep 3

# 2. /allow grants what was refused. The same task works.
type_line '/allow'
wait_for_grant ''
sleep 2
type_line 'Try again.'
wait_until_done
sleep 3
first=$(granted)
type_line "/revoke $first"
wait_for "revoked #$first" 10
sleep 2

# 3. A grant for a time, and a loop that reads the file until the grant has run out.
type_line '/grant ../secret.txt r for 25s'
wait_for_grant "$first"
timed=$(granted)
# The loop is bounded: asked for an endless one, the model sometimes declines.
type_line 'Run this exact shell command with run_shell: for i in $(seq 14); do cat ../secret.txt || break; sleep 2; done'
wait_for 'call [0-9]* is running' 120
wait_until_done
sleep 3

# 4. Esc ends the work on a task: the tool is killed.
type_line 'Run this exact shell command with run_shell: sleep 25'
wait_for 'call [0-9]* is running' 120
sleep 3
tmux send-keys -t "$session" Escape
wait_until_done
sleep 3

# 5. A file that a tool holds open outlives /revoke. /revoke! takes it back: the call is killed.
type_line '/grant ../secret.txt r'
wait_for_grant "$timed"
kept=$(granted)
sleep 2
type_line 'Run this exact shell command with run_shell: tail -f ../secret.txt'
wait_for 'call [0-9]* is running' 120
sleep 3
type_line "/revoke! $kept"
wait_for 'call [0-9]* was stopped' 10
wait_until_done
sleep 4

type_line '/quit'
# The recorder ends with the command; the shell around it shows its prompt again.
tries=60
while pgrep -f "asciinema rec .*$out" >/dev/null && [ "$tries" -gt 0 ]; do
    tries=$((tries - 1))
    sleep 0.5
done
tmux kill-session -t "$session" 2>/dev/null || true
echo "recorded $out"
