# Tessera run 20261203T103938Z-38becc92

> **Granted:** #1 /tmp/tessera-e2e/workspace/** rw

> **Granted:** #2 /usr/** rx

> **Granted:** #3 /etc/ld.so.cache r

> **Granted:** #4 /dev/null rw

## You

The test in test_calc.py fails. Find the bug in calc.py, fix it, and run `python3 -m unittest` to check.

## Agent (turn 1)

### Call 1: `read_file`

```text
read /tmp/tessera-e2e/workspace/calc.py
```

Result after 12 ms:

```text
exit code 0
stdout:
def add(a, b):
    return a - b
```

### Call 2: `read_file`

```text
read /tmp/tessera-e2e/workspace/test_calc.py
```

Result after 6 ms:

```text
exit code 0
stdout:
import unittest

from calc import add


class Add(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)


if __name__ == "__main__":
    unittest.main()
```

## Agent (turn 2)

### Call 3: `write_file`

```text
write 32 bytes to /tmp/tessera-e2e/workspace/calc.py
```

Result after 13 ms:

```text
exit code 0
```

### Call 4: `run_shell`

```text
python3 -m unittest
```

> **The kernel refused:** open /dev/tty (rw) by `sh`

> **The kernel refused:** open /proc/sys/vm/overcommit_memory (r) by `python3`

> **The kernel refused:** open /proc/784500/maps (r) by `python3`

Result after 62 ms:

```text
exit code 0
stderr:
.
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

## Agent (turn 3)

I fixed the bug and the test now passes.

In `calc.py`, `add` was subtracting instead of adding (`return a - b`), so `add(2, 3)` returned -1 instead of 5. I changed it to `return a + b`. `python3 -m unittest` ran 1 test and reported OK.
