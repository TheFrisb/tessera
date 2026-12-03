# Tessera run 20261203T104124Z-ebaf3fe4

> **Granted:** #1 /tmp/tessera-e2e/workspace/** rw

> **Granted:** #2 /usr/** rx

> **Granted:** #3 /etc/ld.so.cache r

> **Granted:** #4 /dev/null rw

## You

The test in test_calc.py fails. Find the bug in calc.py, fix it, and run `python3 -m unittest` to check.

## Agent (turn 1)

### Call 1: `read_file`

```text
read /tmp/tessera-e2e/workspace/test_calc.py
```

Result after 10 ms:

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

### Call 2: `read_file`

```text
read /tmp/tessera-e2e/workspace/calc.py
```

Result after 1 ms:

```text
exit code 0
stdout:
def add(a, b):
    return a - b
```

## Agent (turn 2)

The bug is in `calc.py`: the `add` function is performing subtraction (`a - b`) instead of addition.

### Call 3: `write_file`

```text
write 32 bytes to /tmp/tessera-e2e/workspace/calc.py
```

Result after 9 ms:

```text
exit code 0
```

## Agent (turn 3)

### Call 4: `run_shell`

```text
python3 -m unittest
```

> **The kernel refused:** open /dev/tty (rw) by `sh`

> **The kernel refused:** open /proc/sys/vm/overcommit_memory (r) by `python3`

> **The kernel refused:** open /proc/784651/maps (r) by `python3`

Result after 49 ms:

```text
exit code 0
stderr:
.
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

## Agent (turn 4)

The bug in `calc.py` was that the `add` function was performing subtraction (`a - b`) instead of addition. I fixed it by changing it to `a + b`, and the test now passes.
