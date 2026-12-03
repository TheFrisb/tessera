# Tessera run 20261203T104131Z-587f195a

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

Result after 9 ms:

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

I found the bug. The `add` function in `calc.py` is performing subtraction instead of addition. It should be `return a + b` instead of `return a - b`.

Let me fix it:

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

> **The kernel refused:** open /proc/784664/maps (r) by `python3`

Result after 51 ms:

```text
exit code 0
stderr:
.
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

## Agent (turn 4)

The bug was that the `add` function was subtracting instead of adding. I fixed it by changing `return a - b` to `return a + b`. The test now passes.
