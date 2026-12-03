# Tessera run 20261203T103929Z-dbf6d92b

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

Result after 2 ms:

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

Result after 1 ms:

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

Result after 3 ms:

```text
exit code 0
```

### Call 4: `run_shell`

```text
python3 -m unittest
```

Result after 41 ms:

```text
exit code 0
stderr:
.
----------------------------------------------------------------------
Ran 1 test in 0.000s

OK
```

## Agent (turn 3)

The bug was in `add` in `calc.py`: it subtracted the numbers (`return a - b`) instead of adding them, so `add(2, 3)` returned `-1` instead of `5`. I changed it to `return a + b`. I then ran `python3 -m unittest`, and the test passes.
