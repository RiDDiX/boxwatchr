"""Run every tests/test_*.py plus tests/smoke_flusher_fix.py, each in its
own interpreter so module state can't leak between files.

    python tests/run_tests.py

Exits non-zero if any file fails.
"""

import glob
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    files = sorted(glob.glob(os.path.join(HERE, "test_*.py")))
    files.append(os.path.join(HERE, "smoke_flusher_fix.py"))

    failed = []
    total_tests = 0
    started = time.monotonic()
    for path in files:
        name = os.path.basename(path)
        t0 = time.monotonic()
        proc = subprocess.run(  # noqa: S603 - runs our own test files with this interpreter
            [sys.executable, path],
            cwd=os.path.dirname(HERE),
            capture_output=True,
            text=True,
        )
        output = proc.stdout + proc.stderr
        ran = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
        count = int(ran.group(1)) if ran else len(re.findall(r"^OK  ", output, re.MULTILINE))
        total_tests += count
        ok = proc.returncode == 0 and count > 0
        status = "ok" if ok else "FAIL"
        print("%-24s %-4s %3d test(s) %.2fs" % (name, status, count, time.monotonic() - t0))
        if not ok:
            failed.append(name)
            print(output)

    print("-" * 50)
    print("%d file(s), %d test(s), %d failed file(s), %.2fs" % (
        len(files), total_tests, len(failed), time.monotonic() - started))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
