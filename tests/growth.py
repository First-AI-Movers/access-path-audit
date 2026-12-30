"""How the reading time of a hard input grows, measured on the computer that runs the tests.

A limit in seconds says how fast that computer is: on a small board a correct reading fails it, on a fast one a reading
that explodes can pass it. So the same input is read once half as long and once whole. In step, twice the input takes
about twice the time. A reading that searches everything again for each part takes four times, and that fails.
"""
import gc
import time

MOST_TIMES = 3  # between twice (in step) and four times (each part against every other)
TOO_SHORT = 0.05  # seconds of processor time; below this the clock and the memory cleaning decide, not the reading


def seconds(read, given):
    gc.collect()
    start = time.process_time()
    read(given)
    return time.process_time() - start


def assert_in_step(read, make, size):
    """``read(make(size))`` takes at most about twice as long as ``read(make(size // 2))``.

    Another program can only make a measurement longer. So the shortest of up to three counts, for both lengths.
    """
    halves, wholes = [], []
    for _ in range(3):
        halves.append(seconds(read, make(size // 2)))
        wholes.append(seconds(read, make(size)))
        if min(wholes) <= MOST_TIMES * min(halves) + TOO_SHORT:
            return
    raise AssertionError(f"twice the input took {min(wholes) / max(min(halves), 1e-6):.1f} times as long ({min(halves):.2f} s and {min(wholes):.2f} s)")
