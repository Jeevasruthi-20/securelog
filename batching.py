"""E2: choose each batch size from the log arrival rate."""
from collections import deque

WINDOW = 60      # seconds used to measure the rate
MIN_SIZE = 10
MAX_SIZE = 200
MAX_WAIT = 300   # a log never waits longer than this to reach the chain


def plan(times, mode="adaptive", fixed_size=100):
    """Return [(first seq, count, time the batch is sent)] for logs in order."""
    batches, recent = [], deque()
    first, count, oldest = 1, 0, 0

    def close(sent):
        nonlocal first, count
        batches.append((first, count, sent))
        first, count = first + count, 0

    for t in times:
        if mode != "fixed" and count and t - oldest > MAX_WAIT:
            close(oldest + MAX_WAIT)  # quiet period: send what we have
        if count == 0:
            oldest = t
        count += 1
        recent.append(t)
        while recent[0] <= t - WINDOW:
            recent.popleft()
        if mode == "adaptive":  # about one window's worth of logs
            size = max(MIN_SIZE, min(MAX_SIZE, len(recent)))
        else:
            size = fixed_size
        if count >= size:
            close(t)
    if count:
        close(times[-1])
    return batches
