from __future__ import annotations

import statistics
import time
from dataclasses import dataclass
from typing import Callable, List


@dataclass
class TimingStats:
    times: List[float]

    @property
    def mean(self) -> float:
        return statistics.mean(self.times) if self.times else float("nan")

    @property
    def stdev(self) -> float:
        return statistics.pstdev(self.times) if len(self.times) > 1 else 0.0


def time_it(fn: Callable[[], None]) -> float:
    t0 = time.perf_counter()
    fn()
    t1 = time.perf_counter()
    return t1 - t0
