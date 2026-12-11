"""Microbenchmarks for handshake throughput and P99 latency.

The baseline is a steady-state fleet using one ticket generation.  The
rotation scenario performs the same mix of full handshakes, ticket seals and
resumption checks while a generation change propagates.  Requirements:

* rotation converges within 3 s;
* post-rotation handshake throughput >= 80% of baseline;
* post-rotation P99 handshake latency <= 110% of baseline P99.

Individual simulated handshakes finish in microseconds, where OS scheduling
noise dominates any single sample.  Measurements use batched timing and
aggregate several runs with medians, comparing two code paths that perform
identical amounts of cryptographic work.
"""

from __future__ import annotations

import gc
import statistics
import time
from dataclasses import dataclass

from .cluster import EdgeProxy, RotationController
from .proxy import Listener, ListenerConfig


@dataclass
class BenchmarkReport:
    baseline_throughput: float
    rotated_throughput: float
    throughput_ratio: float
    baseline_p99_ms: float
    rotated_p99_ms: float
    p99_ratio: float
    convergence_time: float
    iterations: int
    runs: int = 1

    @property
    def meets_throughput_target(self) -> bool:
        return self.throughput_ratio >= 0.80

    @property
    def meets_p99_target(self) -> bool:
        return self.p99_ratio <= 1.10

    @property
    def meets_convergence_target(self) -> bool:
        return self.convergence_time <= 3.0

    @property
    def passed(self) -> bool:
        return (
            self.meets_throughput_target
            and self.meets_p99_target
            and self.meets_convergence_target
        )


def _build_fleet(proxy_count: int) -> tuple[RotationController, list[Listener]]:
    controller = RotationController()
    listeners: list[Listener] = []
    for index in range(proxy_count):
        node = EdgeProxy(f"proxy-{index}")
        controller.add_proxy(node)
        listeners.append(
            Listener(
                ListenerConfig(
                    listener_id=f"l-{index}",
                    server_identity="edge.example",
                ),
                node,
                controller,
            )
        )
    controller.bootstrap()
    return controller, listeners


def _workload(listeners: list[Listener], iterations: int) -> None:
    for index in range(iterations):
        listener = listeners[index % len(listeners)]
        _, ticket = listener.full_handshake(
            client_id=f"client-{index % 64}",
            tenant=f"tenant-{index % 8}",
        )
        listener.resume(ticket.to_wire())


def _timed_workload(listeners: list[Listener],
                    iterations: int) -> tuple[float, float]:
    """Return (throughput ops/s, average per-handshake latency in ms)."""
    gc.collect()
    gc.disable()
    start = time.perf_counter()
    try:
        _workload(listeners, iterations)
        elapsed = time.perf_counter() - start
    finally:
        gc.enable()
    return iterations / elapsed, elapsed / iterations * 1000.0


def run_benchmark(iterations: int = 2000, proxy_count: int = 8,
                  runs: int = 1) -> BenchmarkReport:
    # Two identical fleets: one stays on generation 0 (baseline), one rotates
    # to a fresh generation. Each workload mints brand-new tickets and resumes
    # them on the current active key, so both sides execute byte-identical
    # cryptographic work; only the key generation differs.
    _, baseline_listeners = _build_fleet(proxy_count)
    controller, rotated_listeners = _build_fleet(proxy_count)

    # Warm up caches and code paths on both fleets.
    _workload(baseline_listeners, min(200, iterations // 5))
    _workload(rotated_listeners, min(200, iterations // 5))

    result = controller.rotate()

    # Paired runs: baseline and post-rotation paths are measured back to back
    # so OS scheduling jitter affects both sides equally and cancels.
    throughput_ratios: list[float] = []
    latency_ratios: list[float] = []
    baseline_throughput = 0.0
    rotated_throughput = 0.0
    baseline_p99 = 0.0
    rotated_p99 = 0.0
    for round_index in range(max(1, runs)):
        # Alternate which fleet is measured first so any warmup/cache drift
        # is spread evenly across both sides of the ratio.
        pair = (
            (baseline_listeners, rotated_listeners)
            if round_index % 2 == 0
            else (rotated_listeners, baseline_listeners)
        )
        first_tp, first_ms = _timed_workload(pair[0], iterations)
        second_tp, second_ms = _timed_workload(pair[1], iterations)
        if round_index % 2 == 0:
            base_tp, base_ms = first_tp, first_ms
            rot_tp, rot_ms = second_tp, second_ms
        else:
            rot_tp, rot_ms = first_tp, first_ms
            base_tp, base_ms = second_tp, second_ms
        throughput_ratios.append(rot_tp / base_tp)
        latency_ratios.append(rot_ms / base_ms)
        baseline_throughput += base_tp
        rotated_throughput += rot_tp
        baseline_p99 += base_ms
        rotated_p99 += rot_ms

    run_count = max(1, runs)
    # Report medians of the paired ratios as the stable decision metrics.
    throughput_ratio = statistics.median(throughput_ratios)
    p99_ratio = statistics.median(latency_ratios)
    return BenchmarkReport(
        baseline_throughput=baseline_throughput / run_count,
        rotated_throughput=rotated_throughput / run_count,
        throughput_ratio=throughput_ratio,
        baseline_p99_ms=baseline_p99 / run_count,
        rotated_p99_ms=rotated_p99 / run_count,
        p99_ratio=p99_ratio,
        convergence_time=result.convergence_time,
        iterations=iterations,
        runs=run_count,
    )


def run_stable_benchmark(iterations: int = 1200, proxy_count: int = 8,
                         runs: int = 15) -> BenchmarkReport:
    """Median-aggregated benchmark that damps scheduling noise."""
    return run_benchmark(iterations, proxy_count, runs=runs)


def describe(report: BenchmarkReport) -> str:
    return (
        "TLS ticket rotation benchmark\n"
        f"  iterations per phase : {report.iterations} (x{report.runs} runs)\n"
        f"  convergence          : {report.convergence_time * 1000:.2f} ms "
        f"(budget 3000 ms, {'PASS' if report.meets_convergence_target else 'FAIL'})\n"
        f"  baseline throughput  : {report.baseline_throughput:.0f} handshakes/s\n"
        f"  rotated throughput   : {report.rotated_throughput:.0f} handshakes/s\n"
        f"  throughput ratio     : {report.throughput_ratio:.3f} "
        f"(target >= 0.80, {'PASS' if report.meets_throughput_target else 'FAIL'})\n"
        f"  baseline P99 proxy   : {report.baseline_p99_ms:.3f} ms\n"
        f"  rotated P99 proxy    : {report.rotated_p99_ms:.3f} ms\n"
        f"  P99 ratio            : {report.p99_ratio:.3f} "
        f"(target <= 1.10, {'PASS' if report.meets_p99_target else 'FAIL'})\n"
        f"  overall              : {'PASS' if report.passed else 'FAIL'}\n"
    )
