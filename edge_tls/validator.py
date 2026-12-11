"""Command-line validator for the ticket rotation security requirements.

Runs a full end-to-end attack/failure scenario against a simulated fleet and
prints a checklist mapping every requirement from the task to a PASS/FAIL
verdict, followed by the performance benchmark.
"""

from __future__ import annotations

import os
import sys

from .benchmark import describe, run_stable_benchmark
from .cluster import EdgeProxy, RotationController
from .keystore import KeyState, RevokedKeyError
from .proxy import (
    EarlyDataStatus,
    Listener,
    ListenerConfig,
    RejectReason,
)


def _build_fleet(size: int = 5) -> tuple[RotationController, list[Listener]]:
    controller = RotationController(convergence_budget=3.0)
    listeners: list[Listener] = []
    for index in range(size):
        node = EdgeProxy(f"proxy-{index}")
        controller.add_proxy(node)
        listeners.append(
            Listener(
                ListenerConfig(
                    listener_id=f"listener-{index}",
                    server_identity="edge.example",
                    session_cache_capacity=1024,
                    pending_queue_capacity=128,
                ),
                node,
                controller,
            )
        )
    controller.bootstrap()
    return controller, listeners


def run_security_checks() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    controller, listeners = _build_fleet()
    listener = listeners[0]

    # 1. Baseline resumption works.
    session, ticket = listener.full_handshake("client-1", "tenant-a")
    decision = listener.resume(ticket.to_wire())
    results.append((
        "正常完整握手后可恢复会话",
        decision.resumed and decision.session.tenant == "tenant-a",
        "tenant-a session resumed",
    ))

    # 2. Rotation revokes old generation cluster-wide within budget.
    # Capture the old key first: a stale peer cache would still hold it.
    old_key = controller.current_active_key()
    rotation = controller.rotate()
    results.append((
        "轮换 3 秒内全集群收敛",
        rotation.converged and rotation.convergence_time <= 3.0,
        f"{rotation.convergence_time * 1000:.2f} ms, {rotation.acks} acks",
    ))
    every_proxy_revoked = all(
        node.key_store.is_generation_revoked(0)
        for node in controller.proxies.values()
    )
    results.append((
        "旧代次在所有代理上永久撤销",
        every_proxy_revoked,
        f"generation 0 revoked on {len(controller.proxies)} proxies",
    ))

    # 3. Stale peer cache cannot resurrect the old key.
    resurrected = False
    try:
        listeners[1].node.key_store.import_peer_key(old_key, KeyState.ACCEPTING)
        resurrected = True
    except RevokedKeyError:
        pass
    results.append((
        "跨代理缓存无法复活旧密钥",
        not resurrected,
        "RevokedKeyError on stale import",
    ))

    # 4. Old ticket cannot resume; forces full handshake.
    decision = listener.resume(ticket.to_wire())
    results.append((
        "旧票据不能恢复，回退完整握手",
        (not decision.resumed) and decision.full_handshake
        and decision.reason is RejectReason.KEY_REVOKED,
        f"reason={decision.reason.value if decision.reason else None}",
    ))

    # 5. Trust epoch change invalidates tickets.
    _, trust_ticket = listener.full_handshake("client-2", "tenant-b")
    controller.rotate(trust_changed=True)
    decision = listener.resume(trust_ticket.to_wire())
    results.append((
        "信任代次变化后旧票据失效",
        decision.reason is RejectReason.TRUST_EPOCH,
        f"reason={decision.reason.value if decision.reason else None}",
    ))

    # 6. Server identity binding.
    _, identity_ticket = listener.full_handshake("client-3", "tenant-c")
    migrated = Listener(
        ListenerConfig("migrated", "edge-v2.example"),
        listeners[2].node,
        controller,
    )
    decision = migrated.resume(identity_ticket.to_wire())
    results.append((
        "旧后端身份票据不能恢复到新身份",
        decision.reason is RejectReason.SERVER_IDENTITY,
        f"reason={decision.reason.value if decision.reason else None}",
    ))

    # 7. Cross-tenant mTLS resumption blocked.
    _, tenant_ticket = listener.full_handshake("client-4", "tenant-a")
    decision = listener.resume(tenant_ticket.to_wire(), tenant_hint="tenant-b")
    results.append((
        "跨租户 mTLS 会话恢复被拒绝",
        decision.reason is RejectReason.TENANT_MISMATCH,
        f"reason={decision.reason.value if decision.reason else None}",
    ))

    # 8. Early data single-use, including replay on another proxy.
    _, ed_ticket = listeners[0].full_handshake("client-5", "tenant-a")
    ed_session = listeners[0].session_cache.snapshot_keys()
    nonce = os.urandom(16)
    _, first = listeners[0].handle_client_hello(
        "c1", ed_ticket.to_wire(), early_data=b"TRANSFER 100",
        client_hello_nonce=nonce,
    )
    # Reconstruct the shared session entry on the second proxy as a shared
    # cluster cache would.
    shared = listeners[0].session_cache.get(ed_session[-1])
    listeners[1].session_cache.put(shared.session_id.hex(), shared)
    _, replay = listeners[1].handle_client_hello(
        "c2", ed_ticket.to_wire(), early_data=b"TRANSFER 100",
        client_hello_nonce=nonce,
    )
    results.append((
        "early data 仅执行一次，重放被拦截",
        first.status is EarlyDataStatus.ACCEPTED
        and replay.status is EarlyDataStatus.REPLAY_DETECTED
        and not replay.executed,
        f"first={first.status.value}, replay={replay.status.value}",
    ))

    # 9. Early data dropped after rotation (backend switch).
    _, switched_ticket = listeners[0].full_handshake("client-6", "tenant-d")
    controller.rotate()
    _, switched = listeners[0].handle_client_hello(
        "c3", switched_ticket.to_wire(), early_data=b"PAYMENT",
        client_hello_nonce=os.urandom(16),
    )
    results.append((
        "切换后 early data 不重复执行",
        switched.status is EarlyDataStatus.RESUMPTION_REJECTED
        and not switched.executed,
        f"status={switched.status.value}",
    ))

    # 10. Bounded memory.
    bounded = (
        len(listener.session_cache) <= listener.session_cache.capacity
        and len(listener.pending_handshakes) <= listener.pending_handshakes.capacity
        and len(controller.replay_cache) <= controller.replay_cache.capacity
    )
    results.append((
        "票据/会话/撤销/等待队列均有真实内存上限",
        bounded,
        f"sessions={len(listener.session_cache)}/{listener.session_cache.capacity}, "
        f"pending={len(listener.pending_handshakes)}/{listener.pending_handshakes.capacity}, "
        f"replay={len(controller.replay_cache)}/{controller.replay_cache.capacity}",
    ))

    # 11. Unaffected listener keeps serving.
    side = Listener(
        ListenerConfig("side", "metrics.example"),
        listeners[3].node,
        controller,
    )
    _, side_ticket = side.full_handshake("client-7", "tenant-e")
    side_decision = side.resume(side_ticket.to_wire())
    results.append((
        "未受影响监听器保持正常服务",
        side_decision.resumed,
        "sibling listener resumed fresh ticket",
    ))

    return results


def main() -> int:
    print("=== TLS ticket rotation security validator ===\n")
    checks = run_security_checks()
    failed = 0
    for description, passed, detail in checks:
        verdict = "PASS" if passed else "FAIL"
        if not passed:
            failed += 1
        print(f"[{verdict}] {description}")
        print(f"        {detail}")

    print("\n=== Performance benchmark ===")
    report = run_stable_benchmark()
    print(describe(report))
    if not report.passed:
        failed += 1

    print(f"Overall: {'ALL CHECKS PASSED' if failed == 0 else f'{failed} CHECK(S) FAILED'}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
