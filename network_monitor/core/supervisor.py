"""Service lifecycle and periodic worker supervision."""
from __future__ import annotations

import logging
import math
import threading
from typing import Callable

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import NodeIdentity, NodeState, ZoneRole

LOG = logging.getLogger(__name__)


class PeriodicService(ManagedService):
    """Run one synchronous callback on a stoppable worker thread."""

    def __init__(
        self,
        callback: Callable[[], None],
        interval: float,
        *,
        name: str,
    ) -> None:
        if (
            isinstance(interval, bool)
            or not math.isfinite(interval)
            or interval <= 0
        ):
            raise ValueError("interval must be finite and positive")
        self.callback = callback
        self.interval = interval
        self.name = name
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._failure: Exception | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._failure = None
        thread = threading.Thread(
            target=self._run,
            name=self.name,
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.callback()
            except Exception as exc:
                self._failure = exc
                LOG.exception("Periodic service %s failed", self.name)
                return
            self._stop.wait(self.interval)

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(5.0, self.interval * 2))
            if thread.is_alive():
                raise TimeoutError(f"{self.name} did not stop")
        self._thread = None

    def is_healthy(self) -> bool:
        return (
            self._failure is None
            and self._thread is not None
            and self._thread.is_alive()
        )


class NodeSupervisor:
    """Start services in order, shut them down in reverse, and fail fast on faults."""

    def __init__(
        self,
        identity: NodeIdentity,
        services: dict[str, ManagedService],
        *,
        health_interval: float = 1.0,
        on_role_changed: Callable[[ZoneRole, ZoneRole], None] | None = None,
    ) -> None:
        if not services:
            raise ValueError("At least one managed service is required")
        if (
            isinstance(health_interval, bool)
            or not math.isfinite(health_interval)
            or health_interval <= 0
        ):
            raise ValueError("health_interval must be finite and positive")
        self.identity = identity
        self.services = dict(services)
        self.health_interval = health_interval
        self._on_role_changed = on_role_changed
        self.state = NodeState.STOPPED
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._started: list[str] = []

    def start(self) -> None:
        with self._lock:
            if self.state in (NodeState.STARTING, NodeState.RUNNING):
                return
            self.state = NodeState.STARTING
            self._stop.clear()
            try:
                for name, service in self.services.items():
                    service.start()
                    self._started.append(name)
                    if not service.is_healthy():
                        raise RuntimeError(f"Service failed to become healthy: {name}")
            except BaseException:
                self.state = NodeState.STOPPING
                try:
                    self._stop_started()
                except Exception:
                    LOG.exception("Service cleanup failed after startup failure")
                self.state = NodeState.STOPPED
                raise
            self.state = NodeState.RUNNING
            LOG.info("Node %s in zone %s is running", self.identity.node_id, self.identity.zone_id)

    def _stop_started(self) -> None:
        errors: list[tuple[str, Exception]] = []
        for name in reversed(self._started):
            try:
                self.services[name].stop()
            except Exception as exc:
                errors.append((name, exc))
                LOG.exception("Failed to stop service %s", name)
        self._started.clear()
        if errors:
            name, error = errors[0]
            raise RuntimeError(f"Failed to stop service {name}") from error

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                self.state = NodeState.STOPPED
                return
            self.state = NodeState.STOPPING
            self._stop.set()
            try:
                self._stop_started()
            finally:
                self.state = NodeState.STOPPED
            LOG.info("Node %s stopped", self.identity.node_id)

    def run(self) -> None:
        self.start()
        try:
            while not self._stop.wait(self.health_interval):
                for name in self._started:
                    if not self.services[name].is_healthy():
                        self.state = NodeState.DEGRADED
                        raise RuntimeError(f"Managed service became unhealthy: {name}")
        finally:
            self.stop()

    def restart_service(self, name: str) -> None:
        with self._lock:
            if self.state != NodeState.RUNNING:
                raise RuntimeError("Services can only be restarted while the node is running")
            if name not in self._started:
                raise KeyError(name)
            self.services[name].stop()
            self.services[name].start()
            if not self.services[name].is_healthy():
                self.state = NodeState.DEGRADED
                raise RuntimeError(f"Service failed to recover: {name}")

    def get_service(self, name: str) -> ManagedService:
        return self.services[name]

    def get_health(self) -> dict[str, bool]:
        return {
            name: self.services[name].is_healthy()
            for name in self.services
        }

    def on_role_changed(self, old_role: ZoneRole, new_role: ZoneRole) -> None:
        if self._on_role_changed is not None:
            self._on_role_changed(old_role, new_role)
