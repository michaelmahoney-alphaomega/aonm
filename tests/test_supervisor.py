import time
import unittest

from network_monitor.core.lifecycle import ManagedService
from network_monitor.core.supervisor import NodeSupervisor, PeriodicService
from network_monitor.models import NodeIdentity, NodeState, ZoneRole


class RecordingService(ManagedService):
    def __init__(self, name, events):
        self.name = name
        self.events = events
        self.running = False

    def start(self):
        self.events.append(f"start:{self.name}")
        self.running = True

    def stop(self):
        self.events.append(f"stop:{self.name}")
        self.running = False

    def is_healthy(self):
        return self.running


class SupervisorTests(unittest.TestCase):
    def test_start_stop_and_restart_preserve_service_order(self):
        events = []
        first = RecordingService("first", events)
        second = RecordingService("second", events)
        supervisor = NodeSupervisor(
            NodeIdentity("node-a", "zone-a"),
            {"first": first, "second": second},
        )

        supervisor.start()
        self.assertEqual(supervisor.state, NodeState.RUNNING)
        supervisor.restart_service("first")
        supervisor.stop()

        self.assertEqual(
            events,
            [
                "start:first",
                "start:second",
                "stop:first",
                "start:first",
                "stop:second",
                "stop:first",
            ],
        )
        self.assertEqual(supervisor.state, NodeState.STOPPED)

    def test_startup_failure_cleans_up_previously_started_services(self):
        events = []
        healthy = RecordingService("healthy", events)

        class FailingService(RecordingService):
            def start(self):
                events.append("start:failed")
                raise RuntimeError("startup failure")

        supervisor = NodeSupervisor(
            NodeIdentity("node-a", "zone-a"),
            {"healthy": healthy, "failed": FailingService("failed", events)},
        )

        with self.assertRaisesRegex(RuntimeError, "startup failure"):
            supervisor.start()
        self.assertEqual(events, ["start:healthy", "start:failed", "stop:healthy"])
        self.assertEqual(supervisor.state, NodeState.STOPPED)

    def test_periodic_service_reports_callback_failure_as_unhealthy(self):
        def fail():
            raise RuntimeError("tick failed")

        service = PeriodicService(fail, 0.01, name="test-ticker")
        service.start()
        deadline = time.monotonic() + 1
        while service.is_healthy() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertFalse(service.is_healthy())
        service.stop()

    def test_role_change_callback_is_forwarded(self):
        changes = []
        supervisor = NodeSupervisor(
            NodeIdentity("node-a", "zone-a"),
            {"service": RecordingService("service", [])},
            on_role_changed=lambda old, new: changes.append((old, new)),
        )

        supervisor.on_role_changed(ZoneRole.MEMBER, ZoneRole.CONTROLLER)

        self.assertEqual(changes, [(ZoneRole.MEMBER, ZoneRole.CONTROLLER)])


if __name__ == "__main__":
    unittest.main()
