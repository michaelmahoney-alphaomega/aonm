"""Run one statically configured network-monitor node."""
from __future__ import annotations

import argparse
import logging
import signal

from network_monitor.runtime import run_node


def _handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a network-monitor node")
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="path to the node YAML configuration (default: config.yaml)",
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    previous_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        run_node(args.config)
    except KeyboardInterrupt:
        logging.getLogger(__name__).info("Shutdown requested")
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)


if __name__ == "__main__":
    main()
