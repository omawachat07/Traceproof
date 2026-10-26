"""Collector lifecycle manager and background service for TraceProof."""

from datetime import datetime, timezone
import logging
from pathlib import Path
import threading
import time
from typing import Any, Dict, Optional

from traceproof.api.config import config
from traceproof.collector.windows import WindowsEventCollector
from traceproof.storage.repository import EventRepository

logger = logging.getLogger("traceproof.collector")


class CollectorManager:
    """Manages the background execution, scheduling, and lifecycle of the local Windows event collector."""

    def __init__(self, db_path: Optional[Path] = None, poll_interval_seconds: float = 3.0):
        self.db_path = db_path or config.DB_PATH
        self.poll_interval = max(1.0, float(poll_interval_seconds))
        self.collector = WindowsEventCollector()

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._is_running = False

    @property
    def is_running(self) -> bool:
        """Check if background collection loop is active."""
        return self._is_running and self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        """Start the background collection thread."""
        with self._lock:
            if self.is_running:
                return True

            self._stop_event.clear()
            self._is_running = True
            self._thread = threading.Thread(
                target=self._run_loop,
                name="TraceProof-EventCollector",
                daemon=True,
            )
            self._thread.start()
            logger.info("Local Windows Event Collector background thread started.")
            return True

    def stop(self, timeout: float = 3.0) -> bool:
        """Stop the background collection thread safely."""
        with self._lock:
            if not self._is_running:
                return True

            self._stop_event.set()
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=timeout)

            self._is_running = False
            self._thread = None
            logger.info("Local Windows Event Collector background thread stopped.")
            return True

    def poll_now(self, repo: Optional[EventRepository] = None) -> Dict[str, Any]:
        """Trigger an immediate synchronous collection cycle."""
        if repo is not None:
            return self.collector.poll_cycle(repo)

        local_repo = EventRepository(self.db_path)
        try:
            return self.collector.poll_cycle(local_repo)
        finally:
            try:
                local_repo.conn.close()
            except Exception:
                pass

    def get_status(self, repo: Optional[EventRepository] = None) -> Dict[str, Any]:
        """Retrieve complete live collector diagnostics and health."""
        if repo is not None:
            status = self.collector.get_status(repo)
        else:
            local_repo = EventRepository(self.db_path)
            try:
                status = self.collector.get_status(local_repo)
            finally:
                try:
                    local_repo.conn.close()
                except Exception:
                    pass

        status["is_running"] = self.is_running
        status["poll_interval_seconds"] = self.poll_interval
        return status

    def _run_loop(self) -> None:
        """Background thread execution loop."""
        while not self._stop_event.is_set():
            try:
                local_repo = EventRepository(self.db_path)
                try:
                    self.collector.poll_cycle(local_repo)
                finally:
                    try:
                        local_repo.conn.close()
                    except Exception:
                        pass
            except Exception as ex:
                logger.error(f"Error in local collector poll cycle: {ex}")

            # Sleep in small increments for responsive shutdown
            start_wait = time.time()
            while time.time() - start_wait < self.poll_interval:
                if self._stop_event.is_set():
                    break
                time.sleep(0.2)


# Global singleton manager instance
_GLOBAL_COLLECTOR_MANAGER: Optional[CollectorManager] = None
_MANAGER_LOCK = threading.Lock()


def get_collector_manager(db_path: Optional[Path] = None) -> CollectorManager:
    """Retrieve or create the global singleton CollectorManager instance."""
    global _GLOBAL_COLLECTOR_MANAGER
    with _MANAGER_LOCK:
        if _GLOBAL_COLLECTOR_MANAGER is None:
            _GLOBAL_COLLECTOR_MANAGER = CollectorManager(db_path=db_path)
        return _GLOBAL_COLLECTOR_MANAGER
