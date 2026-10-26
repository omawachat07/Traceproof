"""TraceProof Local Operating System Event Collector Package."""

from traceproof.collector.manager import CollectorManager, get_collector_manager
from traceproof.collector.normalizer import parse_event_xml_element
from traceproof.collector.windows import WindowsEventCollector

__all__ = [
    "CollectorManager",
    "get_collector_manager",
    "parse_event_xml_element",
    "WindowsEventCollector",
]
