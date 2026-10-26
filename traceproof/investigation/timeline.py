"""Evidence-linked timeline service for incident investigations."""

from collections import defaultdict
from typing import Dict, List, Set, Tuple

from traceproof.models.case import CaseNotFoundError
from traceproof.models.event import SecurityEvent
from traceproof.models.timeline import CaseTimeline, TimelineEvent
from traceproof.storage.repository import EventRepository


class TimelineService:
    """Builds unified, evidence-linked chronological timelines for investigation cases."""

    def __init__(self, repository: EventRepository):
        self.repository = repository

    def build_case_timeline(self, case_id: str) -> CaseTimeline:
        """Construct the chronological timeline of all supporting evidence for a case.

        Deduplicates events that support multiple alerts and aggregates their alert relationships.
        """
        case = self.repository.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        # Retrieve all alerts attached to this case
        alerts = self.repository.get_case_alerts(case_id)
        if not alerts:
            return CaseTimeline(
                case_id=case_id,
                events=(),
                total_events=0,
                total_alerts=0,
                start_time=None,
                end_time=None,
            )

        # Map each event ID to the set of alert IDs it supports
        event_alert_map: Dict[str, Set[str]] = defaultdict(set)
        events_by_id: Dict[str, SecurityEvent] = {}

        for alert in alerts:
            supporting_events = self.repository.get_alert_supporting_events(alert.alert_id)
            for ev in supporting_events:
                event_alert_map[ev.event_id].add(alert.alert_id)
                if ev.event_id not in events_by_id:
                    events_by_id[ev.event_id] = ev

        # Convert to TimelineEvent instances
        timeline_events: List[TimelineEvent] = []
        for ev_id, ev in events_by_id.items():
            related_alerts = tuple(sorted(event_alert_map[ev_id]))
            timeline_events.append(
                TimelineEvent(
                    event_id=ev.event_id,
                    timestamp=ev.timestamp,
                    event_type=ev.event_type,
                    action=ev.action,
                    status=ev.status,
                    user=ev.user,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    source_port=ev.source_port,
                    destination_port=ev.destination_port,
                    severity=ev.severity,
                    details=ev.details,
                    related_alert_ids=related_alerts,
                )
            )

        # Strict chronological ordering: timestamp ascending, then event_id ascending as deterministic tie-breaker
        timeline_events.sort(key=lambda item: (item.timestamp, item.event_id))

        start_time = timeline_events[0].timestamp if timeline_events else None
        end_time = timeline_events[-1].timestamp if timeline_events else None

        return CaseTimeline(
            case_id=case_id,
            events=tuple(timeline_events),
            total_events=len(timeline_events),
            total_alerts=len(alerts),
            start_time=start_time,
            end_time=end_time,
        )
