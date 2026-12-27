from dataclasses import dataclass, asdict
from typing import Any


@dataclass(frozen=True)
class TimelineEvent:
    """
    Represents one event in an AEGIS investigation timeline.
    """

    event_id: str
    timestamp: str
    event_type: str
    title: str
    description: str
    indicator: str
    severity: str
    properties: dict[str, Any]


class InvestigationTimeline:
    """
    In-memory investigation timeline for AEGIS.

    The timeline stores chronological evidence and
    investigation events associated with indicators.
    """

    def __init__(self):
        self.events: list[TimelineEvent] = []

    def add_event(
        self,
        event_id: str,
        timestamp: str,
        event_type: str,
        title: str,
        description: str,
        indicator: str,
        severity: str = "info",
        properties: dict[str, Any] | None = None,
    ) -> TimelineEvent:

        if not event_id.strip():
            raise ValueError("event_id cannot be empty")

        if not timestamp.strip():
            raise ValueError("timestamp cannot be empty")

        if not event_type.strip():
            raise ValueError("event_type cannot be empty")

        if not title.strip():
            raise ValueError("title cannot be empty")

        if not indicator.strip():
            raise ValueError("indicator cannot be empty")

        valid_severities = {
            "info",
            "low",
            "medium",
            "high",
            "critical",
        }

        normalized_severity = severity.strip().lower()

        if normalized_severity not in valid_severities:
            raise ValueError(
                f"Invalid severity: {severity}"
            )

        event = TimelineEvent(
            event_id=event_id,
            timestamp=timestamp,
            event_type=event_type,
            title=title,
            description=description,
            indicator=indicator,
            severity=normalized_severity,
            properties=properties or {},
        )

        self.events.append(event)

        return event

    def sort_events(self) -> list[TimelineEvent]:
        """
        Return events ordered chronologically.
        """

        return sorted(
            self.events,
            key=lambda event: event.timestamp,
        )

    def get_events_for_indicator(
        self,
        indicator: str,
    ) -> list[TimelineEvent]:
        """
        Return all timeline events associated with
        a specific indicator.
        """

        if not isinstance(indicator, str):
            raise TypeError(
                "indicator must be a string"
            )

        normalized_indicator = (
            indicator.strip().lower()
        )

        if not normalized_indicator:
            return []

        return [
            event
            for event in self.events
            if event.indicator.strip().lower()
            == normalized_indicator
        ]

    def summary(self) -> dict[str, int]:
        """
        Return basic timeline statistics.
        """

        return {
            "event_count": len(self.events),
            "indicator_count": len(
                {
                    event.indicator
                    for event in self.events
                }
            ),
        }

    def to_dict(self) -> list[dict[str, Any]]:
        """
        Serialize timeline events.
        """

        return [
            asdict(event)
            for event in self.sort_events()
        ]