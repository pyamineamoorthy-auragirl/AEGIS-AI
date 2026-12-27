from analysis.timeline import InvestigationTimeline


def test_add_event():
    timeline = InvestigationTimeline()

    event = timeline.add_event(
        event_id="event-001",
        timestamp="2026-11-02T10:00:00",
        event_type="observation",
        title="IOC observed",
        description="Suspicious IP observed in network telemetry.",
        indicator="192.0.2.10",
        severity="medium",
    )

    assert event.event_id == "event-001"
    assert event.indicator == "192.0.2.10"
    assert event.severity == "medium"
    assert len(timeline.events) == 1


def test_events_are_sorted_chronologically():
    timeline = InvestigationTimeline()

    timeline.add_event(
        event_id="event-002",
        timestamp="2026-11-02T12:00:00",
        event_type="enrichment",
        title="IOC enriched",
        description="Threat intelligence enrichment completed.",
        indicator="192.0.2.10",
        severity="medium",
    )

    timeline.add_event(
        event_id="event-001",
        timestamp="2026-11-02T09:00:00",
        event_type="observation",
        title="IOC observed",
        description="Indicator appeared in telemetry.",
        indicator="192.0.2.10",
        severity="low",
    )

    events = timeline.sort_events()

    assert events[0].event_id == "event-001"
    assert events[1].event_id == "event-002"


def test_get_events_for_indicator():
    timeline = InvestigationTimeline()

    timeline.add_event(
        event_id="event-001",
        timestamp="2026-11-02T09:00:00",
        event_type="observation",
        title="IOC observed",
        description="Indicator observed.",
        indicator="192.0.2.10",
        severity="low",
    )

    timeline.add_event(
        event_id="event-002",
        timestamp="2026-11-02T10:00:00",
        event_type="risk",
        title="Risk assessed",
        description="Risk assessment completed.",
        indicator="192.0.2.10",
        severity="medium",
    )

    timeline.add_event(
        event_id="event-003",
        timestamp="2026-11-02T11:00:00",
        event_type="observation",
        title="Different IOC",
        description="Another indicator observed.",
        indicator="example.com",
        severity="low",
    )

    events = timeline.get_events_for_indicator(
        "192.0.2.10"
    )

    assert len(events) == 2
    assert all(
        event.indicator == "192.0.2.10"
        for event in events
    )


def test_invalid_severity_is_rejected():
    timeline = InvestigationTimeline()

    try:
        timeline.add_event(
            event_id="event-001",
            timestamp="2026-11-02T10:00:00",
            event_type="observation",
            title="IOC observed",
            description="Test event.",
            indicator="192.0.2.10",
            severity="unknown",
        )
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_timeline_summary():
    timeline = InvestigationTimeline()

    timeline.add_event(
        event_id="event-001",
        timestamp="2026-11-02T09:00:00",
        event_type="observation",
        title="First observation",
        description="First event.",
        indicator="192.0.2.10",
        severity="low",
    )

    timeline.add_event(
        event_id="event-002",
        timestamp="2026-11-02T10:00:00",
        event_type="enrichment",
        title="Enrichment completed",
        description="Second event.",
        indicator="192.0.2.10",
        severity="medium",
    )

    timeline.add_event(
        event_id="event-003",
        timestamp="2026-11-02T11:00:00",
        event_type="observation",
        title="Another IOC",
        description="Third event.",
        indicator="example.com",
        severity="low",
    )

    summary = timeline.summary()

    assert summary["event_count"] == 3
    assert summary["indicator_count"] == 2


def test_timeline_to_dict_is_chronological():
    timeline = InvestigationTimeline()

    timeline.add_event(
        event_id="event-002",
        timestamp="2026-11-02T12:00:00",
        event_type="risk",
        title="Risk assessed",
        description="Risk assessment.",
        indicator="192.0.2.10",
        severity="medium",
    )

    timeline.add_event(
        event_id="event-001",
        timestamp="2026-11-02T09:00:00",
        event_type="observation",
        title="IOC observed",
        description="Observation.",
        indicator="192.0.2.10",
        severity="low",
    )

    data = timeline.to_dict()

    assert data[0]["event_id"] == "event-001"
    assert data[1]["event_id"] == "event-002"
    assert data[0]["severity"] == "low"