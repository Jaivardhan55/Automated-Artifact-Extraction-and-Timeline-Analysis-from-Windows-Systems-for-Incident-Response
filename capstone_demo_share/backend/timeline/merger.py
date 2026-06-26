from __future__ import annotations

import heapq
from collections.abc import Iterable

from backend.models import NormalizedEvent


def kway_merge_event_streams(streams: Iterable[list[NormalizedEvent]]) -> list[NormalizedEvent]:
    heap: list[tuple[object, str, str, int, int]] = []
    stream_list = [list(stream) for stream in streams]
    merged: list[NormalizedEvent] = []

    for stream_index, stream in enumerate(stream_list):
        if stream:
            event = stream[0]
            heapq.heappush(heap, (event.timestamp, event.artifact_type, event.event_id, stream_index, 0))

    while heap:
        _, _, _, stream_index, item_index = heapq.heappop(heap)
        merged.append(stream_list[stream_index][item_index])
        next_index = item_index + 1
        if next_index < len(stream_list[stream_index]):
            next_event = stream_list[stream_index][next_index]
            heapq.heappush(
                heap,
                (next_event.timestamp, next_event.artifact_type, next_event.event_id, stream_index, next_index),
            )

    return merged
