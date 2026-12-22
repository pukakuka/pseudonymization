"""Consistency check, counts real values that got MORE THAN ONE pseudonym in the masked output.

    Raw and masked events joined by event_id, ONLY the structured fields are checked.
    Used by experiments/analyze.py
"""
import json


def check_consistency(raw_path, masked_path):
    # Collects the pseudonyms of every real value, more than one pseudonym means inconsistent

    # event field -> entity type used in the pseudonym
    field_to_check = {"user": "user", "src_ip": "ip", "host": "host"}

    # raw events by event_id, so the original of a masked event is found quickly
    raw_events = {}
    for line in open(raw_path):
        event = json.loads(line)
        raw_events[event["event_id"]] = event

    seen_event_ids = set()

    # (type, real value) -> set of pseudonyms
    pseudonyms_by_value = {}
    duplicates = 0

    for line in open(masked_path):
        masked = json.loads(line)

        # at-least-once, after a restart an event can be masked twice
        if masked["event_id"] in seen_event_ids:
            duplicates += 1
        seen_event_ids.add(masked["event_id"])

        # the same event before masking
        original = raw_events[masked["event_id"]]
        for field, entity_type in field_to_check.items():
            # some events do not have all fields, for instance ping has no user
            if original.get(field):
                # add the pseudonym to the set of this value, the first time an empty set is created
                # a set keeps every pseudonym only once, so a consistent value has exactly one
                pseudonyms_by_value.setdefault((entity_type, original[field]), set()).add(masked[field])

    # per entity type, the number of values and how many of them are inconsistent
    result = {"events": len(seen_event_ids), "duplicates": duplicates}
    total_inconsistent = 0
    for entity_type in field_to_check.values():
        entities = 0
        inconsistent = 0
        for (mapped_type, _value), pseudonyms in pseudonyms_by_value.items():
            if mapped_type == entity_type:
                entities += 1

                # the same value was masked in two or more different ways
                if len(pseudonyms) > 1:
                    inconsistent += 1

        result[entity_type] = {"entities": entities, "inconsistent": inconsistent}
        total_inconsistent += inconsistent

    # all entity types together
    result["inconsistent_total"] = total_inconsistent
    return result
