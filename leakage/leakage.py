"""Identity leakage check, looks for real identities in the masked output

    The real identities are loaded from data/truth.json.
    python -m leakage.leakage --file masked.jsonl
    python -m leakage.leakage -> reads masked-logs until it is idle
"""
import argparse
import json
import os
import re
import uuid

# Fields that are checked, also used by experiments/analyze.py
FIELDS = ["user", "src_ip", "host", "msg"]


def extract_candidates(value):
    """Returns the tokens and word pairs of a field value, they are compared with the real identities"""
    token_pattern = re.compile(r"[\w.@\-]+")
    word_pattern = re.compile(r"[A-Za-z][A-Za-z'\-]*")

    candidate_values = set()
    for token in token_pattern.findall(value):
        candidate_values.add(token.strip(".-"))

    # word pairs catch full names like First Last
    words = word_pattern.findall(value)
    for index in range(len(words) - 1):
        candidate_values.add(f"{words[index]} {words[index + 1]}")

    return candidate_values


def check_leakage(events, truth):
    # Counts per field the events with a real identity
    # real value -> its type, for instance alice.novak -> user
    identity_type = {}
    for entity_type, values in truth["identities"].items():
        for value in values:
            identity_type[value] = entity_type

    canaries = set(truth["canaries"].values())

    per_field = {}
    for field in FIELDS:
        per_field[field] = {"events": 0, "events_leaking": 0, "identities": {}, "canaries": set()}

    for event in events:
        for field in FIELDS:
            value = event.get(field)
            if not value:
                continue

            counts = per_field[field]
            counts["events"] += 1
            found_identities = extract_candidates(str(value)) & identity_type.keys()

            if found_identities:
                counts["events_leaking"] += 1
                for identity in found_identities:
                    counts["identities"].setdefault(identity_type[identity], set()).add(identity)
                counts["canaries"] |= found_identities & canaries

    # sets of identities are turned into counts
    result = {}
    for field, counts in per_field.items():
        distinct_counts = {}
        for entity_type, identities in counts["identities"].items():
            distinct_counts[entity_type] = len(identities)
        result[field] = {"events": counts["events"], "events_leaking": counts["events_leaking"],
                         "distinct_identities": distinct_counts, "canaries": sorted(counts["canaries"])}

    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", help="masked .jsonl, without it read the masked-logs topic")
    args = parser.parse_args()

    events = []
    if args.file:
        for line in open(args.file):
            events.append(json.loads(line))
    else:
        # Reads the topic from the beginning until there are no messages for 5 seconds.
        # Each run gets its own group, so it always reads the whole topic.
        from confluent_kafka import Consumer
        consumer = Consumer({"bootstrap.servers": os.environ.get("KAFKA", "kafka:9092"),
                             "group.id": f"leak-{uuid.uuid4().hex[:8]}", "auto.offset.reset": "earliest"})
        consumer.subscribe(["masked-logs"])

        print("Reading masked-logs topic until idle for 5 seconds, Ctrl+C to stop earlier")

        idle_seconds = 0
        while idle_seconds < 5:
            message = consumer.poll(1.0)
            if message is None or message.error():
                idle_seconds += 1
                continue

            idle_seconds = 0
            events.append(json.loads(message.value()))

    result = check_leakage(events, json.load(open("data/truth.json")))

    # table per field, then the canary result
    print(f"{'field':8} {'events':>8} {'leaking':>8}  identities                       canaries")
    canaries_found = 0
    for field, counts in result.items():
        print(f"{field:8} {counts['events']:>8} {counts['events_leaking']:>8}  "
              f"{str(counts['distinct_identities']):32} {counts['canaries']}")
        canaries_found += len(counts["canaries"])

    if canaries_found:
        print("LEAK: canaries found in output")
    else:
        print("OK: no canary in output")


if __name__ == "__main__":
    main()
