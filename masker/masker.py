"""Masking operator, reads raw-logs from Kafka, masks the events and writes them to masked-logs.

    Several copies run in one consumer group, each gets its own partitions.
    Settings come from environment variables set in docker-compose.yml
    STRATEGY        none, A (HMAC) or B (vault)
    NER             on or off
    NER_MODEL       spaCy model for NER
    RACE_PROTECTION on or off, only for Strategy B
    BATCH           max number of messages in one batch
    BATCH_WAIT_MS   max wait for one batch in milliseconds
    Keys come from the Dapr secret store
    Defaults: STRATEGY=A, NER=on, NER_MODEL=en_core_web_lg, RACE_PROTECTION=on, BATCH=64, BATCH_WAIT_MS=5
"""
import json
import os
import signal
import socket
import sys

from confluent_kafka import Consumer, Producer

from common import dapr
from masker.pseudo import StrategyA, StrategyB
from masker.text import FIELDS, Ner, apply_spans, rule_spans

# Instance name can be passed from the command line, like masker-1, masker-2,...
if len(sys.argv) > 1:
    INSTANCE = sys.argv[1]
else:
    INSTANCE = socket.gethostname()

KAFKA = os.environ.get("KAFKA", "kafka:9092")
STRATEGY = os.environ.get("STRATEGY", "A")
USE_NER = os.environ.get("NER", "on") == "on"
NER_MODEL = os.environ.get("NER_MODEL", "en_core_web_lg")
RACE_PROTECTION = os.environ.get("RACE_PROTECTION", "on") == "on"

# NER runs once per batch, the batch waits at most BATCH_WAIT_MS,
# meaning that at slow rates it can be sent before it is full.
# These value were tested in different tuning experiments.
BATCH_SIZE = int(os.environ.get("BATCH", "64"))
BATCH_WAIT_MS = int(os.environ.get("BATCH_WAIT_MS", "5"))

# Set to False on SIGTERM, so the masker finishes the batch and stops cleanly.
# Needed to run in Docker, without it SIGTERM is ignored and the masker gets killed inside a batch,
# which causes duplicate events and a slow restart.
running = True


def mask_batch(events, pseudonymizer, ner):
    """Masks a batch of events, structured fields by rules and free text by rules and NER"""
    masked_events = []

    # no strategy, events are only copied
    if pseudonymizer is None:
        for event in events:
            masked_events.append(dict(event))
        return masked_events

    messages = []
    for event in events:
        messages.append(event.get("msg") or "")

    # one NER call for a whole batch
    if ner:
        ner_spans = ner.spans(messages)
    else:
        ner_spans = []
        for _pass in events:
            ner_spans.append([])

    for index, event in enumerate(events):
        masked = dict(event)

        # structured fields, for instance user, src_ip and host
        for field, entity_type in FIELDS.items():
            if event.get(field):
                masked[field] = pseudonymizer(entity_type, event[field])

        # free text, values of the structured fields found by rules and the rest by NER
        if messages[index]:
            spans = rule_spans(messages[index], event) + ner_spans[index]
            masked["msg"] = apply_spans(messages[index], spans, pseudonymizer)

        masked_events.append(masked)

    return masked_events


def handle_sigterm(*_args):
    # SIGTERM handler, the current batch is finished and then the masker exits
    _args = _args  # unused, but to satisfy linter

    global running
    running = False


def on_assign(consumer, partitions):
    # This callback function is called when Kafka assigns partitions to this masker instance
    # Prints the partitions of this instance, run_experiments waits for this line
    
    # Kafka calls the function always with 2 arguments
    # unused, but to satisfy linter
    consumer = consumer

    partition_numbers = []
    for partition in partitions:
        partition_numbers.append(partition.partition)
    print(f"ASSIGNED {INSTANCE} {sorted(partition_numbers)}", flush=True)


def main():
    signal.signal(signal.SIGTERM, handle_sigterm)

    # Strategy with keys from the secret store, None means no masking
    pseudonymizer = None
    if STRATEGY != "none":
        dapr.wait_until_ready()
        keys = dapr.get_secrets()

        if STRATEGY == "A":
            pseudonymizer = StrategyA(keys)
        elif STRATEGY == "B":
            pseudonymizer = StrategyB(keys, race_protection=RACE_PROTECTION)
        else:
            raise SystemExit(f"unknown STRATEGY {STRATEGY}")

    # NER model, only when something is masked
    ner = None
    ner_state = "off"

    if USE_NER and pseudonymizer:
        ner = Ner(NER_MODEL)
        ner_state = NER_MODEL

    # group.id, all maskers share one group, so Kafka splits the partitions between them
    # auto.offset.reset, only for the first start on a fresh Kafka, the masker then reads
    # from the beginning, so events sent before it was ready are not skipped
    # enable.auto.commit, off, the masker saves its read position itself after the output is sent
    # session.timeout.ms, a crashed masker is noticed after 10 seconds and its partitions go to the others
    consumer = Consumer({"bootstrap.servers": KAFKA, "group.id": "masker", "auto.offset.reset": "earliest",
                         "enable.auto.commit": False, "session.timeout.ms": 10000})

    # linger.ms, output messages wait at most 2 ms so they are sent together
    producer = Producer({"bootstrap.servers": KAFKA, "linger.ms": 2})
    consumer.subscribe(["raw-logs"], on_assign=on_assign)
    print(f"READY {INSTANCE} strategy={STRATEGY} ner={ner_state} race_protection={RACE_PROTECTION} "
          f"batch={BATCH_SIZE}/{BATCH_WAIT_MS}ms", flush=True)

    while running:
        # Read up to BATCH_SIZE messages, waits at most BATCH_WAIT_MS
        events = []
        for message in consumer.consume(BATCH_SIZE, timeout=BATCH_WAIT_MS / 1000):
            if message.error() is None:
                events.append(json.loads(message.value()))

        if not events:
            continue

        for masked in mask_batch(events, pseudonymizer, ner):
            # which instance masked the event, used in the consistency demo
            masked["_instance"] = INSTANCE
            producer.produce("masked-logs", json.dumps(masked).encode())

        # At-least-once, the offset is committed only after the output is delivered.
        # After a crash the batch is masked again, so an event can appear twice but is never lost.
        producer.flush()
        consumer.commit(asynchronous=False)

    consumer.close()
    print(f"STOPPED {INSTANCE}", flush=True)


if __name__ == "__main__":
    main()
