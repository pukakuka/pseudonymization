"""One benchmark run, sends a dataset into raw-logs topic and collects the masker output from masked-logs topic

    <out>/masked.jsonl    every output event
    <out>/summary.json    throughput, latency p50 and p99, number of sent, unique and missing events
"""
import argparse
import json
import os
import statistics
import threading
import time

from confluent_kafka import Consumer, TopicPartition

from generator.generator import stream_to_kafka


def collect_masked_events(expected_ids, out_path, ready, done, stats):
    # Consumer thread, saves every output event until all arrived or there is no output for a minute
    kafka_address = os.environ.get("KAFKA", "kafka:9092")

    # seconds without output before the run ends
    idle_timeout = 60

    consumer = Consumer({"bootstrap.servers": kafka_address, "group.id": "bench"})
    partitions = consumer.list_topics("masked-logs", timeout=10).topics["masked-logs"].partitions

    # starts at the current end of every partition, so the output of earlier runs is ignored
    assignment = []
    for partition in partitions:
        end_offset = consumer.get_watermark_offsets(TopicPartition("masked-logs", partition))[1]
        assignment.append(TopicPartition("masked-logs", partition, end_offset))
    consumer.assign(assignment)
    ready.set()

    seen_event_ids = set()
    latencies = []
    last_receive_time = None
    idle_since = time.time()

    with open(out_path, "w") as output_file:
        while True:
            # short timeout, consume waits until the batch is full or the timeout runs out
            messages = consumer.consume(1000, timeout=0.01)
            now = time.time()
            for message in messages:
                if message.error():
                    continue

                event = json.loads(message.value())
                output_file.write(json.dumps(event) + "\n")

                # latency from sending into raw-logs to receiving from masked-logs
                latencies.append(now - event["ts"])
                last_receive_time = now
                seen_event_ids.add(event["event_id"])

            if messages:
                idle_since = now

            # sending is done, wait for all events or stop when the output stays empty
            if done.is_set():
                if expected_ids <= seen_event_ids:
                    break

                if now - idle_since > idle_timeout:
                    break

    consumer.close()
    stats.update(unique=len(seen_event_ids), missing=len(expected_ids - seen_event_ids),
                 latencies=latencies, last_recv=last_receive_time)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default="data/events.jsonl")
    parser.add_argument("--rate", type=float, default=0)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--partitioning", default="roundrobin")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    events = []
    for line in open(args.file):
        events.append(json.loads(line))

    if args.limit:
        events = events[:args.limit]

    expected_ids = set()
    for event in events:
        expected_ids.add(event["event_id"])

    # the collector starts first, so no output is missed
    ready = threading.Event()
    done = threading.Event()
    stats = {}
    collector = threading.Thread(target=collect_masked_events,
                                 args=(expected_ids, f"{args.out}/masked.jsonl", ready, done, stats))
    collector.start()
    ready.wait()

    send_start_time = time.time()
    stream_to_kafka(args.file, args.rate, args.limit, args.partitioning)
    done.set()
    collector.join()

    # percentiles 1 to 99 of the latency
    latencies = sorted(stats.pop("latencies"))
    if len(latencies) > 1:
        percentiles = statistics.quantiles(latencies, n=100)
    else:
        percentiles = [float("nan")] * 99

    # throughput is unique events divided by the time from the first send to the last receive
    if stats["last_recv"]:
        throughput = stats["unique"] / (stats["last_recv"] - send_start_time)
    else:
        throughput = 0

    summary = dict(vars(args))
    summary.update(stats)
    summary["sent"] = len(expected_ids)
    summary["throughput"] = throughput
    summary["lat_p50_ms"] = percentiles[49] * 1000
    summary["lat_p99_ms"] = percentiles[98] * 1000
    json.dump(summary, open(f"{args.out}/summary.json", "w"), indent=1)

    print(f"{summary['unique']}/{summary['sent']} events, {summary['missing']} missing, {throughput:.0f} ev/s, "
          f"p50 {summary['lat_p50_ms']:.0f} ms, p99 {summary['lat_p99_ms']:.0f} ms")


if __name__ == "__main__":
    main()
