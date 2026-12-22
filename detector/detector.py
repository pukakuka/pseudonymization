"""Detector, finds attacks in masked or unmasked logs with sliding 60 second windows in event time.

    Shows that detection still works on pseudonymized data (utility of the masking).
    python -m detector.detector    live service, masked-logs -> alerts
"""
import json
import os
import uuid


class Detector:
    """One window per rule and key, an alert is raised when the count in the window reaches the threshold"""

    WINDOW = 60.0

    # name, event type, key fields, field counted as distinct values (None counts events), threshold
    RULES = [
        ("brute_force", "auth_fail", ("user",), None, 10),
        ("password_spray", "auth_fail", ("src_ip",), "user", 10),
        ("port_scan", "conn", ("src_ip", "host"), "dst_port", 20),
    ]

    def __init__(self):
        self.windows = {}
        self.last_alert = {}

    def process(self, event):
        """Adds one event to the windows and returns the new alerts"""
        alerts = []

        for name, event_type, key_fields, distinct_field, threshold in self.RULES:
            if event.get("type") != event_type:
                continue

            # window key, for instance brute force has one window per user
            key = (name,)
            for field in key_fields:
                key = key + (event.get(field),)

            event_time = event["event_time"]
            if distinct_field:
                value = event.get(distinct_field)
            else:
                value = event["event_id"]

            # window entry is (event time, counted value, event id)
            window = self.windows.get(key, [])
            window.append((event_time, value, event["event_id"]))

            # events may arrive slightly out of order, so everything newer than event_time - 60 seconds is kept
            kept_entries = []
            for entry in window:
                entry_time, _entry_value, _entry_id = entry
                if entry_time > event_time - self.WINDOW:
                    kept_entries.append(entry)
            self.windows[key] = kept_entries

            # events in the window from event_time - 60 seconds to event_time
            distinct_values = set()
            event_ids = []
            for entry_time, entry_value, entry_id in kept_entries:
                if entry_time <= event_time:
                    distinct_values.add(entry_value)
                    event_ids.append(entry_id)

            # at most one alert per key and window
            last_alert_time = self.last_alert.get(key, -1e18)
            if len(distinct_values) >= threshold and event_time - last_alert_time > self.WINDOW:
                self.last_alert[key] = event_time
                alerts.append({"rule": name, "key": list(key[1:]), "event_time": event_time, "event_ids": event_ids})

        return alerts


def evaluate_alerts(alerts, truth):
    """Compares the alerts with the ground truth, returns the number of detected attacks and false alarms"""
    result = {"attacks": len(truth["attacks"]), "detected": 0, "false_alarms": 0}

    # an attack is detected when an alert of the same rule shares at least one event with it
    for attack in truth["attacks"]:
        attack_event_ids = set(attack["event_ids"])
        for alert in alerts:
            if alert["rule"] == attack["type"] and attack_event_ids & set(alert["event_ids"]):
                result["detected"] += 1
                break

    # (attack type, event id) of every attack event
    attack_ids = set()
    for attack in truth["attacks"]:
        for event_id in attack["event_ids"]:
            attack_ids.add((attack["type"], event_id))

    # a false alarm is an alert that matches no attack
    for alert in alerts:
        matches_attack = False
        for event_id in alert["event_ids"]:
            if (alert["rule"], event_id) in attack_ids:
                matches_attack = True
                break

        if not matches_attack:
            result["false_alarms"] += 1

    result["detection_rate"] = result["detected"] / result["attacks"]
    return result


def main():
    detector = Detector()

    # Live service, only new events, alerts go to the alerts topic.
    # Each start gets its own group, so the detector always reads all partitions.
    from confluent_kafka import Consumer, Producer
    kafka_address = os.environ.get("KAFKA", "kafka:9092")
    consumer = Consumer({"bootstrap.servers": kafka_address, "group.id": f"detector-{uuid.uuid4().hex[:8]}",
                         "auto.offset.reset": "latest"})
    consumer.subscribe(["masked-logs"])
    producer = Producer({"bootstrap.servers": kafka_address})

    while True:
        message = consumer.poll(1.0)
        if message is None or message.error():
            continue

        for alert in detector.process(json.loads(message.value())):
            print(f"ALERT {alert['rule']} key={alert['key']} events={len(alert['event_ids'])}", flush=True)
            producer.produce("alerts", json.dumps(alert).encode())
            producer.poll(0)


if __name__ == "__main__":
    main()
