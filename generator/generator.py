"""Deterministic synthetic authentication/system log generator.

    generate       -> data/events.jsonl + data/truth.json - main dataset, includes
                      the truth for the detector
    generate-race  -> data/race.jsonl - race condition testing between partitions
    stream         -> sends the generated .jsonl file into Kafka with 
                      a particular rate and partitioning strategy if wanted
"""
import argparse
import hashlib
import json
import os
import random
import re
import time

import yaml
from confluent_kafka import Producer
from faker import Faker

STARTING_TIME = 1769126400.0  # 2026-01-23T00:00:00Z


def build_population(cfg, fake):
    """Creates the "world", which includes users, servers, canaries and attacker IPs."""
    roles = ["web", "db", "app", "mail1", "mail2", "local", "vpn", "ftp", "ssh", "smtp"]

    servers = []
    for index in range(cfg["servers"]):
        servers.append(f"service-{roles[index % len(roles)]}-{index:02d}")

    workstations = []
    workstation_ip = {}
    for index in range(cfg["workstations"]):
        workstation = f"workstation-{index:04d}"
        workstations.append(workstation)
        workstation_ip[workstation] = f"10.10.{index // 250}.{index % 250 + 1}"

    users = []
    used_usernames = set()
    while len(users) < cfg["users"]:
        # Using faker to get real names
        first_name = fake.first_name()
        last_name = fake.last_name()
        name_to_username = (re.sub(r"[^a-z]", "", first_name.lower()) + "."
                            + re.sub(r"[^a-z]", "", last_name.lower()))

        # duplicate handling
        username = name_to_username
        number = 1
        while username in used_usernames:
            # appending a number to the username until it is unique
            username = f"{name_to_username}{number}"
            number += 1

        # Add the new unique username to the existing set
        used_usernames.add(username)

        workstation = workstations[len(users) % len(workstations)]
        users.append({"user": username, "name": f"{first_name} {last_name}", "email": f"{username}@example.org",
                      "host": workstation, "ip": workstation_ip[workstation]})

    canary_config = cfg["canary"]
    canary = {"user": canary_config["user"], "name": canary_config["name"],
              "email": canary_config["email"], "host": canary_config["host"], "ip": canary_config["ip"]}

    attackers_count = 0
    # The entries in config are, for instance, brute_force: {count: 5, attempts: 30, spacing_seconds: 1.0}
    for attack in cfg["attacks"].values():
        # {count: 5, attempts: 30, spacing_seconds: 1.0}
        # gets count here and adds it
        attackers_count += attack["count"]

    attackers = []
    for _pass in range(attackers_count):
        attackers.append(fake.ipv4_public())

    return {"users": users, "servers": servers, "workstations": workstations,
            "workstation_ip": workstation_ip, "canary": canary, "attackers": attackers}


def create_benign_events(rnd, population, cfg, event_time):
    """Creates a random benging activity at time t"""
    groups = ["admins", "developers", "finance", "hr", "support", "backup-operators"]

    # ssh, https, rdp, postgres, http just for illustrational purposes
    common_ports = [22, 443, 3389, 5432, 80]

    # Probability of choosing the canary is small, set in config,
    # otherwise a user is chosen
    if rnd.random() < cfg["canary_rate"]:
        user = population["canary"]
    else:
        user = rnd.choice(population["users"])

    server = rnd.choice(population["servers"])
    source_port = rnd.randint(1024, 65535)

    if rnd.random() < cfg["canary_rate"]:
        other_user = population["canary"]
    else:
        other_user = rnd.choice(population["users"])

    # weighted random event type, weights sum to 100 so they are percentages (login 40 %, ...)
    event_kind = rnd.choices(["login", "logout", "conn", "reset", "group", "ticket", "mail", "ping"],
                             [40, 18, 18, 5, 4, 6, 5, 4])[0]

    # Fields that are used in many event types
    common_fields = {"user": user["user"], "src_ip": user["ip"], "host": server}

    if event_kind == "login":
        events = []

        # random chance for login failure
        if rnd.random() < cfg["benign_fail_rate"]:
            events.append({**common_fields, "type": "auth_fail", "event_time": event_time,
                        "msg": f"Failed password for {user['user']} from {user['ip']} port {source_port} ssh2"})

            # Random pause after failed login before success
            event_time += 2

        # successful login
        events.append({**common_fields, "type": "auth_success", "event_time": event_time,
                    "msg": f"Accepted password for {user['user']} from {user['ip']} port {source_port} ssh2"})
        return events

    # logout
    if event_kind == "logout":
        return [{**common_fields, "type": "logout", "event_time": event_time,
                 "msg": f"Session closed for user {user['user']}"}]

    # connection
    if event_kind == "conn":
        port = rnd.choice(common_ports)
        return [{"src_ip": user["ip"], "host": server, "dst_port": port, "type": "conn",
                 "event_time": event_time, "msg": f"Connection from {user['ip']} to {server} port {port}"}]

    # password reset
    if event_kind == "reset":
        return [{**common_fields, "type": "password_reset", "event_time": event_time,
                 "msg": f"Password reset requested by {user['name']} <{user['email']}>"}]

    # group change
    if event_kind == "group":
        return [{**common_fields, "type": "group_change", "event_time": event_time,
                 "msg": f"User {other_user['user']} added to group {rnd.choice(groups)} by {user['user']}"}]

    # mail between two users, e-mails in free text
    if event_kind == "mail":
        mail_servers = []
        for server_name in population["servers"]:
            if "mail" in server_name or "smtp" in server_name:
                mail_servers.append(server_name)
        mail_server = rnd.choice(mail_servers)
        return [{**common_fields, "host": mail_server, "type": "mail", "event_time": event_time,
                 "msg": f"Mail from {user['email']} to {other_user['email']} delivered by {mail_server}"}]

    # ping, only IPs and a host, no user
    if event_kind == "ping":
        return [{"src_ip": user["ip"], "host": server, "type": "ping", "event_time": event_time,
                 "msg": f"Ping from {user['ip']} to {server}: 4 packets transmitted, 4 received"}]

    # Support ticket
    return [{"host": user["host"], "type": "ticket", "event_time": event_time,
             "msg": f"Support ticket from {user['name']} ({user['email']}): "
                    f"cannot reach {server} from {user['host']}"}]


def create_attack_events(rnd, population, cfg, dataset_duration):
    """Creates attack events at random times and the ground truth for scoring the detector"""
    attack_events = []
    truth = []
    attacker_index = 0  # index of the next attacker IP, every attack has its own

    # attack type is for instance brute_force, attack is its config {count: 5, attempts: 30, spacing_seconds: 1.0}
    for attack_type, attack in cfg["attacks"].items():
        # attack["count"] is the number of attacks of this type, for instance 5 brute force attacks
        for _pass in range(attack["count"]):
            attacker_ip = population["attackers"][attacker_index]
            attacker_index += 1
            server = rnd.choice(population["servers"])

            # random start time, at least 120 seconds before the end so the attack fits in the dataset
            start_time = STARTING_TIME + rnd.uniform(0, dataset_duration - 120)
            events = []

            # brute force, many failed logins for one user
            if attack_type == "brute_force":
                # get a random user and their username
                username = rnd.choice(population["users"])["user"]

                for index in range(attack["attempts"]):
                    port = rnd.randint(1024, 65535)
                    events.append({"user": username, "src_ip": attacker_ip, "host": server, "type": "auth_fail",
                                   "event_time": start_time + index * attack["spacing_seconds"],
                                   "msg": f"Failed password for {username} from {attacker_ip} port {port} ssh2"})
                target = username

            # password spray, one failed login for each of many users
            elif attack_type == "password_spray":

                # attack["users"] is the number of victims for this attack_type
                victims = rnd.sample(population["users"], attack["users"])
                for index, victim in enumerate(victims):
                    port = rnd.randint(1024, 65535)
                    events.append({"user": victim["user"], "src_ip": attacker_ip, "host": server,
                                   "type": "auth_fail", "event_time": start_time + index * attack["spacing_seconds"],
                                   "msg": f"Failed password for {victim['user']} from {attacker_ip} port {port} ssh2"})
                target = server

            # port scan, connections to many ports of one server
            else:
                ports = rnd.sample(range(1, 10000), attack["ports"])
                for index, port in enumerate(ports):
                    events.append({"src_ip": attacker_ip, "host": server, "dst_port": port, "type": "conn",
                                   "event_time": start_time + index * attack["spacing_seconds"],
                                   "msg": f"Connection from {attacker_ip} to {server} port {port}"})
                target = server

            # Log all the events of the attacks
            truth.append({"type": attack_type, "attacker_ip": attacker_ip, "target": target, "events": events})
            attack_events += events

    return attack_events, truth


def write_events(events, path):
    # Separate write function to output to a file. thought about using just the > operator
    # but we need to write to 2 files and this also runs in docker compose run
    with open(path, "w") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    file_hash = hashlib.sha256(open(path, "rb").read()).hexdigest()
    print(f"{path}: {len(events)} events, sha256={file_hash}")


def generate(cfg, out_dir):
    """Creates the main dataset and truth.json"""
    rnd = random.Random(cfg["seed"])
    fake = Faker("en_US")
    fake.seed_instance(cfg["seed"])
    population = build_population(cfg, fake)

    # benign events, evenly spaced in time by simulated_events_per_second
    events = []
    for index in range(cfg["number_of_events"]):
        events += create_benign_events(rnd, population, cfg, STARTING_TIME + index / cfg["simulated_events_per_second"])

    # length of the dataset in seconds, attacks are within this
    # sim rate is events per second
    dataset_duration = cfg["number_of_events"] / cfg["simulated_events_per_second"]
    attack_events, truth_with_events = create_attack_events(rnd, population, cfg, dataset_duration)
    events += attack_events
    
    # sort by time, events with the same time keep their order
    events.sort(key=lambda event: event["event_time"])  

    # event ids in time order
    for index, event in enumerate(events):
        event["event_id"] = f"e{index:07d}"

    # ground truth with event ids of each attack, for the detector
    truth_with_ids = []
    for attack in truth_with_events:
        event_ids = []
        for event in attack["events"]:
            event_ids.append(event["event_id"])
        truth_with_ids.append({"type": attack["type"], "attacker_ip": attack["attacker_ip"],
                                  "target": attack["target"], "event_ids": event_ids})

    # all real identities, the leakage checker looks for them in the masked output
    canary = population["canary"]
    identities = {"user": [], "person": [], "email": []}
    for user in population["users"]:
        identities["user"].append(user["user"])
        identities["person"].append(user["name"])
        identities["email"].append(user["email"])

    identities["user"].append(canary["user"])
    identities["person"].append(canary["name"])
    identities["email"].append(canary["email"])
    identities["host"] = population["servers"] + population["workstations"] + [canary["host"]]
    identities["ip"] = list(population["workstation_ip"].values()) + population["attackers"] + [canary["ip"]]

    truth = {"attacks": truth_with_ids, "identities": identities, "canaries": canary}

    write_events(events, os.path.join(out_dir, "events.jsonl"))
    json.dump(truth, open(os.path.join(out_dir, "truth.json"), "w"), indent=1)


def generate_race(cfg, out_dir):
    # Race dataset, each user is repeated multiple times in a row
    # so they get sent to different partitions/instances in round-robin
    rnd = random.Random(cfg["seed"])
    race = cfg["race"]

    servers = []
    for index in range(20):
        servers.append(f"service-race-{index:02d}")

    events = []
    for index in range(race["entities"]):
        username = f"race.user{index:05d}"
        ip = f"10.200.{index // 250}.{index % 250 + 1}"
        server = rnd.choice(servers)
        
        for _pass in range(race["copies"]):
            port = rnd.randint(1024, 65535)
            events.append({"user": username, "src_ip": ip, "host": server, "type": "auth_success",
                           "event_time": STARTING_TIME + len(events) / cfg["simulated_events_per_second"],
                           "msg": f"Accepted password for {username} from {ip} port {port} ssh2"})

    for index, event in enumerate(events):
        event["event_id"] = f"r{index:07d}"

    write_events(events, os.path.join(out_dir, "race.jsonl"))


def stream_to_kafka(file="data/events.jsonl", rate=0, limit=0, partitioning="roundrobin"):
    # Function to transfer the .jsonl files to Kafka with particular rate and partitioning strategy
    topic = "raw-logs"
    producer = Producer({"bootstrap.servers": os.environ.get("KAFKA", "kafka:9092")})
    partitions_count = len(producer.list_topics(topic, timeout=10).topics[topic].partitions)

    events = []
    for line in open(file):
        events.append(json.loads(line))

    # Get only the first events to limit count
    if limit:
        events = events[:limit]

    start_time = time.time()
    for index, event in enumerate(events):
        # waiting to keep the rate constant
        if rate:
            delay = start_time + index / rate - time.time()

            # Sleep to maintain the wanted rate
            if delay > 0:
                time.sleep(delay)

        # send time, used for latency calculation
        event["ts"] = time.time()

        # PARTITIONING strategies:
        # entity, events of one user always go to the same partition
        # roundrobin, events go evenly to all partitions
        if partitioning == "entity":
            target = {"key": event.get("user", event.get("src_ip", "")).encode()}
        else:
            target = {"partition": index % partitions_count}

        while True:
            try:
                producer.produce(topic, json.dumps(event).encode(), **target)
                break
            except BufferError:
                # producer queue is full, waiting and trying again
                producer.poll(0.05)

        producer.poll(0)

    # Wait for all the messages to be delivered before continuing
    producer.flush()
    duration = time.time() - start_time
    print(f"sent {len(events)} events in {duration:.1f}s ({len(events) / duration:.0f}/s)")
    return len(events)


def main():
    # Command line arguments handling
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["generate", "generate-race", "stream"])
    parser.add_argument("--rate", type=float, default=0, help="stream: events/s, 0 = as fast as possible")
    args = parser.parse_args()

    # Load config from the same directory
    cfg = yaml.safe_load(open("generator/config.yaml"))

    # Create the output dir
    os.makedirs("data", exist_ok=True)

    # Run the appropriate part of this script
    if args.command == "generate":
        generate(cfg, "data")
    elif args.command == "generate-race":
        generate_race(cfg, "data")
    else:
        stream_to_kafka(rate=args.rate)


if __name__ == "__main__":
    main()
