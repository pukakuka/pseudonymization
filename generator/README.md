# Log Generator

The generator creates synthetic authentication and system logs. The logs are meant to represent an organisation with 500 users, 160 workstations and 40 servers, these variables can be changed in config.yaml, as well as the fixed seed setting. The names of the users and the IPs of the attackers are generated with the Python library Faker, so the logs look trustworthy, but do not contain any real personal data.

## Generator usage

```bash
docker compose run --rm tools python -m generator.generator generate
docker compose run --rm tools python -m generator.generator generate-race
docker compose run --rm tools python -m generator.generator stream --rate 500
```

| Command | Result |
| --- | --- |
| `generate` | main dataset `data/events.jsonl` and the ground truth `data/truth.json` for checks |
| `generate-race` | dataset for the consistency experiment, `data/race.jsonl` |
| `stream` | sends the main dataset to the Kafka topic `raw-logs`, without `--rate` as fast as possible |

Both `generate` commands also print the SHA-256 hash of the dataset. The values below were used for testing purposes and all the report's results.

| Dataset | Events | SHA-256 starts with |
| --- | --- | --- |
| `events.jsonl` | 51 278 | `a2d640bba9a0e45c` |
| `race.jsonl` | 12 000 | `ef016d6d8b81d144` |

## Available configuration

| `config.yaml` value | Meaning |
| --- | --- |
| `seed` | random choices' seed |
| `users`, `workstations`, `servers` | number of unique entities |
| `number_of_events` | number of regular activities |
| `simulated_events_per_second` | spacing of `event_time`, this has nothing to do with the streaming rate to Kafka |
| `canary_rate` | probability of a canary identity |
| `benign_fail_rate` | probability that a login fails once before success |
| `attacks` | number, size and speed of the attacks |
| `canary` | canary identity |
| `race` | number of users in the race dataset and copies of each event |

## How does an event look like?

```json
{"user": "daniel.tran", "src_ip": "10.10.0.139", "host": "service-local-35", "type": "password_reset",
 "event_time": 1769126400.045, "msg": "Password reset requested by Daniel Tran <daniel.tran@example.org>",
 "event_id": "e0000009"}
```

The table below shows which personal data each event type contains. When an event is sent, `stream` adds the send time `ts`, which is later used to measure latency.

| Event type | Structured fields | Free text `msg` |
| --- | --- | --- |
| `auth_success`, `auth_fail` | user, IP, host | user, IP |
| `logout` | user, IP, host | user |
| `conn`, `ping` | IP, host | IP, host |
| `password_reset` | user, IP, host | name, e-mail |
| `group_change` | user, IP, host | 2 users |
| `mail` | user, IP, host | 2 e-mails, host |
| `ticket` | host | name, e-mail, 2 hosts |

## Simulated attacks and ground truth from the generator

The main dataset contains 5 attacks of each type, each from its own IP.

| Attack type | Events of one attack |
| --- | --- |
| brute force | 30 failed logins of one user, 1 s apart |
| password spray | one failed login for each of 40 users, 1.5 s apart |
| port scan | connections to 60 ports of one server, 0.3 s apart |

The file `truth.json` contains all the event IDs of every attack for the detector, but other than that, it also has the all real identities and canary values for the leakage checker or any other experiments.
