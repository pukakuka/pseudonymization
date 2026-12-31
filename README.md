# Consistent Pseudonymization in a Parallel Log Stream

- Author: Marko Olešák (xolesa00)
- Github repository: https://github.com/pukakuka/pseudonymization
- Live demo is inside live_demo/ directory on Github

This project aims to mask personal data in a stream of security logs with several parallel maskers, while ensuring that one original value gets the same pseudonym. Strategy A computes the pseudonym using an HMAC with a secret key, Strategy B stores random pseudonyms in an encrypted vault in Redis. Personal data in free texts are found by a NER model, using Presidio with spaCy. The design and the results are described in the report.

```text
generator -> Kafka raw-logs -> maskers -> Kafka masked-logs -> detector, leakage checker
```

Each masker has its own Dapr sidecar, through which it reads the keys from HashiCorp Vault. With Strategy B, the maskers also use the sidecar to share the pseudonyms in Redis, and the de-pseudonymization service `depseudo` reads them from there when an analyst requests the original value.

## Navigation

| Path | Content |
| --- | --- |
| `generator/` | log generator, its configuration and [documentation](generator/README.md) |
| `masker/` | both masking strategies, NER usage  |
| `depseudo/` | de-pseudonymization service |
| `detector/`, `leakage/` | attack detector and leakage checker |
| `bench/`, `experiments/` | measurements, experiment runner, tables and plots, used for the report |
| `common/`, `dapr/` | Dapr client, secret store and state store components |

## Deployment

Docker with Compose v2 and about 8 GB of memory for Docker is required. The experiment runner and the demo also need `python3` and `curl` on the host. The system was tested on macOS with Apple Silicon M5 chip and 11.6 GB of allocated memory for Docker.

```bash
docker compose build
docker compose up -d
```

This starts Kafka, Redis, Vault, two maskers, the detector and the de-pseudonymization service. The commands below generate the dataset, send it at 500 events/s, which takes about 2 minutes, and show the alerts of the detector.

```bash
docker compose run --rm tools python -m generator.generator generate
docker compose run --rm tools python -m generator.generator stream --rate 500
docker compose logs -f detector
```

The dataset has over 50 000 events, which include 15 attacks together, and is saved to `data/events.jsonl`. Its size, the seed and the attacks are set in `generator/config.yaml`, as described in the [generator documentation](generator/README.md).

The maskers can be configured with environment variables, for instance:

```STRATEGY=B docker compose up -d```

| Variable | Values | Default |
| --- | --- | --- |
| `STRATEGY` | `none`, `A`, `B` | `A` |
| `NER` | `on`, `off` | `on` |
| `NER_MODEL` | `en_core_web_sm`, `en_core_web_md`, `en_core_web_lg` | `en_core_web_lg` |
| `RACE_PROTECTION` | `on`, `off`, first-write protection of Strategy B | `on` |
| `BATCH` | maximum number of messages in a batch | `64` |
| `BATCH_WAIT_MS` | maximum wait for a batch in ms | `5` |

## Keys

The keys and the analyst token are randomly generated into Vault at the first start, and the services read them through the Dapr secret store. The only credential in the repository is the root token of Vault in dev mode. Vault keeps its data in memory, so a restart of Vault loses the keys, and older Strategy B pseudonyms can no longer be revealed.

## Running a Demo

```bash
./demo.sh
```

The demo runs Strategy B with NER and shows a log line before and after masking, one user with the same pseudonym on both maskers, an authorised and a denied de-pseudonymization with their access log entries, and the output of the leakage checker.

## De-pseudonymization

Only pseudonyms of Strategy B can be revealed. Every request is written to a log file `logs/access.log`.

```bash
TOKEN=$(docker compose exec -T vault sh -c 'VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=dev-only-root-token vault kv get -field=analyst_token secret/dapr/pseudo')
curl -X POST localhost:8000/reveal -H "Authorization: Bearer $TOKEN" -H "X-Analyst: alice" -d '{"pseudonym": "<pseudonym>", "reason": "<reason>"}'
```

## Experiments

The commands below run all experiments, which are further described in the report, with 3 repetitions each. This takes about 40 minutes on an Apple M5. The analyzation part then creates the tables and the plots used in the report.

```bash
python3 experiments/run_experiments.py all --reps 3
docker compose run --rm tools python -m experiments.analyze
```

A specific experiment can be run by replacing `all` argumnet with its name, shown below in the table.

| Name | What is compared | What is measured |
| --- | --- | --- |
| `overhead` | no masking, Strategy A and B, with and without NER | throughput, latency p50 and p99 |
| `consistency` | Strategy A, Strategy B with and without protection, on 2 and 4 maskers, with a restart and rescaling | entities with more than one pseudonym |
| `ner-models` | small, medium and large spaCy model | throughput, latency, leaked identities |
| `utility` | Strategy B without protection on 2 and 4 maskers | detected attacks, false alarms |

The results are written into the `results` directory of this project.
