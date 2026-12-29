# Experiment results

## 1. Overhead (2 instances, mean +/- std over 3 runs)

| Config | Throughput [events/s] | Latency p50 [ms] | Latency p99 [ms] |
|---|---|---|---|
| none | 73703 +/- 21114 | 14.7 +/- 0.2 | 24.3 +/- 1.1 |
| A | 57034 +/- 1635 | 15.0 +/- 0.1 | 23.6 +/- 0.6 |
| A+NER | 3041 +/- 105 | 20.0 +/- 2.8 | 82.8 +/- 88.6 |
| B | 23039 +/- 3302 | 15.3 +/- 0.2 | 55.4 +/- 32.1 |
| B+NER | 2519 +/- 70 | 19.1 +/- 0.9 | 67.3 +/- 38.1 |

Throughput: full dataset sent at max rate. Latency: 10 000 events sent at 500 events/s.

## 2. Consistency (entities with more than one pseudonym; race dataset, NER off)

| Strategy | Scenario | Inconsistent entities (mean, min-max) | user / ip / host | Duplicate deliveries |
|---|---|---|---|---|
| A | p2 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| A | p4 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| A | restart | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| A | rescale | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-protected | p2 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-protected | p4 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-protected | restart | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-protected | rescale | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-unprotected | p2 | 1174.0 (911-1371) of 4020 | 498.3 / 665.3 / 10.3 | 0 |
| B-unprotected | p4 | 1424.3 (1317-1488) of 4020 | 588.7 / 824.0 / 11.7 | 0 |
| B-unprotected | restart | 1130.3 (821-1614) of 4020 | 516.0 / 604.3 / 10.0 | 0 |
| B-unprotected | rescale | 1471.3 (1392-1547) of 4020 | 627.0 / 835.3 / 9.0 | 0 |
| B-unprotected+keyed | p2 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-unprotected+keyed | p4 | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-unprotected+keyed | restart | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |
| B-unprotected+keyed | rescale | 0.0 (0-0) of 4020 | 0.0 / 0.0 / 0.0 | 0 |

Scenarios: p2/p4 = 2/4 instances; restart = 2 instances, masker-2 killed and restarted mid-run; rescale = 2 instances, masker-3 added mid-run. `+keyed` = input partitioned by user.

## 3. Leakage (events with a known identity in the field; distinct identities by type; canaries)

| Config | Field | Leaking events | Distinct identities | Canaries |
|---|---|---|---|---|
| none (no masking) | user | 37001 +/- 0 | user: 501 | user_canary_23 |
| none (no masking) | src_ip | 48241 +/- 0 | ip: 176 | 192.0.2.23 |
| none (no masking) | host | 51278 +/- 0 | host: 201 | canary-ws-23 |
| none (no masking) | msg | 51278 +/- 0 | email: 501, host: 201, ip: 176, person: 501, user: 501 | 192.0.2.23, Mark Canaryman, canary-ws-23, mark.canaryman@example.com, user_canary_23 |
| A (rules only) | user | 0 +/- 0 | 0 | 0 |
| A (rules only) | src_ip | 0 +/- 0 | 0 | 0 |
| A (rules only) | host | 0 +/- 0 | 0 | 0 |
| A (rules only) | msg | 10100 +/- 0 | email: 501, host: 40, person: 501, user: 488 | Mark Canaryman, mark.canaryman@example.com, user_canary_23 |
| A+NER (rules + NER) | user | 0 +/- 0 | 0 | 0 |
| A+NER (rules + NER) | src_ip | 0 +/- 0 | 0 | 0 |
| A+NER (rules + NER) | host | 0 +/- 0 | 0 | 0 |
| A+NER (rules + NER) | msg | 151 +/- 0 | person: 19 | 0 |
| B (rules only) | user | 0 +/- 0 | 0 | 0 |
| B (rules only) | src_ip | 0 +/- 0 | 0 | 0 |
| B (rules only) | host | 0 +/- 0 | 0 | 0 |
| B (rules only) | msg | 10100 +/- 0 | email: 501, host: 40, person: 501, user: 488 | Mark Canaryman, mark.canaryman@example.com, user_canary_23 |
| B+NER (rules + NER) | user | 0 +/- 0 | 0 | 0 |
| B+NER (rules + NER) | src_ip | 0 +/- 0 | 0 | 0 |
| B+NER (rules + NER) | host | 0 +/- 0 | 0 | 0 |
| B+NER (rules + NER) | msg | 151 +/- 0 | person: 19 | 0 |

## 4. Utility (detector on pipeline output; `none` = unmasked input)

| Config | Detection rate | Detected / attacks | False alarms |
|---|---|---|---|
| none | 1.00 +/- 0.00 | 15 / 15 | 0.0 +/- 0.0 |
| A | 1.00 +/- 0.00 | 15 / 15 | 0.0 +/- 0.0 |
| A+NER | 1.00 +/- 0.00 | 15 / 15 | 0.0 +/- 0.0 |
| B | 1.00 +/- 0.00 | 15 / 15 | 0.0 +/- 0.0 |
| B+NER | 1.00 +/- 0.00 | 15 / 15 | 0.0 +/- 0.0 |
| B-unprotected-p2 | 1.00 +/- 0.00 | 15.0 +/- 0.0 / 15 | 0.0 +/- 0.0 |
| B-unprotected-p2 worst case | 1.00 +/- 0.00 | 15.0 +/- 0.0 / 15 | 0.0 +/- 0.0 |
| B-unprotected-p4 | 1.00 +/- 0.00 | 15.0 +/- 0.0 / 15 | 0.0 +/- 0.0 |
| B-unprotected-p4 worst case | 0.93 +/- 0.00 | 14.0 +/- 0.0 / 15 | 0.0 +/- 0.0 |

## 5. NER models (Strategy A, 2 instances, leakage in msg)

| Model | Throughput [events/s] | Latency p50 [ms] | Latency p99 [ms] | Leaking events | Distinct identities | Canaries | Events with a wrong person |
|---|---|---|---|---|---|---|---|
| en_core_web_sm | 2247 +/- 518 | 20.5 +/- 2.2 | 47.7 +/- 18.3 | 547 +/- 0 | person: 52 | 0 | 3499 +/- 0 |
| en_core_web_md | 2610 +/- 183 | 19.7 +/- 1.2 | 39.8 +/- 9.2 | 275 +/- 0 | person: 37 | 0 | 16 +/- 0 |
| en_core_web_lg | 2633 +/- 86 | 21.1 +/- 2.7 | 59.7 +/- 5.7 | 151 +/- 0 | person: 19 | 0 | 24 +/- 0 |

## 6. Rules and NER (msg of the whole dataset, masked without Kafka)

| Masking | Leaking events | Distinct identities | Canaries | Entities with more pseudonyms |
|---|---|---|---|---|
| rules only | 10100 | email: 501, host: 40, person: 501, user: 488 | Mark Canaryman, mark.canaryman@example.com, user_canary_23 | 0 of 1880 |
| NER only | 151 | person: 19 | 0 | 133 of 1880 |
| rules + NER | 151 | person: 19 | 0 | 89 of 1880 |

