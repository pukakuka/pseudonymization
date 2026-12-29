"""For tables and plots, generates them from the raw results in results/raw.

    Run it in the tools container AFTER run_experiments, docker compose run --rm tools python -m experiments.analyze
    results/tables.md       tables
    results/plots/*.png     overhead plot
"""
import glob
import json
import os
import re
import statistics

import matplotlib.pyplot as plt

from bench.consistency import check_consistency
from detector.detector import Detector, evaluate_alerts
from leakage.leakage import FIELDS, check_leakage, extract_candidates
from masker.text import FIELDS as ENTITY_FIELDS, Ner, apply_spans, rule_spans

RAW_RESULTS_DIR = "results/raw"
OUTPUT_DIR = "results"


def calculate_mean_and_std(values):
    # one run has no spread
    std = 0.0
    if len(values) > 1:
        std = statistics.stdev(values)
    return statistics.fmean(values), std


def format_mean_and_std(values, digits=0):
    # Formats a table cell as mean +/- std over the repetitions
    mean, std = calculate_mean_and_std(values)
    if len(values) < 2:
        return f"{mean:.{digits}f}"
    return f"{mean:.{digits}f} +/- {std:.{digits}f}"


def format_identities(leakage):
    # Formats a table cell with the number of distinct identities of each type
    identity_counts = []
    for entity_type, count in sorted(leakage["distinct_identities"].items()):
        identity_counts.append(f"{entity_type}: {count}")
    return ", ".join(identity_counts) or "0"


def format_canaries(leakage):
    # Formats a table cell with the canaries that leaked
    return ", ".join(leakage["canaries"]) or "0"


def format_table(title, header, rows, note=""):
    # Returns the lines of one Markdown table with its title, and a note below if there is one
    lines = [f"## {title}", "", "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    if note:
        lines += ["", note]
    return lines + [""]


def find_repetition_dirs(*path_parts):
    # Returns the repetition directories of one configuration
    return sorted(glob.glob(os.path.join(RAW_RESULTS_DIR, *path_parts, "rep*")))


def load_summaries(rep_dirs, run_type):
    # Loads summary.json of one run type, for instance throughput, from every repetition
    summaries = []
    for rep_dir in rep_dirs:
        summaries.append(json.load(open(f"{rep_dir}/{run_type}/summary.json")))
    return summaries


def load_events(path):
    # Loads the events from a .jsonl file
    events = []
    for line in open(path):
        events.append(json.loads(line))
    return events


def run_detector(events, truth):
    # Runs the detector on the events and compares its alerts with the real attacks
    detector = Detector()
    alerts = []
    for event in events:
        alerts += detector.process(event)
    return evaluate_alerts(alerts, truth)


def get_values(items, *keys):
    # Returns the value under the keys from every item, for instance get_values(results, "user", "inconsistent")
    picked = []
    for value in items:
        for key in keys:
            value = value[key]
        picked.append(value)
    return picked


def build_unprotected_utility_rows(truth):
    # Builds the rows of table 4 for Strategy B without race protection
    rows = []
    for config in ("B-unprotected-p2", "B-unprotected-p4"):
        # the real output and the worst case, where every instance has its own pseudonyms
        real_results = []
        worst_results = []
        for rep_dir in find_repetition_dirs("utility", config):
            events = load_events(f"{rep_dir}/masked.jsonl")
            real_results.append(run_detector(events, truth))

            for event in events:
                for field in ENTITY_FIELDS:
                    if event.get(field):
                        event[field] += event["_instance"]
            worst_results.append(run_detector(events, truth))

        for name, results in ((config, real_results), (f"{config} worst case", worst_results)):
            if results:
                rows.append([name, format_mean_and_std(get_values(results, "detection_rate"), 2),
                             f"{format_mean_and_std(get_values(results, 'detected'), 1)} / {results[0]['attacks']}",
                             format_mean_and_std(get_values(results, "false_alarms"), 1)])
    return rows


def plot_overhead(measurements):
    # Creates the overhead plot, throughput on the left, latency on the right
    config_names = list(measurements)
    figure, axes = plt.subplots(1, 2, figsize=(11, 4))

    # p50 and p99 bars are next to each other for every config
    for axis, key, offset, width, color in ((axes[0], "throughput", 0, 0.8, "#4C78A8"),
                                            (axes[1], "p50", -0.2, 0.4, "#4C78A8"),
                                            (axes[1], "p99", 0.2, 0.4, "#F58518")):
        for index, config in enumerate(config_names):
            mean, std = calculate_mean_and_std(measurements[config][key])
            # only the first bar has a label, so the legend shows it once
            label = key if index == 0 else None
            axis.bar(index + offset, mean, width=width, yerr=std, capsize=3, color=color, label=label)

    axes[0].set(title="Throughput (2 instances)", ylabel="events / s")
    axes[1].set(title="End-to-end latency at fixed rate", ylabel="ms", yscale="log")
    axes[1].legend()
    for axis in axes:
        axis.set_xticks(range(len(config_names)), config_names)
    figure.tight_layout()
    figure.savefig(f"{OUTPUT_DIR}/plots/overhead.png", dpi=150)


def build_overhead_leakage_and_utility_tables(truth):
    # Builds tables 1, 3 and 4 and the overhead plot
    # leakage and utility are computed on the output of the throughput runs
    masking_modes = {"none": "no masking", "A": "rules only", "A+NER": "rules + NER",
                     "B": "rules only", "B+NER": "rules + NER"}

    measurements = {}
    overhead_rows = []
    leakage_rows = []
    utility_rows = []
    max_runs = 0

    for config, masking_mode in masking_modes.items():
        rep_dirs = find_repetition_dirs("overhead", config)
        if not rep_dirs:
            continue
        max_runs = max(max_runs, len(rep_dirs))

        latency_summaries = load_summaries(rep_dirs, "latency")
        throughput = get_values(load_summaries(rep_dirs, "throughput"), "throughput")
        p50 = get_values(latency_summaries, "lat_p50_ms")
        p99 = get_values(latency_summaries, "lat_p99_ms")
        measurements[config] = {"throughput": throughput, "p50": p50, "p99": p99}
        overhead_rows.append([config, format_mean_and_std(throughput), format_mean_and_std(p50, 1),
                              format_mean_and_std(p99, 1)])

        leakage_results = []
        utility_results = []
        for rep_dir in rep_dirs:
            events = load_events(f"{rep_dir}/throughput/masked.jsonl")
            leakage_results.append(check_leakage(events, truth))
            utility_results.append(run_detector(events, truth))

        for field in FIELDS:
            leakage_rows.append([f"{config} ({masking_mode})", field,
                                 format_mean_and_std(get_values(leakage_results, field, "events_leaking")),
                                 format_identities(leakage_results[0][field]),
                                 format_canaries(leakage_results[0][field])])

        utility_rows.append([config, format_mean_and_std(get_values(utility_results, "detection_rate"), 2),
                             f"{utility_results[0]['detected']} / {utility_results[0]['attacks']}",
                             format_mean_and_std(get_values(utility_results, "false_alarms"), 1)])

    if not measurements:
        return [], []

    plot_overhead(measurements)
    unprotected_rows = build_unprotected_utility_rows(truth)

    overhead_lines = format_table(
        f"1. Overhead (2 instances, mean +/- std over {max_runs} runs)",
        ["Config", "Throughput [events/s]", "Latency p50 [ms]", "Latency p99 [ms]"], overhead_rows,
        "Throughput: full dataset sent at max rate. Latency: 10 000 events sent at 500 events/s.")
    leakage_lines = format_table(
        "3. Leakage (events with a known identity in the field; distinct identities by type; canaries)",
        ["Config", "Field", "Leaking events", "Distinct identities", "Canaries"], leakage_rows)
    utility_lines = format_table(
        "4. Utility (detector on pipeline output; `none` = unmasked input)",
        ["Config", "Detection rate", "Detected / attacks", "False alarms"], utility_rows + unprotected_rows)

    # consistency is table 2, so it goes between these two parts
    return overhead_lines, leakage_lines + utility_lines


def build_consistency_table():
    # Builds table 2 from the runs on the race dataset
    rows = []

    for strategy_dir in sorted(glob.glob(f"{RAW_RESULTS_DIR}/consistency/*")):
        strategy = os.path.basename(strategy_dir)
        for scenario in ("p2", "p4", "restart", "rescale"):
            rep_dirs = find_repetition_dirs("consistency", strategy, scenario)
            if not rep_dirs:
                continue

            check_results = []
            for rep_dir in rep_dirs:
                check_results.append(check_consistency("data/race.jsonl", f"{rep_dir}/masked.jsonl"))

            # all entities and the mean of the inconsistent ones, for each type
            entities = 0
            means_by_type = []
            for entity_type in ("user", "ip", "host"):
                entities += check_results[0][entity_type]["entities"]
                mean = statistics.fmean(get_values(check_results, entity_type, "inconsistent"))
                means_by_type.append(f"{mean:.1f}")

            inconsistent = get_values(check_results, "inconsistent_total")
            duplicates = statistics.fmean(get_values(check_results, "duplicates"))
            inconsistent_text = f"{statistics.fmean(inconsistent):.1f} ({min(inconsistent)}-{max(inconsistent)})"
            rows.append([strategy, scenario, f"{inconsistent_text} of {entities}",
                         " / ".join(means_by_type), f"{duplicates:.0f}"])

    if not rows:
        return []

    return format_table(
        "2. Consistency (entities with more than one pseudonym; race dataset, NER off)",
        ["Strategy", "Scenario", "Inconsistent entities (mean, min-max)", "user / ip / host", "Duplicate deliveries"],
        rows, "Scenarios: p2/p4 = 2/4 instances; restart = 2 instances, masker-2 killed and restarted "
        "mid-run; rescale = 2 instances, masker-3 added mid-run. `+keyed` = input partitioned by user.")


def count_wrong_persons(masked_events, raw_messages, person_names):
    # Counts the events where NER masked something else as a person, for instance a username
    wrong_events = 0
    for event in masked_events:
        masked_persons = len(re.findall(r"person_[0-9a-f]{16}", event["msg"]))
        real_persons = len(extract_candidates(raw_messages[event["event_id"]]) & person_names)
        if masked_persons > real_persons:
            wrong_events += 1
    return wrong_events


def build_ner_models_table(truth):
    # Builds table 5 from the runs with different NER models
    rows = []

    raw_messages = {}
    for event in load_events("data/events.jsonl"):
        raw_messages[event["event_id"]] = event["msg"]
    person_names = set(truth["identities"]["person"])

    for model_name in ("en_core_web_sm", "en_core_web_md", "en_core_web_lg"):
        rep_dirs = find_repetition_dirs("ner-models", model_name)
        if not rep_dirs:
            continue

        throughput_summaries = load_summaries(rep_dirs, "throughput")
        latency_summaries = load_summaries(rep_dirs, "latency")
        leakage_results = []
        wrong_persons = []
        for rep_dir in rep_dirs:
            events = load_events(f"{rep_dir}/throughput/masked.jsonl")
            leakage_results.append(check_leakage(events, truth)["msg"])
            wrong_persons.append(count_wrong_persons(events, raw_messages, person_names))

        rows.append([model_name,
                     format_mean_and_std(get_values(throughput_summaries, "throughput")),
                     format_mean_and_std(get_values(latency_summaries, "lat_p50_ms"), 1),
                     format_mean_and_std(get_values(latency_summaries, "lat_p99_ms"), 1),
                     format_mean_and_std(get_values(leakage_results, "events_leaking")),
                     format_identities(leakage_results[0]), format_canaries(leakage_results[0]),
                     format_mean_and_std(wrong_persons)])

    if not rows:
        return []

    return format_table(
        "5. NER models (Strategy A, 2 instances, leakage in msg)",
        ["Model", "Throughput [events/s]", "Latency p50 [ms]", "Latency p99 [ms]", "Leaking events",
         "Distinct identities", "Canaries", "Events with a wrong person"], rows)


def build_rules_and_ner_table(truth):
    # Builds table 6, masks msg of the whole dataset with the masker code but without Kafka
    # NER only is not a masker setting, so it cannot be measured in the pipeline
    events = load_events("data/events.jsonl")

    identities = set()
    for values in truth["identities"].values():
        identities.update(values)

    # the same model and batch size as the masker defaults
    ner = Ner("en_core_web_lg")
    ner_spans = []
    for start in range(0, len(events), 64):
        ner_spans += ner.spans([event["msg"] for event in events[start:start + 64]])

    rows = []
    for mode, use_rules, use_ner in (("rules only", True, False), ("NER only", False, True),
                                     ("rules + NER", True, True)):
        masked_events = []
        # real identity -> everything it was masked as, more than one item means more pseudonyms
        masked_as = {}

        def pseudonymizer(entity_type, value):
            # the pseudonym depends on the type and on the exact masked value
            for identity in extract_candidates(value) & identities:
                masked_as.setdefault(identity, set()).add((entity_type, value))
            return f"<{entity_type}>"

        for event, event_ner_spans in zip(events, ner_spans):
            spans = []
            if use_rules:
                spans += rule_spans(event["msg"], event)
            if use_ner:
                spans += event_ner_spans

            # structured fields are masked too, so their pseudonyms are compared with the ones in msg
            for field, entity_type in ENTITY_FIELDS.items():
                if event.get(field):
                    pseudonymizer(entity_type, event[field])
            masked_events.append({"msg": apply_spans(event["msg"], spans, pseudonymizer)})

        inconsistent_count = 0
        for variants in masked_as.values():
            if len(variants) > 1:
                inconsistent_count += 1

        leakage = check_leakage(masked_events, truth)["msg"]
        rows.append([mode, str(leakage["events_leaking"]), format_identities(leakage), format_canaries(leakage),
                     f"{inconsistent_count} of {len(identities)}"])

    return format_table(
        "6. Rules and NER (msg of the whole dataset, masked without Kafka)",
        ["Masking", "Leaking events", "Distinct identities", "Canaries", "Entities with more pseudonyms"], rows)


def main():
    os.makedirs(f"{OUTPUT_DIR}/plots", exist_ok=True)
    truth = json.load(open("data/truth.json"))

    overhead_lines, leakage_and_utility_lines = build_overhead_leakage_and_utility_tables(truth)

    all_lines = (["# Experiment results", ""] + overhead_lines + build_consistency_table() + leakage_and_utility_lines
                 + build_ner_models_table(truth) + build_rules_and_ner_table(truth))
    open(f"{OUTPUT_DIR}/tables.md", "w").write("\n".join(all_lines) + "\n")
    print(open(f"{OUTPUT_DIR}/tables.md").read())


if __name__ == "__main__":
    main()
