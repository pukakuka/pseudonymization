#!/usr/bin/env python3
"""Runs the experiments against the whole docker compose system.

    overhead     stats of each strategy with and without NER, throughput and latency
    consistency  test same pseudonym === same value with several instances, restart and rescale
    ner-models   stats of Strategy A with a small, medium and large NER model
    utility      attack dataset through Strategy B without race protection, for the detector
    python3 experiments/run_experiments.py overhead|consistency|ner-models|utility|all [--reps 3]
    Results go to results/raw/<experiment>/<config>/rep<k>/, with summary.json and masked.jsonl.
"""
import argparse
import json
import os
import subprocess
import threading
import time

PROJECT_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MASKERS = ["masker-1", "masker-2", "masker-3", "masker-4"]


def run_docker_compose(*args, env=None, capture=False):
    # Runs a docker compose command with extra environment variables, exits on failure
    full_env = dict(os.environ)
    if env:
        full_env.update(env)

    completed = subprocess.run(["docker", "compose", "--profile", "scale", *args], cwd=PROJECT_ROOT_DIR, text=True,
                               env=full_env, capture_output=capture)
    if completed.returncode:
        error_output = ""
        if capture:
            error_output = completed.stderr
        raise SystemExit(f"docker compose {' '.join(args)} failed:\n{error_output}")

    return completed.stdout


def prepare_clean_run():
    # Prepares a clean run, stops the maskers, skips all unread input and empties the Strategy B vault
    run_docker_compose("stop", "-t", "15", *MASKERS, capture=True)
    run_docker_compose("exec", "-T", "kafka", "/opt/kafka/bin/kafka-consumer-groups.sh",
                       "--bootstrap-server", "localhost:9092",
                       "--reset-offsets", "--to-latest", "--execute", "--group", "masker", "--topic", "raw-logs",
                       capture=True)
    run_docker_compose("exec", "-T", "redis", "redis-cli", "FLUSHALL", capture=True)


def start_maskers(masker_names, env):
    # Starts the maskers with the given settings and waits until each one has its partitions
    sidecars = []
    for masker_name in masker_names:
        sidecars.append(f"{masker_name}-dapr")

    # Dapr sidecars first, the maskers use their network
    run_docker_compose("up", "-d", *sidecars, capture=True)
    run_docker_compose("up", "-d", "--force-recreate", "--no-deps", *masker_names, env=env, capture=True)

    # masker prints ASSIGNED when it got its partitions and reads data
    for masker_name in masker_names:
        deadline = time.time() + 120
        while "ASSIGNED" not in run_docker_compose("logs", "--no-log-prefix", masker_name, capture=True):
            if time.time() > deadline:
                raise SystemExit(f"{masker_name} did not become ready:\n"
                                 + run_docker_compose("logs", masker_name, capture=True)[-2000:])
            time.sleep(1)

    # time for the consumer group to finish splitting the partitions
    time.sleep(3)


def run_benchmark(out_dir, file, rate=0, limit=0, partitioning="roundrobin"):
    # Runs one bench.load run in the tools container and prints its short result
    relative_out_dir = os.path.relpath(out_dir, PROJECT_ROOT_DIR)
    run_docker_compose("run", "--rm", "-q", "tools", "python", "-m", "bench.load", "--file", file, "--rate", str(rate),
                       "--limit", str(limit), "--partitioning", partitioning, "--out", relative_out_dir, capture=True)

    summary = json.load(open(os.path.join(out_dir, "summary.json")))
    print(f"    {relative_out_dir}: {summary['unique']}/{summary['sent']} events, {summary['throughput']:.0f} ev/s, "
          f"p50 {summary['lat_p50_ms']:.0f} ms, p99 {summary['lat_p99_ms']:.0f} ms", flush=True)


def run_overhead_experiment(reps):
    # Runs every strategy with and without NER

    # name, masker settings
    configs = [
        ("none", {"STRATEGY": "none", "NER": "off"}),
        ("A", {"STRATEGY": "A", "NER": "off"}),
        ("A+NER", {"STRATEGY": "A", "NER": "on"}),
        ("B", {"STRATEGY": "B", "NER": "off"}),
        ("B+NER", {"STRATEGY": "B", "NER": "on"}),
    ]
    run_throughput_and_latency("overhead", configs, reps)


def run_ner_models_experiment(reps):
    # Runs Strategy A with NER models of different sizes

    # name, masker settings
    configs = []
    for model_name in ("en_core_web_sm", "en_core_web_md", "en_core_web_lg"):
        configs.append((model_name, {"STRATEGY": "A", "NER": "on", "NER_MODEL": model_name}))
    run_throughput_and_latency("ner-models", configs, reps)


def run_throughput_and_latency(experiment, configs, reps):
    # Runs every config twice on 2 instances, throughput at max rate and latency at a fixed rate

    # events per second and number of events for the latency runs
    lat_rate = 500
    lat_events = 10000

    for name, env in configs:
        for repetition in range(1, reps + 1):
            print(f"[{experiment}] {name} rep {repetition}", flush=True)
            prepare_clean_run()
            start_maskers(MASKERS[:2], env)

            run_dir = os.path.join(PROJECT_ROOT_DIR, "results/raw", experiment, name, f"rep{repetition}")
            run_benchmark(os.path.join(run_dir, "throughput"), "data/events.jsonl")
            run_benchmark(os.path.join(run_dir, "latency"), "data/events.jsonl", rate=lat_rate, limit=lat_events)


def run_consistency_experiment(reps):
    # Runs every strategy in every scenario on the race dataset

    # name, masker settings, partitioning of the input
    strategies = [
        ("A", {"STRATEGY": "A"}, "roundrobin"),
        ("B-unprotected", {"STRATEGY": "B", "RACE_PROTECTION": "off"}, "roundrobin"),
        ("B-protected", {"STRATEGY": "B", "RACE_PROTECTION": "on"}, "roundrobin"),
        ("B-unprotected+keyed", {"STRATEGY": "B", "RACE_PROTECTION": "off"}, "entity"),
    ]
    # name, number of instances at start, action 5 seconds into the run
    scenarios = [
        ("p2", 2, None), ("p4", 4, None), ("restart", 2, "restart"), ("rescale", 2, "rescale")]
    # events per second for the consistency runs
    race_rate = 1000

    for strategy_name, env, partitioning in strategies:
        # NER does not change consistency, off makes the runs faster
        masker_env = dict(env)
        masker_env["NER"] = "off"

        for scenario, instance_count, action in scenarios:
            for repetition in range(1, reps + 1):
                print(f"[consistency] {strategy_name} {scenario} rep {repetition}", flush=True)
                prepare_clean_run()
                start_maskers(MASKERS[:instance_count], masker_env)

                out_dir = os.path.join(PROJECT_ROOT_DIR, "results/raw/consistency", strategy_name, scenario,
                                       f"rep{repetition}")
                # load runs in a thread, so the restart or rescale can happen during the run
                benchmark_arguments = (out_dir, "data/race.jsonl", race_rate, 0, partitioning)
                benchmark_thread = threading.Thread(target=run_benchmark, args=benchmark_arguments)
                benchmark_thread.start()

                # restart is a crash with kill, not a clean stop
                if action == "restart":
                    time.sleep(5)
                    run_docker_compose("kill", "masker-2", capture=True)
                    run_docker_compose("start", "masker-2", capture=True)
                elif action == "rescale":
                    time.sleep(5)
                    start_maskers(["masker-3"], masker_env)

                benchmark_thread.join()


def run_utility_experiment(reps):
    # Runs the dataset with attacks through Strategy B without race protection on 2 and 4 instances
    # the detector is evaluated on the output in analyze.py, the other strategies use the overhead runs
    env = {"STRATEGY": "B", "RACE_PROTECTION": "off", "NER": "off"}

    for instance_count in (2, 4):
        name = f"B-unprotected-p{instance_count}"
        for repetition in range(1, reps + 1):
            print(f"[utility] {name} rep {repetition}", flush=True)
            prepare_clean_run()
            start_maskers(MASKERS[:instance_count], env)
            run_benchmark(os.path.join(PROJECT_ROOT_DIR, "results/raw/utility", name, f"rep{repetition}"),
                          "data/events.jsonl")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("experiment", choices=["overhead", "consistency", "ner-models", "utility", "all"])
    parser.add_argument("--reps", type=int, default=3)
    args = parser.parse_args()

    # whole system up and the datasets generated if they are missing
    run_docker_compose("up", "-d", capture=True)
    if not os.path.exists(os.path.join(PROJECT_ROOT_DIR, "data/events.jsonl")):
        run_docker_compose("run", "--rm", "-q", "tools", "python", "-m", "generator.generator", "generate")

    if not os.path.exists(os.path.join(PROJECT_ROOT_DIR, "data/race.jsonl")):
        run_docker_compose("run", "--rm", "-q", "tools", "python", "-m", "generator.generator", "generate-race")

    if args.experiment in ("overhead", "all"):
        run_overhead_experiment(args.reps)

    if args.experiment in ("consistency", "all"):
        run_consistency_experiment(args.reps)

    if args.experiment in ("ner-models", "all"):
        run_ner_models_experiment(args.reps)

    if args.experiment in ("utility", "all"):
        run_utility_experiment(args.reps)

    # back to the default system with 2 maskers
    prepare_clean_run()
    start_maskers(MASKERS[:2], {})
    print("done, now run: docker compose run --rm tools python -m experiments.analyze")


if __name__ == "__main__":
    main()
