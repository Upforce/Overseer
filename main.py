#!/usr/bin/env python3
"""
OverSeer CLI.

    python main.py --train-only [--warmup N]     Train the ensemble and exit.
    python main.py --simulate [--dry-run]         Run the full pipeline against
                                                   synthetic traffic — no live
                                                   capture, no root required.
    python main.py --serve                        Start the FastAPI gateway.
    sudo python main.py                            Live capture via the sensor
                                                   (requires root / CAP_NET_RAW).
"""
from __future__ import annotations

import argparse
import os
import random
import sys
import time

from overseer.config import get_settings


def cmd_train_only(args: argparse.Namespace) -> None:
    from overseer.ml import EnsembleModel

    settings = get_settings()
    print(f"[*] Training ensemble (warmup={args.warmup or 'full dataset'})...")
    model = EnsembleModel.train(n=args.warmup or 80_000)
    path = model.save(settings.model_path)
    print(f"[OK] Saved model bundle -> {path}")


def cmd_simulate(args: argparse.Namespace) -> None:
    from overseer.features import DEMO_SCENARIOS
    from overseer.ml import EnsembleModel
    from overseer.pipeline import Pipeline

    settings = get_settings()

    if not settings.model_path.exists():
        print("[*] No trained model found — training one now (one-time warmup)...")
        model = EnsembleModel.train(n=args.warmup or 20_000)
        model.save(settings.model_path)
    else:
        model = EnsembleModel.load(settings.model_path)

    pipeline = Pipeline(model, settings)

    hosts = [f"{settings.sensor_subnet}{n}" for n in (10, 20, 30, 40, 50)]
    scenarios = list(DEMO_SCENARIOS.keys())
    weights = [6 if s == "normal" else 1 for s in scenarios]  # mostly benign, like real traffic

    print(f"[*] Simulating traffic (dry_run={settings.dry_run}) — Ctrl+C to stop\n")
    n = 0
    try:
        while args.iterations is None or n < args.iterations:
            scenario = random.choices(scenarios, weights=weights, k=1)[0]
            src, dst = random.choice(hosts), settings.sensor_target
            result = pipeline.score(DEMO_SCENARIOS[scenario], src=src, dst=dst)
            tag = "THREAT" if result.prediction.is_threat else "benign"
            print(f"  [{n:04d}] {tag:6s} {result.prediction.attack_family:22s} "
                  f"risk={result.risk.score:.3f} ({result.risk.level:8s})  {src} -> {dst}")
            n += 1
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass

    s = pipeline.stats
    print(f"\n[*] Simulation summary: total={s['total_predictions']}  "
          f"threats={s['threats_detected']}  benign={s['benign_count']}  "
          f"drift_events={s['drift_events']}  retrains_triggered={s['retrains_triggered']}")


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from overseer.api.server import create_app

    settings = get_settings()
    if not settings.model_path.exists():
        print(f"[!] No trained model at {settings.model_path}. Run: python main.py --train-only")
        sys.exit(1)

    app = create_app()
    print(f"\n{'='*48}\n  OVERSEER Detection Engine — ONLINE\n"
          f"  http://{settings.api_host}:{settings.api_port}\n"
          f"  Docs: http://localhost:{settings.api_port}/docs\n{'='*48}\n")
    uvicorn.run(app, host=settings.api_host, port=settings.api_port)


def cmd_live(args: argparse.Namespace) -> None:
    from overseer.sensors import LiveSensor

    LiveSensor().run()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OverSeer — adaptive AI cybersecurity platform")
    p.add_argument("--simulate", action="store_true", help="Run the pipeline against synthetic traffic")
    p.add_argument("--serve", action="store_true", help="Start the FastAPI detection gateway")
    p.add_argument("--train-only", action="store_true", help="Train the ensemble and exit")
    p.add_argument("--warmup", type=int, default=None, help="Rows of training data to sample (faster iteration)")
    p.add_argument("--dry-run", action="store_true", help="Log SOAR actions without executing them")
    p.add_argument("--iterations", type=int, default=None,
                    help="Stop --simulate after N flows (default: run until Ctrl+C)")
    p.add_argument("--interval", type=float, default=0.5, help="Seconds between simulated flows")
    return p


def main() -> None:
    args = build_parser().parse_args()
    if args.dry_run:
        os.environ["OVERSEER_DRY_RUN"] = "true"

    if args.train_only:
        cmd_train_only(args)
    elif args.simulate:
        cmd_simulate(args)
    elif args.serve:
        cmd_serve(args)
    else:
        cmd_live(args)


if __name__ == "__main__":
    main()
