"""Ejecuta las evaluaciones de VIGIL desde el repositorio."""

import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from sqlalchemy.exc import SQLAlchemyError

from evals.harness import Scenario, run_trial
from vigil_investigate.app.workspace import Workspace, required_env
from vigil_investigate.llm import provider_from_env


def main() -> int:
    parser = argparse.ArgumentParser(description="Evalúa investigaciones con datos sintéticos.")
    parser.add_argument("--directory", type=Path, default=Path(__file__).parent)
    parser.add_argument("--scenario", help="Nombre de una carpeta de escenario")
    parser.add_argument("--repeat", type=int, choices=range(1, 21), default=3, metavar="1..20")
    parser.add_argument("--live", action="store_true", help="Usa el proveedor LLM configurado")
    parser.add_argument("--model", help="Modelo del proveedor para esta evaluación")
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=96,
        help="Límite de salida por llamada en modo --live (96 por defecto)",
    )
    args = parser.parse_args()
    if args.model and not args.live:
        parser.error("--model requiere --live")
    if args.max_output_tokens < 1:
        parser.error("--max-output-tokens debe ser positivo")
    try:
        scenarios = [
            Scenario.load(path)
            for path in sorted(args.directory.iterdir())
            if path.is_dir()
            and (path / "expected.yaml").is_file()
            and (args.scenario is None or path.name == args.scenario)
        ]
        if not scenarios:
            raise ValueError("No se encontraron escenarios")
        database_url = required_env("VIGIL_DATABASE_URL")
        provider = (
            provider_from_env(args.model, max_tokens=args.max_output_tokens, temperature=0)
            if args.live
            else None
        )
    except (ValueError, RuntimeError, OSError, yaml.YAMLError) as exc:
        print(f"Error de configuración. {exc}", file=sys.stderr)
        return 2

    results = []
    with TemporaryDirectory(prefix="soc-evals-") as folder:
        try:
            workspace = Workspace(database_url, Path(folder))
        except SQLAlchemyError:
            print("Error de configuración de la base de datos.", file=sys.stderr)
            return 2
        try:
            for scenario in scenarios:
                for repetition in range(1, args.repeat + 1):
                    try:
                        trial = run_trial(workspace, scenario, repetition, provider)
                        results.append(trial.model_dump(mode="json"))
                    except (ValueError, RuntimeError, OSError, SQLAlchemyError) as exc:
                        results.append(
                            {
                                "scenario": scenario.path.name,
                                "repetition": repetition,
                                "failures": ["run_error"],
                                "error": str(exc),
                            }
                        )
        finally:
            workspace.close()

    stable = {}
    for scenario in scenarios:
        rows = [row for row in results if row["scenario"] == scenario.path.name]
        stable[scenario.path.name] = (
            all("state" in row for row in rows)
            and len({(row["state"], row["classification"], row["escalation"]) for row in rows}) == 1
        )
    passed = sum(not row["failures"] for row in results)
    print(
        json.dumps(
            {"passed": passed, "total": len(results), "stable": stable, "runs": results},
            ensure_ascii=False,
            indent=2,
        )
    )
    return int(passed != len(results) or not all(stable.values()))


if __name__ == "__main__":
    raise SystemExit(main())
