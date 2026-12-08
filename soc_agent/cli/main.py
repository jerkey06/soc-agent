"""Punto de entrada `soc`. Los demás comandos llegan con H1-14."""

from typing import Annotated

import typer
from rich.console import Console

from soc_agent.app import verify as verify_app

app = typer.Typer(no_args_is_help=True, add_completion=False)
console = Console()


@app.callback()
def main() -> None:
    """SOC Agent: asistente de investigación para analistas SOC L1."""


@app.command()
def verify(
    case_id: Annotated[str, typer.Argument(help="ID del caso, p. ej. INC-00142")],
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Verifica la cadena del ledger y los hashes de los originales del caso."""
    try:
        report = verify_app.verify(case_id)
    except (LookupError, RuntimeError) as e:
        console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(2) from None

    if json:
        typer.echo(report.model_dump_json(indent=2))
    elif report.ok:
        console.print(
            f"[green]✓[/green] {case_id}: íntegro "
            f"({report.ledger_entries} entradas del ledger, {report.artifacts} artefactos)"
        )
    else:
        console.print(f"[red]✗[/red] {case_id}: {len(report.problems)} problema(s)")
        for p in report.problems:
            console.print(f"  - {p}", markup=False)
    raise typer.Exit(0 if report.ok else 1)
