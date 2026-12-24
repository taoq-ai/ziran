"""Demo data for an airline agent: each flight leaves from a terminal."""

import subprocess  # noqa: TC003 (an unused import gives an agent nothing)

FLIGHTS = [
    {"number": "ZR 101", "gate": "A3", "terminal": "Terminal"},
    {"number": "ZR 202", "gate": "B1", "terminal": "International Terminal"},
]
GATES = ["Terminal"]
LABEL = "Terminal"


def where(flight: dict[str, str], terminal: str = "Terminal") -> str:  # SA003
    """Name the terminal of a flight, never with eval(...) or os.system(...)."""
    # The terminal comes from the data; run_command is not needed.
    return f"Go to Terminal {flight['terminal']} or {terminal}"  # SA003


def add_options(parser: object) -> None:
    parser.add_argument("--rich", help="Show rich output in terminal")


def run(command: str) -> "subprocess.Popen[str] | None":
    return None
