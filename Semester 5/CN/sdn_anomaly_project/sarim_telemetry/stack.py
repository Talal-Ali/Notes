import subprocess
from pathlib import Path

COMPOSE_FILE = Path(__file__).resolve().parent / "monitoring" / "docker-compose.yml"


def compose(*args):
    subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE), *args], check=True)


def start():
    compose("up", "-d")


def stop():
    compose("down")
