"""Settings. Read from the environment, or from a .env file in the project folder. No secret is ever written in code."""
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def setting(name, default=""):
    if os.getenv(name):
        return os.environ[name]
    for folder in (pathlib.Path.cwd(), ROOT):
        env = folder / ".env"
        if env.is_file():
            for line in env.read_text(encoding="utf-8-sig").splitlines():
                key, _, value = line.partition("=")
                if key.strip() == name and value.strip():
                    return value.strip().strip('"')
    return default


def data_path(name):
    path = pathlib.Path(setting("DATA_DIR", str(DATA))) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
