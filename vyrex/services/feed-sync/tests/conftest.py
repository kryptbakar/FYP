"""Put services/feed-sync on sys.path so tests import its modules directly."""
import pathlib
import sys

HERE = str(pathlib.Path(__file__).resolve().parents[1])
sys.path.insert(0, HERE)
# The PyPI package `distro` has the name of our distro.py, and a pytest plugin (langsmith) loads it first.
if not str(getattr(sys.modules.get("distro"), "__file__", HERE)).startswith(HERE):
    del sys.modules["distro"]
