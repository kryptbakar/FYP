"""The API creates LangGraph's checkpoint tables (services/api/app/checkpoint_ddl.py) because
the orchestrator's least-privilege role cannot. That copy must stay identical to the
installed library's migrations, or a version bump would silently break resume-after-crash."""
import importlib.util
from pathlib import Path

from langgraph.checkpoint.postgres.base import BasePostgresSaver

VYREX = Path(__file__).resolve().parents[3]
DDL = VYREX / "services/api/app/checkpoint_ddl.py"


def _vendored():
    spec = importlib.util.spec_from_file_location("checkpoint_ddl", DDL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_apis_copy_matches_the_installed_library_exactly():
    assert _vendored().MIGRATIONS == list(BasePostgresSaver.MIGRATIONS)


def test_the_copy_names_the_pinned_version():
    req = (VYREX / "services/investigation-orchestrator/requirements.txt").read_text()
    assert f"langgraph-checkpoint-postgres=={_vendored().VERSION}" in req
