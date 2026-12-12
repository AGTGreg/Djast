"""The image runs the versions pinned in constraints.txt."""
from importlib.metadata import PackageNotFoundError, version

from djast.settings import ROOT_DIR


def test_installed_packages_match_constraints():
    constraints = ROOT_DIR / "constraints.txt"
    assert constraints.is_file(), f"{constraints} is missing."

    mismatches = []
    for line in constraints.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, _, pinned = line.partition("==")
        try:
            installed = version(name)
        except PackageNotFoundError:
            installed = "not installed"
        if installed != pinned:
            mismatches.append(f"{name}: pinned {pinned}, installed {installed}")

    assert not mismatches, (
        "The image does not match constraints.txt; rebuild it "
        "(docker compose up --build):\n" + "\n".join(mismatches)
    )
