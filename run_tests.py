#!/usr/bin/env python3
import importlib.util
import pathlib
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))

TEST_DIR = REPO / "tests"


def load_module(path: pathlib.Path) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = loader.discover(
        str(TEST_DIR), pattern=path.name, top_level_dir=str(REPO)
    )
    return suite


def main() -> int:
    wanted = sys.argv[1:]
    files = sorted(TEST_DIR.glob("test_*.py"))
    if wanted:
        files = [f for f in files if any(w in f.name for w in wanted)]

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    skipped = []
    for path in files:
        spec = importlib.util.spec_from_file_location(f"_t_{path.stem}", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except ModuleNotFoundError as exc:
            skipped.append(f"{path.name} (needs {exc.name})")
            continue
        suite.addTests(loader.loadTestsFromModule(module))

    for note in skipped:
        print(f"SKIP {note}", file=sys.stderr)
    if not wanted:
        print(f"running {len(files) - len(skipped)} test modules")

    result = unittest.TextTestRunner(verbosity=2, buffer=True).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
