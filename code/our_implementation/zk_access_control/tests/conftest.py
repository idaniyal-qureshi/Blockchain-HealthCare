import pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]          # code/our_implementation/zk_access_control
for p in (ROOT, ROOT / "backends"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
