"""Per-test coverage -> graph test layer, end to end on tools/graph_demo/cs (xunit + coverlet). Needs the dotnet SDK (net8) and the
coverlet/xunit packages in the NuGet cache. Usage: python tools/graph_demo/demo.py <scratch-dir>"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

from vetgate.graph import tests as T
from vetgate.graph.cli import main as gmain

TESTS = ["PricingTests.Total_adds_tax", "PricingTests.Total_empty", "OrderServiceTests.Place_reserves_and_prices",
         "OrderServiceTests.Place_rejects_out_of_stock", "ShippingTests.Light_is_flat"]


def sh(*a, cwd):
    r = subprocess.run(a, cwd=cwd, capture_output=True, text=True)
    if r.returncode not in (0, 1):
        print("dotnet failed:", r.stdout[-400:], r.stderr[-400:])
    return r


def main(scratch):
    scratch = Path(scratch).resolve()
    proj = scratch / "cs"
    if proj.exists():
        shutil.rmtree(proj)
    shutil.copytree(Path(__file__).parent / "cs", proj)
    sh("dotnet", "build", "Shop.Tests", cwd=proj)
    cov = scratch / "cov"
    for t in TESTS:   # one coverage run per test: coverlet reports whole runs, so per-test = one test per run
        sh("dotnet", "test", "Shop.Tests", "--no-build", "--collect:XPlat Code Coverage", "--filter", f"FullyQualifiedName=Shop.Tests.{t}",
           "--results-directory", str(cov / t), cwd=proj)
    db = str(scratch / "demo.db")
    gmain(["build", str(proj), "--db", db])
    for t in TESTS:
        xml = next((cov / t).glob("*/coverage.cobertura.xml"))
        gmain(["coverage", str(xml), "--fmt", "cobertura", "--test", t, "--root", str(proj), "--db", db])
    gmain(["tests", "--agreement", "--root", str(proj), "--db", db])
    gmain(["tests", "Pricing.Total", "--root", str(proj), "--db", db])


if __name__ == "__main__":
    main(sys.argv[1])
