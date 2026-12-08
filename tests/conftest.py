"""Test-suite setup."""
import os

# never send the tests' spans to a running OpenLIT stack
os.environ["VDEVGEN_TELEMETRY"] = "0"
