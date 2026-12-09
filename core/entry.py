"""Console-script entry point (`arpmap`). The CLI lives in the top-level __main__.py module."""
import runpy
from pathlib import Path


def main():
    runpy.run_path(str(Path(__file__).resolve().parent.parent / "__main__.py"), run_name="__main__")
