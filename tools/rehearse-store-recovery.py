"""Rebuild and verify stopped evidence stores in disposable private storage on Windows."""
import argparse
import sys

from store_budget import budget_cli
from store_recovery import Reader, Restore, recover


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--private-workspace", required=True, help="separate initialized private root for disposable copies")
    parser.add_argument("--store", required=True, action="append", help="repeat for two to four stopped local stores")
    return budget_cli(parser, argv, "kn.evidence_store_recovery.v1", recover)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
