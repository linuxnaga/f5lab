"""LabForge accounts, from the server itself. Run it from the backend folder:

    .venv/bin/python accounts_cli.py add "Ada" --role teacher
    .venv/bin/python accounts_cli.py list | reset "Ada" | remove "Bo"

Passwords are typed in, not given on the command line. Restart LabForge after a change made here.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from services.accounts import AccountError, Accounts


def ask() -> str:
    first = getpass.getpass("Password (10 characters or more): ")
    if first != getpass.getpass("The same again: "):
        raise AccountError("the two are not the same")
    return first


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Manage LabForge accounts.")
    sub = p.add_subparsers(dest="do", required=True)
    add = sub.add_parser("add")
    add.add_argument("name")
    add.add_argument("--role", choices=["teacher", "learner"], default="learner")
    for name in ("reset", "remove"):
        sub.add_parser(name).add_argument("name")
    sub.add_parser("list")
    a = p.parse_args(argv)
    people = Accounts()
    try:
        if a.do == "add":
            people.add(a.name, a.role, ask())
        elif a.do == "reset":
            people.set_password(a.name, ask())
        elif a.do == "remove":
            people.remove(a.name)
        else:
            print("\n".join(f"{u.role:9}{u.name}" for u in people.all()) or "No accounts yet.")
            return 0
    except AccountError as exc:
        print(exc, file=sys.stderr)
        return 1
    print("Done. Restart LabForge if it is running.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
