"""Module entrypoint for `python3 -m inbox_doctor`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
