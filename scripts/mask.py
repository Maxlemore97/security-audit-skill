#!/usr/bin/env python3
"""Mask secrets in text read from stdin (or files) before it is shown or written anywhere.

  git -C TARGET log -p COMMIT -S'password' -- config | python3 mask.py
  python3 mask.py FILE [FILE ...]

Agents pipe every secret search through this; plaintext secrets never reach a file,
a finding or the agent's reply. Stdlib only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import mask_secrets  # noqa: E402


def main():
    if len(sys.argv) > 1:
        for name in sys.argv[1:]:
            sys.stdout.write(mask_secrets(Path(name).read_text(encoding="utf-8", errors="replace")))
    else:
        # whole input at once: a PEM key spans lines and must be masked as one block
        sys.stdout.write(mask_secrets(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
