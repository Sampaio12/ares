"""python -m ares — run the ARES CLI."""
from .api.cli import main
import sys
if __name__ == "__main__":
    sys.exit(main())
