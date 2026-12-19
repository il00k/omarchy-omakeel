# OmaKeel

Quiet, blast-radius-aware security posture and vulnerability monitor for the Omarchy bar.

## Overview

OmaKeel stays completely hidden in the Omarchy bar while your machine is clean and only surfaces actionable security findings ranked by real local blast radius:

- **Urgent (red):** Active CISA KEV CVEs, vulnerable packages loaded by running processes or listening sockets, unbooted patched kernels, or Docker/local services exposed on `0.0.0.0`/`::` bypassing `ufw`.
- **Warning (amber):** High-severity `arch-audit` packages with a `pacman` fix available, `ufw` disabled/inactive, or new exposure drift.
- **Quiet (panel-only):** Unpatched/upstream-only or low-severity CVEs.

Designed for low-I/O, zero-polling operation on Omarchy 4.6.1+.

## License

MIT — see [LICENSE](LICENSE).
