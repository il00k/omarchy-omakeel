"""The live board test's stand-in for `omakeel-scan dismiss`.

A real dismiss rescans this whole machine. Here the dismissal is judged by
the scanner's own code, then applied to the stored scan the way a rescan
applies it, and what it keeps is stored and published.

Usage: fake-dismiss.py SCANNER ID --expect FINGERPRINT
"""

import os
import sys
import time

scanner, finding_id, flag, expect = sys.argv[1:5]
sys.path.insert(0, os.path.join(os.path.dirname(scanner), "..", "lib"))

from omakeel import cli, model, snooze, state  # noqa: E402

if flag != "--expect":
    sys.stderr.write("the board did not name the card it dismissed\n")
    sys.exit(9)
paths, now = state.Paths(None), int(time.time())
record, code, message = cli._dismissal(paths, now, finding_id, expect)
if message:
    sys.stderr.write(message + "\n")
if record is not None:
    records = {**snooze.parse_store(state.read_json(paths.snoozes, {})), finding_id: record}
    document, kept = model.refresh(cli._load_document(paths), records, now)
    state.write_json(paths.snoozes, snooze.dump_store(kept))
    state.write_json(paths.latest, document)
sys.exit(code)
