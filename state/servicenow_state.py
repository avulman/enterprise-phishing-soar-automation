import json
from pathlib import Path
from tempfile import NamedTemporaryFile

TICKETS_FILE = Path("state/servicenow_tickets.json")

# storing key -> value relationship (alert to INCxxxxxx)
def load_ticket_map():
    # ticket file doesn't exist return an empty dictionary
    if not TICKETS_FILE.exists():
        return {}
    try:
        # read_text() to read the entire file contents as a string
        # json.loads() parses the string into a dict
        return json.loads(TICKETS_FILE.read_text())
    except Exception:
        return {}

def save_ticket_map(ticket_map: dict):
    # creates state/ folder if missing
    TICKETS_FILE.parent.mkdir(parents=True, exist_ok=True)

    # Close the temporary file before replacing the destination on Windows.
    stream = NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=TICKETS_FILE.parent, delete=False
    )
    temp_path = Path(stream.name)
    try:
        with stream:
            json.dump(ticket_map, stream, indent=2)
        temp_path.replace(TICKETS_FILE)
    finally:
        temp_path.unlink(missing_ok=True)
