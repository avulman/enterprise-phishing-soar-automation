import pytest

from state import servicenow_state as state


def test_ticket_map_replacement(tmp_path, monkeypatch):
    target = tmp_path / "state" / "tickets.json"
    monkeypatch.setattr(state, "TICKETS_FILE", target)
    state.save_ticket_map({"first": "INC1"})
    state.save_ticket_map({"second": "INC2"})
    assert state.load_ticket_map() == {"second": "INC2"}

    with pytest.raises(TypeError):
        state.save_ticket_map({"third": object()})

    assert state.load_ticket_map() == {"second": "INC2"}
    assert list(target.parent.iterdir()) == [target]


def test_failed_replace_leaves_existing_state_untouched(tmp_path, monkeypatch):
    # the write fails at the last step: the existing file must survive unchanged and no temp file may remain
    target = tmp_path / "state" / "tickets.json"
    target.parent.mkdir()
    original = b'{\n  "wrapper-1": "INC0000001"\n}'
    target.write_bytes(original)
    monkeypatch.setattr(state, "TICKETS_FILE", target)

    def failing_replace(self, destination):
        raise OSError("simulated failure replacing the state file")

    monkeypatch.setattr(state.Path, "replace", failing_replace)

    with pytest.raises(OSError, match="simulated failure"):
        state.save_ticket_map({"wrapper-2": "INC0000002"})

    assert target.read_bytes() == original
    assert list(target.parent.iterdir()) == [target]
