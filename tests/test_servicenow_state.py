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
