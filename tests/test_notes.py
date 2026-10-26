"""Tests for Investigation Notes (Task 3)."""

from datetime import datetime, timezone
from pathlib import Path
import pytest

from traceproof.models.case import CaseNotFoundError, EmptyNoteError
from traceproof.storage.repository import EventRepository


def test_add_and_list_case_notes():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Note tracking case")

    note1 = repo.add_case_note(
        case_id=case.case_id,
        content="Contacted user via Slack; awaiting confirmation.",
        analyst="secops_john",
    )

    assert note1.note_id.startswith("note-")
    assert note1.case_id == case.case_id
    assert note1.analyst == "secops_john"
    assert "Contacted user" in note1.content
    assert note1.created_at.tzinfo == timezone.utc

    note2 = repo.add_case_note(
        case_id=case.case_id,
        content="User confirmed they did not initiate this login attempt.",
    )
    assert note2.analyst == "analyst"  # Default analyst

    notes = repo.get_case_notes(case.case_id)
    assert len(notes) == 2
    assert notes[0].note_id == note1.note_id
    assert notes[1].note_id == note2.note_id
    assert notes[0].created_at <= notes[1].created_at

    repo.close()


def test_empty_notes_rejected():
    repo = EventRepository(":memory:")
    case = repo.create_case(title="Note test case")

    with pytest.raises(EmptyNoteError):
        repo.add_case_note(case.case_id, content="")

    with pytest.raises(EmptyNoteError):
        repo.add_case_note(case.case_id, content="    ")

    repo.close()


def test_add_note_to_nonexistent_case():
    repo = EventRepository(":memory:")
    with pytest.raises(CaseNotFoundError):
        repo.add_case_note("case-fake-999", content="Some valid note")

    with pytest.raises(CaseNotFoundError):
        repo.get_case_notes("case-fake-999")

    repo.close()


def test_notes_persistence_across_database_reloads(tmp_path: Path):
    db_file = tmp_path / "notes_test.db"

    repo1 = EventRepository(db_file)
    case = repo1.create_case(title="Persistent Note Case")
    repo1.add_case_note(case.case_id, "First finding: external IP is a known VPS", analyst="alice")
    repo1.add_case_note(case.case_id, "Second finding: compromised credential leaked on darkweb", analyst="bob")
    repo1.close()

    # Reconnect
    repo2 = EventRepository(db_file)
    loaded_notes = repo2.get_case_notes(case.case_id)
    assert len(loaded_notes) == 2
    assert loaded_notes[0].analyst == "alice"
    assert "known VPS" in loaded_notes[0].content
    assert loaded_notes[1].analyst == "bob"
    assert "darkweb" in loaded_notes[1].content
    repo2.close()
