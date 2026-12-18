package client

import "testing"

func TestListAfterOnlyNewMessages(t *testing.T) {
	db := testDB(t, "cursor")
	h, err := NewHistory(db, "alice")
	if err != nil {
		t.Fatal(err)
	}

	add := func(account string, room int, id string) {
		t.Helper()
		_, err := db.Exec("INSERT INTO messages VALUES(?,?,?,'alice','','text','hello',1000)", account, room, id)
		if err != nil {
			t.Fatal(err)
		}
	}
	add("alice", 1, "z")
	first, err := h.ListAfter(1, 0)
	if err != nil || len(first) != 1 || first[0].Cursor <= 0 {
		t.Fatalf("initial history: %+v, %v", first, err)
	}
	add("bob", 1, "other-account")
	add("alice", 2, "other-room")
	add("alice", 1, "a")
	next, err := h.ListAfter(1, first[0].Cursor)
	if err != nil || len(next) != 1 || next[0].ID != "a" {
		t.Fatalf("new messages: %+v, %v", next, err)
	}
	empty, err := h.ListAfter(1, next[0].Cursor)
	if err != nil || len(empty) != 0 {
		t.Fatalf("unchanged history: %+v, %v", empty, err)
	}
}
