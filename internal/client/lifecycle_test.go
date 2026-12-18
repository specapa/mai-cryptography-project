package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"mai-cryptography-project/internal/chat"
)

func TestPartialLifecycle(t *testing.T) {
	db := testDB(t, "lifecycle")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.Exec(`CREATE TABLE fragments(account TEXT,room INTEGER,id TEXT,seq INTEGER,data BLOB,PRIMARY KEY(account,room,id,seq));
 INSERT INTO fragments VALUES('a',1,'legacy',0,'legacy')`)
	must(err)
	h, err := NewHistory(db, "a")
	must(err)
	part := chat.Part{Kind: "file", Name: "example.png", Data: []byte("ab")}
	accept := func(room int64, id string, index int, p chat.Part, want int) {
		t.Helper()
		n, err := h.accept(room, id, "bob", "s", index, 2, p)
		must(err)
		if n != want {
			t.Fatalf("%s got %d want %d", id, n, want)
		}
	}
	accept(1, "a", 0, part, 1)
	accept(1, "a", 0, part, 1)
	accept(2, "a", 0, part, 1)
	accept(1, "b", 0, part, 1)
	accept(1, "b", 0, chat.Part{Kind: "cancel"}, 0)
	accept(1, "b", 1, part, alreadyHandled)
	accept(1, "b", 0, chat.Part{Kind: "cancel"}, alreadyHandled)
	accept(1, "complete", 1, part, 1)
	accept(1, "complete", 0, part, 2)
	accept(1, "complete", 0, chat.Part{Kind: "cancel"}, alreadyHandled)
	accept(1, "complete", 1, part, alreadyHandled)
	h, err = NewHistory(db, "a")
	must(err)
	pending, err := h.Pending()
	must(err)
	if len(pending) != 2 || pending[0].Updated == 0 || pending[0].Done != 1 || pending[0].Total != 2 {
		t.Fatalf("incorrect pending: %+v", pending)
	}
	other, err := NewHistory(db, "another")
	must(err)
	pending, err = other.Pending()
	must(err)
	if len(pending) != 0 {
		t.Fatal("mixed accounts")
	}
	count := func(want int) {
		t.Helper()
		var got int
		must(db.QueryRow("SELECT count(*) FROM fragments").Scan(&got))
		if got != want {
			t.Fatalf("got %d fragments want %d", got, want)
		}
	}
	count(3)
	now := time.Now()
	must(h.cleanup(now.Add(23 * time.Hour)))
	count(3)
	_, err = db.Exec("UPDATE partial_transfers SET updated=? WHERE room=2", now.Add(-25*time.Hour).UnixMilli())
	must(err)
	_, err = NewHistory(db, "a")
	must(err)
	count(2)
	must(h.cleanup(now.Add(25 * time.Hour)))
	count(0)
	data, err := h.File(1, "complete")
	must(err)
	if string(data) != "abab" {
		t.Fatal("completed file damaged")
	}
}

func TestControlRetry(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	api, err := newAPI(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transfer{API: api}
	if err = tr.ack(t.Context(), 1, "receipt"); err != nil || attempts.Load() != 2 {
		t.Fatalf("ACK attempts %d: %v", attempts.Load(), err)
	}
	for _, test := range []struct{ status, want int }{{503, 3}, {401, 1}, {404, 1}, {409, 1}} {
		calls := 0
		err = retryControl(t.Context(), func(context.Context) error { calls++; return apiError{test.status, "failed"} })
		if err == nil || calls != test.want {
			t.Fatalf("status %d retried %d times", test.status, calls)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = retryControl(ctx, func(context.Context) error { t.Fatal("called after logout"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
