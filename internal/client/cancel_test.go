package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/dh"
	"mai-cryptography-project/internal/symmetric"
)

func TestCancelWhileFirstFragmentIsBeingConfirmed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	alice, err := dh.GenerateKeyPair()
	must(err)
	bob, err := dh.GenerateKeyPair()
	must(err)
	room := chat.Room{ID: 1, Session: "session", Connected: true, PeerConnected: true, PeerPublic: bob.Public(), Options: chat.Options{Algorithm: "Camellia", Mode: symmetric.CTR, Padding: symmetric.Zeros}}
	history, err := NewHistory(testDB(t, "receiver"), "bob")
	must(err)
	fragments := make(chan chat.Fragment, 4)
	var confirmations atomic.Int32
	var sender *Transfer
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /rooms":
			json.NewEncoder(w).Encode([]chat.Room{room})
		case "POST /rooms/1/fragments":
			var fragment chat.Fragment
			if err := json.NewDecoder(r.Body).Decode(&fragment); err != nil {
				t.Error(err)
				return
			}
			fragments <- fragment
			if fragment.Count == 1 && confirmations.Add(1) == 1 {
				http.Error(w, "lost confirmation", 503)
				return
			}
			if fragment.Count > 1 && fragment.Index == 0 {
				sender.Cancel(room.ID, "send")
				select {
				case <-r.Context().Done():
				case <-time.After(30 * time.Millisecond):
				}
			}
		case "POST /rooms/1/ack/receipt":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer server.Close()
	api, err := newAPI(server.URL)
	must(err)
	sender = NewTransfer(ctx, api, nil, "alice", func(Progress) {})
	sender.rooms[room.ID] = &connection{key: alice}
	err = sender.Send(room.ID, chat.Part{Kind: "file", Name: "sample.bin", Data: make([]byte, chat.ChunkSize+1)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if len(fragments) != 3 {
		t.Fatalf("expected data, cancellation and retry, got %d fragments", len(fragments))
	}
	var last Progress
	recv := NewTransfer(ctx, api, history, "bob", func(p Progress) { last = p })
	view := room
	view.PeerPublic = alice.Public()
	for _, want := range []int{1, 0} {
		must(recv.receivePart(ctx, view, bob, chat.Delivery{Receipt: "receipt", Sender: "alice", Fragment: <-fragments}))
		var count int
		must(history.db.QueryRow("SELECT COUNT(*) FROM fragments").Scan(&count))
		if count != want {
			t.Fatalf("stored fragments: got %d, want %d", count, want)
		}
	}
	if last.Stage != "cancelled" {
		t.Fatalf("missing cancellation event: %+v", last)
	}
	must(recv.receivePart(ctx, view, bob, chat.Delivery{Receipt: "receipt", Sender: "alice", Fragment: <-fragments}))
	if last.Stage != "duplicate" {
		t.Fatalf("duplicate cancellation was not ignored: %+v", last)
	}
}
