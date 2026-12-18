package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/dh"
	"mai-cryptography-project/internal/symmetric"
)

func TestPauseDuringDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
	room := chat.Room{ID: 1, Session: "session", Connected: true, PeerConnected: true, PeerPublic: alice.Public(), Options: chat.Options{Algorithm: "Camellia", Mode: symmetric.CTR, Padding: symmetric.Zeros}}
	history, err := NewHistory(testDB(t, "receiver"), "bob")
	must(err)
	events := make(chan string, 16)
	allowDelivery := make(chan struct{})
	allowAck := make(chan struct{})
	fragments := make(chan chat.Fragment, 1)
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
		case "GET /rooms/1/fragments":
			events <- "get"
			select {
			case <-r.Context().Done():
				return
			case <-allowDelivery:
			}
			select {
			case f := <-fragments:
				json.NewEncoder(w).Encode(chat.Delivery{Receipt: "receipt", Sender: "alice", Fragment: f})
			case <-r.Context().Done():
			}
		case "POST /rooms/1/ack/receipt":
			events <- "ack"
			select {
			case <-allowAck:
			case <-r.Context().Done():
				t.Error("ACK was cancelled")
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer server.Close()
	defer cancel()
	api, err := newAPI(server.URL)
	must(err)
	recv := NewTransfer(ctx, api, history, "bob", func(p Progress) {
		if p.Error != "" {
			events <- p.Error
		} else if p.Stage == "paused" {
			events <- p.Stage
		}
	})
	recv.rooms[1] = &connection{key: bob}
	sender := NewTransfer(ctx, api, nil, "alice", func(Progress) {})
	view := room
	view.PeerPublic = bob.Public()
	key, err := roomKey(alice, view, "alice")
	must(err)
	must(sender.sendPart(ctx, view, key, chat.Fragment{ID: "first", Count: 2}, chat.Part{Kind: "file", Data: []byte("chunk")}))
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s", want)
		}
	}
	must(recv.Join(1))
	expect("get")
	recv.Cancel(1, "receive")
	close(allowDelivery)
	expect("ack")
	var count int
	must(history.db.QueryRow("SELECT COUNT(*) FROM fragments").Scan(&count))
	if count != 1 {
		t.Fatal("fragment not stored before ACK")
	}
	recv.Cancel(1, "receive")
	close(allowAck)
	expect("paused")
	select {
	case event := <-events:
		t.Fatalf("unexpected event during pause: %s", event)
	case <-time.After(50 * time.Millisecond):
	}
	must(recv.Join(1))
	expect("get")

	recv.Cancel(1, "receive")
	must(recv.Join(1))
	select {
	case event := <-events:
		t.Fatalf("unexpected event after quick resume: %s", event)
	case <-time.After(50 * time.Millisecond):
	}
}
