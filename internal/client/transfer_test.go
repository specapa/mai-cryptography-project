package client

import (
	"bytes"
	"context"
	"database/sql"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/dh"
	"mai-cryptography-project/internal/server"
	"mai-cryptography-project/internal/symmetric"
	_ "modernc.org/sqlite"
)

func testDB(t *testing.T, name string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), name+".sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRabbitMQTransfer(t *testing.T) {
	broker := os.Getenv("TEST_AMQP_URL")
	if broker == "" {
		t.Skip("set TEST_AMQP_URL to run with RabbitMQ")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	app, err := server.New(testDB(t, "server"), broker)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	httpServer := httptest.NewServer(app.Handler())
	defer httpServer.Close()

	alice := testAccount(t, ctx, httpServer.URL, "alice")
	bob := testAccount(t, ctx, httpServer.URL, "bob")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(alice.Contact(ctx, "bob", "request"))
	must(bob.Contact(ctx, "alice", "accept"))
	aliceHistory, err := NewHistory(testDB(t, "alice"), "alice")
	must(err)
	bobHistory, err := NewHistory(testDB(t, "bob"), "bob")
	must(err)
	send := NewTransfer(ctx, alice, aliceHistory, "alice", func(Progress) {})
	recv := NewTransfer(ctx, bob, bobHistory, "bob", func(Progress) {})

	for _, name := range []string{"Camellia", "MacGuffin"} {
		room, err := alice.Create(ctx, "bob", chat.Options{Algorithm: name, Mode: symmetric.CTR, Padding: symmetric.Zeros})
		must(err)
		first, err := dh.GenerateKeyPair()
		must(err)
		second, err := dh.GenerateKeyPair()
		must(err)
		must(alice.Join(ctx, room.ID, first.Public()))
		must(bob.Join(ctx, room.ID, second.Public()))
		send.rooms[room.ID] = &connection{key: first}
		data := make([]byte, chat.ChunkSize+3)
		copy(data, []byte("file\x00content"))
		must(send.Send(room.ID, chat.Part{Kind: "file", Name: "sample.bin", Data: data}))

		bobView, err := bob.Room(ctx, room.ID)
		must(err)
		for i := 0; i < 2; i++ {
			delivery, err := bob.receive(ctx, bobView)
			must(err)
			if delivery.Receipt == "" || delivery.Fragment.Index != i {
				t.Fatalf("%s: wrong delivery at index %d", name, i)
			}
			must(recv.receivePart(ctx, bobView, second, delivery))
		}
		messages, err := bobHistory.List(room.ID)
		must(err)
		if len(messages) != 1 || messages[0].Name != "sample.bin" || messages[0].Sender != "alice" {
			t.Fatalf("%s: unexpected receiver history: %+v", name, messages)
		}
		actual, err := bobHistory.File(room.ID, messages[0].ID)
		must(err)
		if !bytes.Equal(data, actual) {
			t.Fatalf("%s: file bytes changed during transfer", name)
		}
		must(bob.Leave(ctx, room.ID, false))
		view, err := alice.Room(ctx, room.ID)
		must(err)
		if !view.Connected || view.PeerConnected || view.Session == bobView.Session {
			t.Fatalf("%s: incorrect state after disconnect: %+v", name, view)
		}
		must(alice.Close(ctx, room.ID))
	}
}

func testAccount(t *testing.T, ctx context.Context, address, name string) *API {
	t.Helper()
	credentials := chat.Credentials{Login: name, Password: "test password"}
	if err := Register(ctx, address, credentials); err != nil {
		t.Fatal(err)
	}
	api, err := Login(ctx, address, credentials)
	if err != nil {
		t.Fatal(err)
	}
	return api
}
