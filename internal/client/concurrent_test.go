package client

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/server"
	"mai-cryptography-project/internal/symmetric"
)

func TestRabbitMQConcurrentTransfers(t *testing.T) {
	url := os.Getenv("TEST_AMQP_URL")
	if url == "" {
		t.Skip("requires isolated TEST_AMQP_URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	app, err := server.New(testDB(t, "server"), url)
	must(err)
	defer app.Close()
	httpServer := httptest.NewServer(app.Handler())
	defer httpServer.Close()
	defer cancel()
	a := testAccount(t, ctx, httpServer.URL, "alice")
	b := testAccount(t, ctx, httpServer.URL, "bob")
	must(a.Contact(ctx, "bob", "request"))
	must(b.Contact(ctx, "alice", "accept"))
	room, err := a.Create(ctx, "bob", chat.Options{Algorithm: "Camellia", Mode: symmetric.CTR, Padding: symmetric.Zeros})
	must(err)
	ah, err := NewHistory(testDB(t, "a"), "alice")
	must(err)
	bh, err := NewHistory(testDB(t, "b"), "bob")
	must(err)
	received := make(chan Progress, 256)
	var stopAt atomic.Int32
	var alice *Transfer
	alice = NewTransfer(ctx, a, ah, "alice", func(p Progress) {
		if p.Stage == "encrypt" && p.Done > 0 && int32(p.Done) == stopAt.Load() {
			alice.Cancel(p.Room, "send")
		}
		if p.Stage == "complete" {
			received <- p
		}
	})
	var pauseNext atomic.Bool
	var bob *Transfer
	bobCtx, closeClient := context.WithCancel(ctx)
	defer closeClient()
	bob = NewTransfer(bobCtx, b, bh, "bob", func(p Progress) {
		if p.Stage == "decrypt" && pauseNext.Swap(false) {
			bob.Cancel(p.Room, "receive")
		}
		if p.Stage == "complete" || p.Stage == "cancelled" || p.Stage == "paused" || p.Error != "" {
			received <- p
		}
	})
	wait := func(stage string) Progress {
		t.Helper()
		select {
		case p := <-received:
			if p.Stage != stage || p.Error != "" {
				t.Fatalf("expected %s, got %+v", stage, p)
			}
			return p
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", stage)
		}
		return Progress{}
	}
	must(alice.Join(room.ID))
	must(bob.Join(room.ID))
	data := bytes.Repeat([]byte{123}, chat.ChunkSize*3+5)
	file := chat.Part{Kind: "file", Name: "a.bin", Data: data}
	for _, idx := range []int32{1, 2, 3} {
		stopAt.Store(idx)
		pauseNext.Store(true)
		err = alice.Send(room.ID, file)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel at %d: %v", idx, err)
		}
		wait("paused")
		must(bob.Join(room.ID))
		wait("cancelled")
		pending, err := bh.Pending()
		must(err)
		if len(pending) != 0 {
			t.Fatal("cancel left fragments")
		}
	}
	stopAt.Store(0)
	done := make(chan error, 2)
	go func() { done <- alice.Send(room.ID, file) }()
	go func() { done <- bob.Send(room.ID, chat.Part{Kind: "file", Name: "b.bin", Data: data}) }()
	must(<-done)
	must(<-done)
	wait("complete")
	wait("complete")
	for i := 0; i < 2; i++ {
		must(alice.Send(room.ID, file))
		wait("complete")
	}
	for h, want := range map[*History]int{ah: 4, bh: 4} {
		messages, err := h.List(room.ID)
		must(err)
		if len(messages) != want {
			t.Fatalf("got %d files, want %d", len(messages), want)
		}
		for _, m := range messages {
			got, err := h.File(room.ID, m.ID)
			must(err)
			if !bytes.Equal(got, data) {
				t.Fatal("file mismatch")
			}
		}
	}
	must(bob.Leave(room.ID, false, false))
	must(bob.Join(room.ID))
	must(alice.Send(room.ID, file))
	wait("complete")
	pauseNext.Store(true)
	must(alice.Send(room.ID, file))
	wait("paused")
	closeClient()
	bob.Disconnect()
	pending, err := bh.Pending()
	must(err)
	if len(pending) != 1 || pending[0].Done != 1 {
		t.Fatalf("unexpected partial file: %+v", pending)
	}
	next := NewTransfer(ctx, b, bh, "bob", func(p Progress) {
		if p.Stage == "complete" {
			received <- p
		}
	})
	must(next.Join(room.ID))
	must(alice.Send(room.ID, file))
	completed := wait("complete")
	if completed.Session == pending[0].Session || completed.ID == pending[0].ID {
		t.Fatal("old session reused")
	}
	dataAfter, err := bh.File(room.ID, completed.ID)
	must(err)
	if !bytes.Equal(dataAfter, data) {
		t.Fatal("file damaged after restart")
	}
	must(alice.Leave(room.ID, true, true))
}
