package dh

import (
	"bytes"
	"errors"
	"testing"
)

func TestExchange(t *testing.T) {
	alice, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := alice.DeriveKey(bob.Public(), "room 1", 16)
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := bob.DeriveKey(alice.Public(), "room 1", 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceKey) != 16 || !bytes.Equal(aliceKey, bobKey) {
		t.Fatal("participants derived different keys")
	}
	if _, err := alice.DeriveKey(make([]byte, PublicSize), "room 1", 16); !errors.Is(err, ErrInvalidPublic) {
		t.Fatalf("zero public value returned %v", err)
	}
}
