package macguffin

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestBlockAndRounds(t *testing.T) {
	var c Cipher
	if c.BlockSize() != 8 {
		t.Fatalf("block size = %d", c.BlockSize())
	}
	if err := c.SetKey(bytes.Repeat([]byte{1}, 15)); err == nil {
		t.Fatal("15-byte key was accepted")
	}
	if err := c.SetKey(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if len(c.roundKeys) != 32 {
		t.Fatalf("rounds = %d", len(c.roundKeys))
	}
	if _, err := c.EncryptBlock(make([]byte, 7)); err == nil {
		t.Fatal("7-byte block was accepted")
	}
}

// Figure 3 on PDF page 5 loads the ciphertext into (c, left, a, b) and
// rotates left,a,b,c <- c,left,a,b. That is not the inverse of Figure 2.
// DecryptBlock follows the appendix C inverse instead.
func TestFigure3DoesNotInvert(t *testing.T) {
	key := make([]byte, 16)
	plain := make([]byte, 8)
	var c Cipher
	if err := c.SetKey(key); err != nil {
		t.Fatal(err)
	}
	enc, err := c.EncryptBlock(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, mustDecode(t, "a560ae037fdc2db4")) {
		t.Fatalf("zero block encrypted to %x", enc)
	}
	dec, err := c.DecryptBlock(enc)
	if err != nil || !bytes.Equal(dec, plain) {
		t.Fatalf("appendix inverse = %x, %v", dec, err)
	}
	fig3 := figure3Decrypt(enc, c.roundKeys)
	if bytes.Equal(fig3, plain) {
		t.Fatal("figure 3 recovered the plaintext")
	}
	if !bytes.Equal(fig3, mustDecode(t, "bec8324c6ebecc76")) {
		t.Fatalf("figure 3 = %x", fig3)
	}
}

func figure3Decrypt(block []byte, keys [32][3]uint16) []byte {
	c, left, a, b := readBlock(block)
	for i := len(keys) - 1; i >= 0; i-- {
		key := keys[i]
		t := transform(a^key[0], b^key[1], c^key[2])
		left ^= t
		left, a, b, c = c, left, a, b
	}
	return writeBlock(left, a, b, c)
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
