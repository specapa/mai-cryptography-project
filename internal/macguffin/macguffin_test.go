package macguffin

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestReferenceVectors(t *testing.T) {
	// Ciphertexts from the FSE '94 reference implementation, published at
	// https://hawkynt.github.io/Cipher/docs/algorithms/block-ciphers/macguffin.html
	tests := []struct{ key, plaintext, ciphertext string }{
		{"00000000000000000000000000000000", "0000000000000000", "a560ae037fdc2db4"},
		{"000102030405060708090a0b0c0d0e0f", "0000000000000000", "c276abc201a557d2"},
		{"000102030405060708090a0b0c0d0e0f", "0001020304050607", "ddd524724dab18e8"},
		{"0123456789abcdeffedcba9876543210", "ffffffffffffffff", "3bdfbd66105c3664"},
	}
	var cipher Cipher
	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		plaintext, _ := hex.DecodeString(test.plaintext)
		ciphertext, _ := hex.DecodeString(test.ciphertext)
		if err := cipher.SetKey(key); err != nil {
			t.Fatal(err)
		}
		encrypted, err := cipher.EncryptBlock(plaintext)
		if err != nil || !bytes.Equal(encrypted, ciphertext) {
			t.Fatalf("encrypt %x = %x, %v; want %x", plaintext, encrypted, err, ciphertext)
		}
		decrypted, err := cipher.DecryptBlock(ciphertext)
		if err != nil || !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("decrypt %x = %x, %v; want %x", ciphertext, decrypted, err, plaintext)
		}
	}
}
