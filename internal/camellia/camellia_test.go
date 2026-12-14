package camellia

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRFC3713Vectors(t *testing.T) {
	tests := []struct{ key, ciphertext string }{
		{"0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"},
		{"0123456789abcdeffedcba98765432100011223344556677", "b4993401b3e996f84ee5cee7d79b09b9"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "9acc237dff16d76c20ef7c919e3a7509"},
	}
	plain, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		expected, _ := hex.DecodeString(test.ciphertext)
		var cipher Cipher
		if err := cipher.SetKey(key); err != nil {
			t.Fatal(err)
		}
		encrypted, err := cipher.EncryptBlock(plain)
		if err != nil || !bytes.Equal(encrypted, expected) {
			t.Fatalf("encrypt with %d-bit key = %x, %v; want %x", len(key)*8, encrypted, err, expected)
		}
		decrypted, err := cipher.DecryptBlock(expected)
		if err != nil || !bytes.Equal(decrypted, plain) {
			t.Fatalf("decrypt with %d-bit key = %x, %v; want %x", len(key)*8, decrypted, err, plain)
		}
	}
}
