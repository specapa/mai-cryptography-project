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

// Blocks that are not in RFC 3713 or the NTT test-data appendix.
// Ciphertexts were cross-checked with github.com/dgryski/go-camellia
// v0.0.0-20191119043421-69a8a13fb23d.
func TestAdditionalBlocks(t *testing.T) {
	tests := []struct{ key, plain, cipher string }{
		{"0123456789abcdeffedcba9876543210", "00000000000000000000000000000000", "a66b04401ed5f1aa85dd78ef5a31aeb8"},
		{"0123456789abcdeffedcba9876543210", "ffffffffffffffffffffffffffffffff", "8195a901fac6acc1cbf7849a7e5b9b58"},
		{"0123456789abcdeffedcba9876543210", "00112233445566778899aabbccddeeff", "fc7efecb37257b7e770981b32c8c222b"},
		{"0123456789abcdeffedcba9876543210", "fedcba98765432100123456789abcdef", "899b680d66eaa384618fb2c8705790d6"},
		{"0123456789abcdeffedcba98765432100011223344556677", "00000000000000000000000000000000", "8b089490f2a9d9c103982471d74617e9"},
		{"0123456789abcdeffedcba98765432100011223344556677", "ffffffffffffffffffffffffffffffff", "fdcbde630dbf0b2e67b6cc7206258b2d"},
		{"0123456789abcdeffedcba98765432100011223344556677", "00112233445566778899aabbccddeeff", "bc563abfc14155971c2be3d181c11ce3"},
		{"0123456789abcdeffedcba98765432100011223344556677", "fedcba98765432100123456789abcdef", "a915f4a76cbcb9e875768358bd58eea3"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "00000000000000000000000000000000", "7445d3b4d034075b3373eec20c4a6489"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "ffffffffffffffffffffffffffffffff", "bec35e6a1abe0dc716033119254d83ef"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "00112233445566778899aabbccddeeff", "06341299f2838dbfaf231f40c6c74416"},
		{"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "fedcba98765432100123456789abcdef", "5ae7d632e5b5c458d7d6276d7f17e8a1"},
	}
	for _, test := range tests {
		key, _ := hex.DecodeString(test.key)
		plain, _ := hex.DecodeString(test.plain)
		expected, _ := hex.DecodeString(test.cipher)
		var cipher Cipher
		if err := cipher.SetKey(key); err != nil {
			t.Fatal(err)
		}
		encrypted, err := cipher.EncryptBlock(plain)
		if err != nil || !bytes.Equal(encrypted, expected) {
			t.Fatalf("encrypt %x = %x, %v; want %x", plain, encrypted, err, expected)
		}
		decrypted, err := cipher.DecryptBlock(expected)
		if err != nil || !bytes.Equal(decrypted, plain) {
			t.Fatalf("decrypt %x = %x, %v; want %x", expected, decrypted, err, plain)
		}
	}
}
