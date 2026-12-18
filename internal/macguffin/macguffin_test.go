package macguffin

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestReferenceVectors(t *testing.T) {
	// hawkynt: published at
	// https://hawkynt.github.io/Cipher/docs/algorithms/block-ciphers/macguffin.html
	// as output of the FSE '94 reference implementation. The paper itself has
	// no numerical vectors.
	// appendix-c: further blocks produced by materials/macguffin_ref.c, the
	// transcription of the C listing in the paper's appendix.
	tests := []struct{ source, key, plaintext, ciphertext string }{
		{"hawkynt", "00000000000000000000000000000000", "0000000000000000", "a560ae037fdc2db4"},
		{"hawkynt", "000102030405060708090a0b0c0d0e0f", "0000000000000000", "c276abc201a557d2"},
		{"hawkynt", "000102030405060708090a0b0c0d0e0f", "0001020304050607", "ddd524724dab18e8"},
		{"hawkynt", "0123456789abcdeffedcba9876543210", "ffffffffffffffff", "3bdfbd66105c3664"},
		{"hawkynt", "000102030405060708090a0b0c0d0e0f", "08090a0b0c0d0e0f", "d1279a0e3d850d10"},
		{"appendix-c", "00112233445566778899aabbccddeeff", "0123456789abcdef", "efd50bd958e61ab0"},
		{"appendix-c", "ffffffffffffffffffffffffffffffff", "0000000000000000", "8c48baf9282eb920"},
		{"appendix-c", "80000000000000000000000000000001", "0102030405060708", "9ca9991cf219d28b"},
		{"appendix-c", "0123456789abcdeffedcba9876543210", "0000000000000000", "d320feff5825e38a"},
		{"appendix-c", "fedcba98765432100123456789abcdef", "0f0e0d0c0b0a0908", "24a8003793aede05"},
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
			t.Fatalf("%s encrypt %x = %x, %v; want %x", test.source, plaintext, encrypted, err, ciphertext)
		}
		decrypted, err := cipher.DecryptBlock(ciphertext)
		if err != nil || !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("%s decrypt %x = %x, %v; want %x", test.source, ciphertext, decrypted, err, plaintext)
		}
	}
}
