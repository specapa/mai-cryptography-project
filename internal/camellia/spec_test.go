package camellia

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"testing"
)

// RFC 3713 §2.4.1 defines SBOX2 and SBOX3 by rotating the table value and
// SBOX4 by rotating the index. The sample bytes are the published entries:
// SBOX1[0x3d] = 86, and the starts of NTT tables 4–7.
func TestSBoxConstruction(t *testing.T) {
	if sbox[0x3d] != 86 || sbox[0] != 112 || sbox[1] != 130 || sbox[2] != 44 || sbox[3] != 236 {
		t.Fatalf("SBOX1 does not match RFC 3713 §2.4.1 / NTT table 4")
	}
	if bits.RotateLeft8(sbox[0], 1) != 224 || bits.RotateLeft8(sbox[1], 1) != 5 {
		t.Fatalf("SBOX2 does not match NTT table 5")
	}
	if bits.RotateLeft8(sbox[0], -1) != 56 {
		t.Fatalf("SBOX3 does not match NTT table 6")
	}
	if sbox[bits.RotateLeft8(0, 1)] != 112 || sbox[bits.RotateLeft8(1, 1)] != 44 {
		t.Fatalf("SBOX4 does not match NTT table 7")
	}
	for x := 0; x < 256; x++ {
		// RFC writes SBOX3[x] = SBOX1[x] <<< 7, which is a one-bit rotation the other way.
		if bits.RotateLeft8(sbox[x], 7) != bits.RotateLeft8(sbox[x], -1) {
			t.Fatalf("SBOX3[%d]: <<< 7 and >>> 1 differ", x)
		}
	}
	if bits.RotateLeft8(sbox[1], 1) == sbox[bits.RotateLeft8(1, 1)] {
		t.Fatal("rotating the SBOX1 value collided with rotating the index at input 1")
	}
}

// NTT specification, page 4: one-bit left rotation of a 128-bit block.
func TestRotation(t *testing.T) {
	in := word128{0x0123456789ABCDEF, 0x0011223344556677}
	got := in.rotate(1)
	want := word128{0x02468ACF13579BDE, 0x0022446688AACCEE}
	if got != want {
		t.Fatalf("rotate = %016x%016x, want %016x%016x", got.left, got.right, want.left, want.right)
	}
}

// Subkey positions from NTT tables 2 and 3 / RFC 3713 §2.2.
// KL and KR come from the key bytes. KA and KB are read back from the
// slots the tables assign to them, then every other slot is checked against
// those variables. The known-answer tests pin the values of KA and KB.
func TestSubkeySelection(t *testing.T) {
	keys := []string{
		"0123456789abcdeffedcba9876543210",
		"0123456789abcdeffedcba98765432100011223344556677",
		"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
	}
	for _, ks := range keys {
		key := mustDecode(t, ks)
		var c Cipher
		if err := c.SetKey(key); err != nil {
			t.Fatal(err)
		}
		kl := word128{binary.BigEndian.Uint64(key), binary.BigEndian.Uint64(key[8:])}
		if c.encryption.before != kl {
			t.Fatalf("%d-bit prewhitening is not KL", len(key)*8)
		}
		if len(key) == 16 {
			assertShortSubkeys(t, c.encryption, kl)
		} else {
			assertLongSubkeys(t, c.encryption, key, kl)
		}
		assertReversedSubkeys(t, c.encryption, c.decryption)
	}
}

func assertShortSubkeys(t *testing.T, s schedule, kl word128) {
	t.Helper()
	if len(s.rounds) != 18 || len(s.layers) != 2 {
		t.Fatalf("128-bit schedule has %d round keys and %d FL layers", len(s.rounds), len(s.layers))
	}
	ka := word128{s.rounds[0], s.rounds[1]}
	assertPairs(t, s.rounds, []word128{
		ka,
		kl.rotate(15),
		ka.rotate(15),
		kl.rotate(45),
	})
	if s.rounds[8] != ka.rotate(45).left || s.rounds[9] != kl.rotate(60).right {
		t.Fatal("k9 and k10 are not (KA <<< 45)_L and (KL <<< 60)_R")
	}
	assertPairs(t, s.rounds[10:], []word128{
		ka.rotate(60),
		kl.rotate(94),
		ka.rotate(94),
		kl.rotate(111),
	})
	if s.layers[0] != ka.rotate(30) || s.layers[1] != kl.rotate(77) {
		t.Fatal("FL keys are not KA <<< 30 and KL <<< 77")
	}
	if s.after != ka.rotate(111) {
		t.Fatal("postwhitening is not KA <<< 111")
	}
}

func assertLongSubkeys(t *testing.T, s schedule, key []byte, kl word128) {
	t.Helper()
	if len(s.rounds) != 24 || len(s.layers) != 3 {
		t.Fatalf("%d-bit schedule has %d round keys and %d FL layers", len(key)*8, len(s.rounds), len(s.layers))
	}
	kr := word128{binary.BigEndian.Uint64(key[16:]), ^binary.BigEndian.Uint64(key[16:])}
	if len(key) == 32 {
		kr.right = binary.BigEndian.Uint64(key[24:])
	}
	kb := word128{s.rounds[0], s.rounds[1]}
	ka := word128{s.rounds[4], s.rounds[5]}.rotate(128 - 15)
	assertPairs(t, s.rounds, []word128{
		kb,
		kr.rotate(15),
		ka.rotate(15),
		kb.rotate(30),
		kl.rotate(45),
		ka.rotate(45),
		kr.rotate(60),
		kb.rotate(60),
		kl.rotate(77),
		kr.rotate(94),
		ka.rotate(94),
		kl.rotate(111),
	})
	wantLayers := []word128{kr.rotate(30), kl.rotate(60), ka.rotate(77)}
	for i, layer := range wantLayers {
		if s.layers[i] != layer {
			t.Fatalf("FL layer %d = %016x%016x, want %016x%016x", i, s.layers[i].left, s.layers[i].right, layer.left, layer.right)
		}
	}
	if s.after != kb.rotate(111) {
		t.Fatal("postwhitening is not KB <<< 111")
	}
}

func assertReversedSubkeys(t *testing.T, enc, dec schedule) {
	t.Helper()
	if dec.before != enc.after || dec.after != enc.before {
		t.Fatal("decryption whitening is not the encryption whitening swapped")
	}
	for i := range enc.rounds {
		if dec.rounds[i] != enc.rounds[len(enc.rounds)-1-i] {
			t.Fatalf("decryption round key %d is not the reversed encryption key", i+1)
		}
	}
	for i := range enc.layers {
		swapped := word128{enc.layers[i].right, enc.layers[i].left}
		if dec.layers[len(enc.layers)-1-i] != swapped {
			t.Fatalf("decryption FL layer %d does not swap ke halves in reverse order", i+1)
		}
	}
}

func assertPairs(t *testing.T, rounds []uint64, pairs []word128) {
	t.Helper()
	if len(rounds) < len(pairs)*2 {
		t.Fatalf("have %d round keys, need %d", len(rounds), len(pairs)*2)
	}
	for i, pair := range pairs {
		if rounds[2*i] != pair.left || rounds[2*i+1] != pair.right {
			t.Fatalf("subkey pair %d = %016x %016x, want %016x %016x", i+1, rounds[2*i], rounds[2*i+1], pair.left, pair.right)
		}
	}
}

func TestRejectsBadSizes(t *testing.T) {
	var c Cipher
	if c.BlockSize() != 16 {
		t.Fatalf("block size = %d", c.BlockSize())
	}
	if err := c.SetKey(bytes.Repeat([]byte{1}, 15)); err == nil {
		t.Fatal("15-byte key was accepted")
	}
	if _, err := c.EncryptBlock(make([]byte, 16)); err == nil {
		t.Fatal("encryption without a key succeeded")
	}
	if err := c.SetKey(bytes.Repeat([]byte{1}, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EncryptBlock(make([]byte, 15)); err == nil {
		t.Fatal("15-byte block was accepted")
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
