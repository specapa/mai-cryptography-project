package camellia

import (
	"encoding/binary"
	"errors"
	"math/bits"

	"mai-cryptography-project/internal/symmetric"
)

const blockSize = 16

var _ symmetric.SymmetricAlgorithm = (*Cipher)(nil)

type word128 struct{ left, right uint64 }

func (w word128) rotate(n uint) word128 {
	if n >= 64 {
		w.left, w.right = w.right, w.left
		n -= 64
	}
	return word128{
		w.left<<n | w.right>>(64-n),
		w.right<<n | w.left>>(64-n),
	}
}

type schedule struct {
	before, after word128
	rounds        []uint64
	layers        []word128
}

type Cipher struct {
	encryption, decryption schedule
}

func (c *Cipher) BlockSize() int { return blockSize }

func (c *Cipher) SetKey(key []byte) error {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return errors.New("camellia: key must have 16, 24 or 32 bytes")
	}
	kl := word128{binary.BigEndian.Uint64(key), binary.BigEndian.Uint64(key[8:])}
	var kr word128
	if len(key) >= 24 {
		kr.left = binary.BigEndian.Uint64(key[16:])
		kr.right = ^kr.left
	}
	if len(key) == 32 {
		kr.right = binary.BigEndian.Uint64(key[24:])
	}

	left, right := kl.left^kr.left, kl.right^kr.right
	right ^= f(left, 0xA09E667F3BCC908B)
	left ^= f(right, 0xB67AE8584CAA73B2)
	left ^= kl.left
	right ^= kl.right
	right ^= f(left, 0xC6EF372FE94F82BE)
	left ^= f(right, 0x54FF53A5F1D36F1C)
	ka := word128{left, right}
	if len(key) == 16 {
		c.encryption = shortSchedule(kl, ka)
	} else {
		left, right = ka.left^kr.left, ka.right^kr.right
		right ^= f(left, 0x10E527FADE682D1D)
		left ^= f(right, 0xB05688C2B3E6C1FD)
		c.encryption = longSchedule(kl, kr, ka, word128{left, right})
	}
	c.decryption = c.encryption.reverse()
	return nil
}

func appendPairs(keys []uint64, pairs ...word128) []uint64 {
	for _, pair := range pairs {
		keys = append(keys, pair.left, pair.right)
	}
	return keys
}

func shortSchedule(kl, ka word128) schedule {
	rounds := appendPairs(make([]uint64, 0, 18), ka, kl.rotate(15), ka.rotate(15), kl.rotate(45))
	rounds = append(rounds, ka.rotate(45).left, kl.rotate(60).right)
	rounds = appendPairs(rounds, ka.rotate(60), kl.rotate(94), ka.rotate(94), kl.rotate(111))
	return schedule{kl, ka.rotate(111), rounds, []word128{ka.rotate(30), kl.rotate(77)}}
}

func longSchedule(kl, kr, ka, kb word128) schedule {
	rounds := appendPairs(make([]uint64, 0, 24),
		kb, kr.rotate(15), ka.rotate(15),
		kb.rotate(30), kl.rotate(45), ka.rotate(45),
		kr.rotate(60), kb.rotate(60), kl.rotate(77),
		kr.rotate(94), ka.rotate(94), kl.rotate(111),
	)
	return schedule{kl, kb.rotate(111), rounds, []word128{kr.rotate(30), kl.rotate(60), ka.rotate(77)}}
}

func (s schedule) reverse() schedule {
	reversed := schedule{s.after, s.before, make([]uint64, len(s.rounds)), make([]word128, len(s.layers))}
	for i, key := range s.rounds {
		reversed.rounds[len(s.rounds)-1-i] = key
	}
	for i, pair := range s.layers {
		reversed.layers[len(s.layers)-1-i] = word128{pair.right, pair.left}
	}
	return reversed
}

func (c *Cipher) EncryptBlock(block []byte) ([]byte, error) {
	return c.encryption.apply(block)
}

func (c *Cipher) DecryptBlock(block []byte) ([]byte, error) {
	return c.decryption.apply(block)
}

func (s schedule) apply(block []byte) ([]byte, error) {
	if len(block) != blockSize {
		return nil, errors.New("camellia: block must have 16 bytes")
	}
	if len(s.rounds) == 0 {
		return nil, errors.New("camellia: key is not set")
	}
	left := binary.BigEndian.Uint64(block) ^ s.before.left
	right := binary.BigEndian.Uint64(block[8:]) ^ s.before.right
	for group := 0; group <= len(s.layers); group++ {
		keys := s.rounds[group*6 : (group+1)*6]
		for i := 0; i < len(keys); i += 2 {
			right ^= f(left, keys[i])
			left ^= f(right, keys[i+1])
		}
		if group < len(s.layers) {
			layer := s.layers[group]
			left = fl(left, layer.left)
			right = flInverse(right, layer.right)
		}
	}
	out := make([]byte, blockSize)
	binary.BigEndian.PutUint64(out, right^s.after.left)
	binary.BigEndian.PutUint64(out[8:], left^s.after.right)
	return out, nil
}

func fl(value, key uint64) uint64 {
	left, right := uint32(value>>32), uint32(value)
	right ^= bits.RotateLeft32(left&uint32(key>>32), 1)
	left ^= right | uint32(key)
	return uint64(left)<<32 | uint64(right)
}

func flInverse(value, key uint64) uint64 {
	left, right := uint32(value>>32), uint32(value)
	left ^= right | uint32(key)
	right ^= bits.RotateLeft32(left&uint32(key>>32), 1)
	return uint64(left)<<32 | uint64(right)
}

func f(value, key uint64) uint64 {
	x := value ^ key
	t1 := sbox[byte(x>>56)]
	t2 := bits.RotateLeft8(sbox[byte(x>>48)], 1)
	t3 := bits.RotateLeft8(sbox[byte(x>>40)], -1)
	t4 := sbox[bits.RotateLeft8(byte(x>>32), 1)]
	t5 := bits.RotateLeft8(sbox[byte(x>>24)], 1)
	t6 := bits.RotateLeft8(sbox[byte(x>>16)], -1)
	t7 := sbox[bits.RotateLeft8(byte(x>>8), 1)]
	t8 := sbox[byte(x)]
	result := [8]byte{
		t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
		t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
		t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
		t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
		t1 ^ t2 ^ t6 ^ t7 ^ t8,
		t2 ^ t3 ^ t5 ^ t7 ^ t8,
		t3 ^ t4 ^ t5 ^ t6 ^ t8,
		t1 ^ t4 ^ t5 ^ t6 ^ t7,
	}
	return binary.BigEndian.Uint64(result[:])
}

var sbox = [256]byte{
	112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
	35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
	134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
	166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
	139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
	223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
	20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
	254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
	170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
	16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
	135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
	82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
	233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
	120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
	114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
	64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
}
