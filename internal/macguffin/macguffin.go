package macguffin

import (
	"encoding/binary"
	"errors"

	"mai-cryptography-project/internal/symmetric"
)

const blockSize = 8

var _ symmetric.SymmetricAlgorithm = (*Cipher)(nil)

type Cipher struct {
	roundKeys [32][3]uint16
	keyed     bool
}

func (c *Cipher) BlockSize() int { return blockSize }

func (c *Cipher) SetKey(key []byte) error {
	if len(key) != 16 {
		return errors.New("macguffin: key must have 16 bytes")
	}
	c.roundKeys = [32][3]uint16{}
	for offset := 0; offset < len(key); offset += blockSize {
		left, a, b, d := readBlock(key[offset:])
		for round := range c.roundKeys {
			left, a, b, d = c.encrypt(left, a, b, d)
			c.roundKeys[round][0] ^= left
			c.roundKeys[round][1] ^= a
			c.roundKeys[round][2] ^= b
		}
	}
	c.keyed = true
	return nil
}

func (c *Cipher) EncryptBlock(block []byte) ([]byte, error) {
	if err := c.validate(block); err != nil {
		return nil, err
	}
	left, a, b, d := c.encrypt(readBlock(block))
	return writeBlock(left, a, b, d), nil
}

func (c *Cipher) DecryptBlock(block []byte) ([]byte, error) {
	if err := c.validate(block); err != nil {
		return nil, err
	}
	left, a, b, d := readBlock(block)
	for i := len(c.roundKeys) - 1; i >= 0; i-- {
		key := c.roundKeys[i]
		left, a, b, d = d^transform(left^key[0], a^key[1], b^key[2]), left, a, b
	}
	return writeBlock(left, a, b, d), nil
}

func (c *Cipher) validate(block []byte) error {
	if len(block) != blockSize {
		return errors.New("macguffin: block must have 8 bytes")
	}
	if !c.keyed {
		return errors.New("macguffin: key is not set")
	}
	return nil
}

func (c *Cipher) encrypt(left, a, b, d uint16) (uint16, uint16, uint16, uint16) {
	for _, key := range c.roundKeys {
		left, a, b, d = a, b, d, left^transform(a^key[0], b^key[1], d^key[2])
	}
	return left, a, b, d
}

func readBlock(block []byte) (uint16, uint16, uint16, uint16) {
	return binary.LittleEndian.Uint16(block), binary.LittleEndian.Uint16(block[2:]),
		binary.LittleEndian.Uint16(block[4:]), binary.LittleEndian.Uint16(block[6:])
}

func writeBlock(left, a, b, d uint16) []byte {
	out := make([]byte, blockSize)
	for i, word := range [4]uint16{left, a, b, d} {
		binary.LittleEndian.PutUint16(out[i*2:], word)
	}
	return out
}

func transform(a, b, c uint16) uint16 {
	var result uint16
	for i, positions := range inputBits {
		index := (a>>positions[0])&1 | ((a>>positions[1])&1)<<1 |
			((b>>positions[2])&1)<<2 | ((b>>positions[3])&1)<<3 |
			((c>>positions[4])&1)<<4 | ((c>>positions[5])&1)<<5
		result |= uint16(sboxes[i][index]) << (2 * i)
	}
	return result
}

var inputBits = [8][6]uint{
	{2, 5, 6, 9, 11, 13}, {1, 4, 7, 10, 8, 14},
	{3, 6, 8, 13, 0, 15}, {12, 14, 1, 2, 4, 10},
	{0, 10, 3, 14, 6, 12}, {7, 8, 12, 15, 1, 5},
	{9, 15, 5, 11, 2, 7}, {11, 13, 0, 4, 3, 9},
}

var sboxes = [8][64]byte{
	{
		2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1,
		1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
		0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1,
		3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3,
	},
	{
		3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2,
		3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
		0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0,
		1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3,
	},
	{
		2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2,
		1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
		3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1,
		3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2,
	},
	{
		1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1,
		1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
		2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2,
		3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2,
	},
	{
		0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1,
		2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
		0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3,
		3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1,
	},
	{
		2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1,
		0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
		3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2,
		1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3,
	},
	{
		0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2,
		1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
		1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1,
		2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2,
	},
	{
		3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0,
		2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
		1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3,
		0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3,
	},
}
