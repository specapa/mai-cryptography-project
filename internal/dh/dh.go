// Package dh adapts the key exchange from lab_4 to the fixed RFC 7919 group.
package dh

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
)

const PublicSize = 256

// ffdhe2048 modulus, RFC 7919 Appendix A.1.
const modulusHex = "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
	"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
	"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
	"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
	"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
	"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
	"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
	"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
	"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
	"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
	"886B423861285C97FFFFFFFFFFFFFFFF"

var (
	modulus, _       = new(big.Int).SetString(modulusHex, 16)
	generator        = big.NewInt(2)
	lastPublic       = new(big.Int).Sub(modulus, big.NewInt(2))
	groupOrder       = new(big.Int).Rsh(modulus, 1)
	privateSpan      = new(big.Int).Sub(groupOrder, big.NewInt(2))
	ErrInvalidPublic = errors.New("dh: invalid peer public key")
)

type KeyPair struct {
	private *big.Int
	public  *big.Int
}

func GenerateKeyPair() (*KeyPair, error) {
	private, err := rand.Int(rand.Reader, privateSpan)
	if err != nil {
		return nil, err
	}
	private.Add(private, generator)
	public := new(big.Int).Exp(generator, private, modulus)
	return &KeyPair{private, public}, nil
}

func (k *KeyPair) Public() []byte {
	return k.public.FillBytes(make([]byte, PublicSize))
}

func parsePublic(encoded []byte) (*big.Int, error) {
	if len(encoded) != PublicSize {
		return nil, ErrInvalidPublic
	}
	public := new(big.Int).SetBytes(encoded)
	if public.Cmp(generator) < 0 || public.Cmp(lastPublic) > 0 {
		return nil, ErrInvalidPublic
	}
	return public, nil
}

func ValidatePublic(encoded []byte) error {
	_, err := parsePublic(encoded)
	return err
}

func (k *KeyPair) DeriveKey(encoded []byte, info string, size int) ([]byte, error) {
	peer, err := parsePublic(encoded)
	if err != nil {
		return nil, err
	}
	shared := new(big.Int).Exp(peer, k.private, modulus)
	if shared.Cmp(big.NewInt(1)) <= 0 {
		return nil, ErrInvalidPublic
	}
	return hkdf.Key(sha256.New, shared.FillBytes(make([]byte, PublicSize)), nil, info, size)
}
