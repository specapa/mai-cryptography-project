package symmetric

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"testing"
)

func TestMapParallelReportsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := mapParallel(ctx, [][]byte{{1}}, func(data []byte) ([]byte, error) {
		return data, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled processing returned %v", err)
	}
}

func TestSP80038AModes(t *testing.T) {
	const iv = "000102030405060708090a0b0c0d0e0f"
	tests := []struct {
		mode           CipherMode
		iv, ciphertext string
	}{
		{ECB, "", "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"},
		{CBC, iv, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"},
		{CFB, iv, "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"},
		{OFB, iv, "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"},
		{CTR, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"},
	}
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	plain, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
	for _, test := range tests {
		t.Run(test.mode.String(), func(t *testing.T) {
			iv, _ := hex.DecodeString(test.iv)
			expected, _ := hex.DecodeString(test.ciphertext)
			c, err := NewSymmetricContext(&aesReference{}, key, test.mode, PKCS7, iv)
			if err != nil {
				t.Fatal(err)
			}
			encrypted, err := c.encryptBlocks(context.Background(), splitBlocks(plain, aes.BlockSize))
			if err != nil || !bytes.Equal(joinBlocks(encrypted), expected) {
				t.Fatalf("encrypt = %x, %v; want %x", joinBlocks(encrypted), err, expected)
			}
			decrypted, err := c.decryptBlocks(context.Background(), splitBlocks(expected, aes.BlockSize))
			if err != nil || !bytes.Equal(joinBlocks(decrypted), plain) {
				t.Fatalf("decrypt = %x, %v; want %x", joinBlocks(decrypted), err, plain)
			}
		})
	}
}

// AES is only used to verify the mode implementations against Appendix F.
type aesReference struct{ cipher.Block }

func (*aesReference) BlockSize() int { return aes.BlockSize }

func (a *aesReference) SetKey(key []byte) error {
	var err error
	a.Block, err = aes.NewCipher(key)
	return err
}

func (a *aesReference) EncryptBlock(block []byte) ([]byte, error) {
	result := make([]byte, aes.BlockSize)
	a.Encrypt(result, block)
	return result, nil
}

func (a *aesReference) DecryptBlock(block []byte) ([]byte, error) {
	result := make([]byte, aes.BlockSize)
	a.Decrypt(result, block)
	return result, nil
}
