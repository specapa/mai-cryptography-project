package chat

import (
	"errors"

	"mai-cryptography-project/internal/camellia"
	"mai-cryptography-project/internal/macguffin"
	"mai-cryptography-project/internal/symmetric"
)

const (
	ChunkSize = 32 * 1024
	MaxChunks = 1024
)

type Options struct {
	Algorithm string
	Mode      symmetric.CipherMode
	Padding   symmetric.PaddingMode
}

func (o Options) Cipher() (symmetric.SymmetricAlgorithm, error) {
	if o.Mode < symmetric.ECB || o.Mode > symmetric.RandomDelta ||
		o.Padding < symmetric.Zeros || o.Padding > symmetric.ISO10126 {
		return nil, errors.New("неизвестный режим шифрования или набивки")
	}
	switch o.Algorithm {
	case "Camellia":
		return &camellia.Cipher{}, nil
	case "MacGuffin":
		return &macguffin.Cipher{}, nil
	default:
		return nil, errors.New("неизвестный алгоритм шифрования")
	}
}

type Credentials struct{ Login, Password string }

type Contact struct{ Login, State string }

type Room struct {
	ID            int64
	Peer          string
	Options       Options
	Session       string
	Connected     bool
	PeerConnected bool
	PeerPublic    []byte
}

type Fragment struct {
	ID             string
	Session        string
	Index, Count   int
	IV, Ciphertext []byte
}

func (f Fragment) Validate(o Options) bool {
	cipher, err := o.Cipher()
	if err != nil {
		return false
	}
	block := cipher.BlockSize()
	ivSize := block
	if o.Mode == symmetric.ECB {
		ivSize = 0
	}
	return len(f.ID) == 32 && f.Index >= 0 && f.Index < f.Count && f.Count <= MaxChunks &&
		len(f.IV) == ivSize && len(f.Ciphertext) > 0 && len(f.Ciphertext) <= 64*1024 &&
		len(f.Ciphertext)%block == 0
}

type Part struct {
	Name, Kind string
	Data       []byte
}

type Delivery struct {
	Sender, Receipt string
	Fragment        Fragment
}
