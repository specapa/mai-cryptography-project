package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/dh"
	"mai-cryptography-project/internal/symmetric"
)

type Progress struct {
	Room        int64
	Stage       string
	Done, Total int
	Error       string
}

type Transfer struct {
	ctx      context.Context
	API      *API
	History  *History
	user     string
	progress func(Progress)
	mu       sync.Mutex
	rooms    map[int64]*connection
	sequence atomic.Uint64
}

type connection struct {
	key                *dh.KeyPair
	receiving, sending context.CancelFunc
}

func NewTransfer(ctx context.Context, api *API, history *History, user string, progress func(Progress)) *Transfer {
	return &Transfer{ctx: ctx, API: api, History: history, user: user, progress: progress, rooms: make(map[int64]*connection)}
}

func (t *Transfer) Join(id int64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if conn := t.rooms[id]; conn != nil {
		t.startReceiver(id, conn)
		return nil
	}
	key, err := dh.GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := t.API.Join(t.ctx, id, key.Public()); err != nil {
		return err
	}
	conn := &connection{key: key}
	t.rooms[id] = conn
	t.startReceiver(id, conn)
	return nil
}

func (t *Transfer) startReceiver(id int64, conn *connection) {
	if conn.receiving != nil {
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	conn.receiving = cancel
	go func() {
		err := t.receive(ctx, id, conn.key)
		t.mu.Lock()
		if ctx.Err() == nil && t.rooms[id] == conn {
			conn.receiving = nil
			delete(t.rooms, id)
		}
		t.mu.Unlock()
		if err != nil && ctx.Err() == nil {
			t.progress(Progress{Room: id, Stage: "receive", Error: err.Error()})
		}
	}()
}

func (t *Transfer) Leave(id int64, both, closeRoom bool) error {
	t.Cancel(id, "receive")
	t.Cancel(id, "send")
	var err error
	if closeRoom {
		err = t.API.Close(t.ctx, id)
	} else {
		err = t.API.Leave(t.ctx, id, both)
	}
	if err == nil {
		t.mu.Lock()
		delete(t.rooms, id)
		t.mu.Unlock()
	}
	return err
}

func (t *Transfer) Cancel(id int64, stage string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	conn := t.rooms[id]
	if conn == nil {
		return
	}
	if stage == "receive" && conn.receiving != nil {
		conn.receiving()
		conn.receiving = nil
	}
	if stage == "send" && conn.sending != nil {
		conn.sending()
	}
}

func (t *Transfer) Disconnect() {
	t.mu.Lock()
	rooms := make([]int64, 0, len(t.rooms))
	for id := range t.rooms {
		rooms = append(rooms, id)
	}
	clear(t.rooms)
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, id := range rooms {
		_ = t.API.Leave(ctx, id, false)
	}
}

func (t *Transfer) Send(id int64, part chat.Part) error {
	if len(part.Data) > chat.ChunkSize*chat.MaxChunks {
		return errors.New("Размер файла превышает 32 МиБ")
	}
	t.mu.Lock()
	conn := t.rooms[id]
	if conn == nil || conn.sending != nil {
		t.mu.Unlock()
		return errors.New("Подключитесь к чату или дождитесь окончания текущей отправки")
	}
	ctx, cancel := context.WithCancel(t.ctx)
	conn.sending = cancel
	t.mu.Unlock()
	defer func() {
		cancel()
		t.mu.Lock()
		conn.sending = nil
		t.mu.Unlock()
	}()

	room, err := t.API.Room(ctx, id)
	if err != nil {
		return err
	}
	if !room.Connected || !room.PeerConnected {
		return errors.New("Дождитесь подключения собеседника")
	}
	key, err := roomKey(conn.key, room, t.user)
	if err != nil {
		return err
	}
	var identifier [16]byte
	_, _ = rand.Read(identifier[:])
	msgID := hex.EncodeToString(identifier[:])
	count := max(1, (len(part.Data)+chat.ChunkSize-1)/chat.ChunkSize)
	sent := false
	published := 0
	defer func() {
		if sent || published == 0 {
			return
		}
		cleanup, cancel := context.WithTimeout(t.ctx, 3*time.Second)
		defer cancel()
		fragment := chat.Fragment{ID: msgID, Session: room.Session, Count: 1}
		_ = t.sendPart(cleanup, room, key, fragment, chat.Part{Kind: "cancel"})
	}()

	t.progress(Progress{Room: id, Stage: "encrypt", Total: count})
	t.progress(Progress{Room: id, Stage: "send", Total: count})
	for index := 0; index < count; index++ {
		start := index * chat.ChunkSize
		end := min(start+chat.ChunkSize, len(part.Data))
		chunk := chat.Part{Name: part.Name, Kind: part.Kind, Data: part.Data[start:end]}
		fragment := chat.Fragment{ID: msgID, Session: room.Session, Index: index, Count: count}
		if err := t.sendPart(ctx, room, key, fragment, chunk); err != nil {
			return err
		}
		published++
	}
	sent = true
	return t.History.store(id, msgID, t.user, part)
}

func roomKey(pair *dh.KeyPair, room chat.Room, sender string) ([]byte, error) {
	info := fmt.Sprintf("mai-chat-v1/%d/%s/%s/%s/%d/%d",
		room.ID, room.Session, sender, room.Options.Algorithm, room.Options.Mode, room.Options.Padding)
	return pair.DeriveKey(room.PeerPublic, info, 16)
}

func (t *Transfer) sendPart(ctx context.Context, room chat.Room, key []byte, fragment chat.Fragment, part chat.Part) error {
	algorithm, err := room.Options.Cipher()
	if err != nil {
		return err
	}
	switch room.Options.Mode {
	case symmetric.ECB:
	case symmetric.CTR, symmetric.OFB:
		fragment.IV = make([]byte, algorithm.BlockSize())
		sequence := t.sequence.Add(1)
		if sequence >= 1<<48 {
			return errors.New("Исчерпан диапазон IV")
		}
		binary.BigEndian.PutUint64(fragment.IV[len(fragment.IV)-8:], sequence<<16)
	default:
		fragment.IV = make([]byte, algorithm.BlockSize())
		_, _ = rand.Read(fragment.IV)
	}
	cipher, err := symmetric.NewSymmetricContext(algorithm, key, room.Options.Mode, room.Options.Padding, fragment.IV)
	if err != nil {
		return err
	}
	body, err := json.Marshal(part)
	if err != nil {
		return err
	}
	if err := cipher.EncryptContext(ctx, body, &fragment.Ciphertext); err != nil {
		return err
	}
	if part.Kind != "cancel" {
		t.progress(Progress{Room: room.ID, Stage: "encrypt", Done: fragment.Index + 1, Total: fragment.Count})
	}
	if err := t.API.send(ctx, room.ID, fragment); err != nil {
		return err
	}
	if part.Kind != "cancel" {
		t.progress(Progress{Room: room.ID, Stage: "send", Done: fragment.Index + 1, Total: fragment.Count})
	}
	return nil
}

func (t *Transfer) receive(ctx context.Context, id int64, pair *dh.KeyPair) error {
	for ctx.Err() == nil {
		room, err := t.API.Room(ctx, id)
		if err != nil {
			if stop := terminal(err); stop {
				return err
			}
			if !pause(ctx) {
				return ctx.Err()
			}
			continue
		}
		if !room.Connected {
			return errors.New("Вы отключены от чата")
		}
		if !room.PeerConnected {
			if !pause(ctx) {
				return ctx.Err()
			}
			continue
		}
		delivery, err := t.API.receive(ctx, room)
		if err != nil {
			if terminal(err) {
				return err
			}
			if !pause(ctx) {
				return ctx.Err()
			}
			continue
		}
		if delivery.Receipt == "" {
			continue
		}
		if err := t.receivePart(ctx, room, pair, delivery); err != nil {
			t.progress(Progress{Room: id, Stage: "decrypt", Error: err.Error()})
			if !pause(ctx) {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func (t *Transfer) receivePart(ctx context.Context, room chat.Room, pair *dh.KeyPair, delivery chat.Delivery) error {
	f := delivery.Fragment
	t.progress(Progress{Room: room.ID, Stage: "receive", Done: f.Index + 1, Total: f.Count})
	key, err := roomKey(pair, room, delivery.Sender)
	if err != nil {
		return err
	}
	algorithm, err := room.Options.Cipher()
	if err != nil {
		return err
	}
	cipher, err := symmetric.NewSymmetricContext(algorithm, key, room.Options.Mode, room.Options.Padding, f.IV)
	if err != nil {
		return err
	}
	var body []byte
	var part chat.Part
	if err := cipher.DecryptContext(ctx, f.Ciphertext, &body); err != nil {
		return err
	}
	err = json.Unmarshal(body, &part)
	if err != nil || len(part.Data) > chat.ChunkSize || (part.Kind != "text" && part.Kind != "file" && part.Kind != "cancel") {
		_ = t.API.ack(ctx, room.ID, delivery.Receipt)
		return errors.New("Повреждён фрагмент сообщения")
	}
	received, err := t.History.accept(room.ID, f.ID, delivery.Sender, f.Index, f.Count, part)
	if err != nil {
		return err
	}
	t.progress(Progress{Room: room.ID, Stage: "decrypt", Done: received, Total: f.Count})
	return t.API.ack(ctx, room.ID, delivery.Receipt)
}

func terminal(err error) bool {
	var response apiError
	return errors.As(err, &response) && (response.status == 401 || response.status == 404)
}

func pause(ctx context.Context) bool {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
