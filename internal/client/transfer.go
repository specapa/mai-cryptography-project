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
	ID, Session, Name, Direction string
	Updated                      int64
	Room                         int64
	Stage                        string
	Done, Total                  int
	Error                        string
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
	resume             chan struct{}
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
	if conn.resume != nil {
		close(conn.resume)
		conn.resume = nil
	}
	if conn.receiving != nil {
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	conn.receiving = cancel
	go func() {
		defer cancel()
		err := t.receive(ctx, id, conn)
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
	t.mu.Lock()
	if conn := t.rooms[id]; conn != nil {
		if conn.receiving != nil {
			conn.receiving()
			conn.receiving = nil
		}
		if conn.sending != nil {
			conn.sending()
		}
	}
	t.mu.Unlock()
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
	if stage == "receive" && conn.receiving != nil && conn.resume == nil {
		conn.resume = make(chan struct{})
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

func (t *Transfer) Send(id int64, part chat.Part) (result error) {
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
	attempted := false
	outgoing := Progress{Room: id, ID: msgID, Session: room.Session, Name: part.Name, Direction: "out", Total: count}
	defer func() {
		switch {
		case result == nil:
			outgoing.Stage = "sent"
		case errors.Is(result, context.Canceled):
			outgoing.Stage = "stopped"
		default:
			outgoing.Stage = "failed"
		}
		t.progress(outgoing)
	}()
	defer func() {
		if sent || !attempted {
			return
		}
		cleanup, cancel := context.WithTimeout(t.ctx, 8*time.Second)
		defer cancel()
		fragment := chat.Fragment{ID: msgID, Session: room.Session, Count: 1}
		if err := retryControl(cleanup, func(attempt context.Context) error {
			return t.sendPart(attempt, room, key, fragment, chat.Part{Kind: "cancel"})
		}); err != nil && t.ctx.Err() == nil {
			outgoing.Error = "Не удалось сообщить собеседнику об отмене отправки."
		}
	}()

	outgoing.Stage = "encrypt"
	t.progress(outgoing)
	for index := 0; index < count; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		start := index * chat.ChunkSize
		end := min(start+chat.ChunkSize, len(part.Data))
		chunk := chat.Part{Name: part.Name, Kind: part.Kind, Data: part.Data[start:end]}
		fragment := chat.Fragment{ID: msgID, Session: room.Session, Index: index, Count: count}
		if err := t.sendPart(ctx, room, key, fragment, chunk); err != nil {
			var uncertain *publishError
			attempted = attempted || errors.As(err, &uncertain)
			return err
		}
		attempted = true
	}
	sent = true
	return t.History.store(id, msgID, t.user, part)
}

func roomKey(pair *dh.KeyPair, room chat.Room, sender string) ([]byte, error) {
	info := fmt.Sprintf("mai-chat-v1/%d/%s/%s/%s/%d/%d",
		room.ID, room.Session, sender, room.Options.Algorithm, room.Options.Mode, room.Options.Padding)
	return pair.DeriveKey(room.PeerPublic, info, 16)
}

type publishError struct{ error }

func (e *publishError) Unwrap() error { return e.error }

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
	p := Progress{Room: room.ID, Session: room.Session, ID: fragment.ID, Name: part.Name, Direction: "out", Stage: "send", Done: fragment.Index, Total: fragment.Count}
	if part.Kind != "cancel" {
		t.progress(p)
	}
	publishCtx := ctx
	if part.Kind != "cancel" {
		if err := ctx.Err(); err != nil {
			return err
		}
		publishCtx = t.ctx
	}
	if err := t.API.send(publishCtx, room.ID, fragment); err != nil {
		return &publishError{err}
	}
	if part.Kind != "cancel" && fragment.Index+1 < fragment.Count {
		p.Stage = "encrypt"
		p.Done++
		t.progress(p)
	}
	return nil
}

func (t *Transfer) waitForResume(ctx context.Context, id int64, conn *connection) error {
	for ctx.Err() == nil {
		t.mu.Lock()
		resume := conn.resume
		t.mu.Unlock()
		if resume == nil {
			return ctx.Err()
		}
		t.progress(Progress{Room: id, Stage: "paused"})
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resume:
		}
	}
	return ctx.Err()
}

func (t *Transfer) receive(ctx context.Context, id int64, conn *connection) error {
	for ctx.Err() == nil {
		if err := t.waitForResume(ctx, id, conn); err != nil {
			return err
		}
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
		if err := t.waitForResume(ctx, id, conn); err != nil {
			return err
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
		if err := t.receivePart(ctx, room, conn.key, delivery); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			t.progress(Progress{Room: id, ID: delivery.Fragment.ID, Session: room.Session, Direction: "in", Stage: "failed", Error: err.Error()})
			if !pause(ctx) {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func (t *Transfer) receivePart(ctx context.Context, room chat.Room, pair *dh.KeyPair, delivery chat.Delivery) error {
	f := delivery.Fragment
	p := Progress{Room: room.ID, ID: f.ID, Direction: "in", Session: room.Session, Stage: "receive", Done: f.Index + 1, Total: f.Count}
	if f.Count > 1 {
		t.progress(p)
	}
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
	if f.Count > 1 {
		p.Stage = "decrypt"
		t.progress(p)
	}
	var body []byte
	var part chat.Part
	if err := cipher.DecryptContext(ctx, f.Ciphertext, &body); err != nil {
		return err
	}
	err = json.Unmarshal(body, &part)
	if err != nil || len(part.Data) > chat.ChunkSize || (part.Kind != "text" && part.Kind != "file" && part.Kind != "cancel") {
		_ = t.ack(ctx, room.ID, delivery.Receipt)
		return errors.New("Повреждён фрагмент сообщения")
	}
	received, err := t.History.accept(room.ID, f.ID, delivery.Sender, room.Session, f.Index, f.Count, part)
	if err != nil {
		return err
	}
	p.Name = part.Name
	p.Done = received
	p.Updated = time.Now().UnixMilli()
	switch {
	case received == alreadyHandled:
		p.Stage = "duplicate"
	case part.Kind == "cancel":
		p.Stage = "cancelled"
	case received == f.Count:
		p.Stage = "complete"
	default:
		p.Stage = "receive"
	}
	t.progress(p)
	if err := t.ack(ctx, room.ID, delivery.Receipt); err != nil && ctx.Err() == nil {
		t.progress(Progress{Room: room.ID, Stage: "ack", Error: "Не удалось подтвердить доставку. Возможна задержка получения."})
	}
	return ctx.Err()
}

func retryControl(ctx context.Context, call func(context.Context) error) error {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := call(attemptCtx)
		cancel()
		var response apiError
		if err == nil || attempt == 2 || (errors.As(err, &response) && response.status < 500 && response.status != 408 && response.status != 429) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 200 * time.Millisecond):
		}
	}
}

func (t *Transfer) ack(ctx context.Context, room int64, receipt string) error {
	return retryControl(ctx, func(attempt context.Context) error { return t.API.ack(attempt, room, receipt) })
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
