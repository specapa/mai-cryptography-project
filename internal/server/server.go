package server

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/dh"
)

type loginSession struct {
	user    string
	expires time.Time
}

type liveRoom struct {
	id      string
	keys    map[string][]byte
	pending map[string]inFlight
}

type Server struct {
	db     *sql.DB
	broker *broker
	limits *rateLimits
	mu     sync.Mutex
	tokens map[string]loginSession
	live   map[int64]*liveRoom
}

func initStore(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS users(login TEXT PRIMARY KEY, password BLOB NOT NULL);
		CREATE TABLE IF NOT EXISTS contacts(sender TEXT NOT NULL, recipient TEXT NOT NULL,
			accepted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(sender,recipient));
		CREATE TABLE IF NOT EXISTS rooms(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
			contact TEXT NOT NULL, algorithm TEXT NOT NULL, mode INTEGER NOT NULL, padding INTEGER NOT NULL);`)
	return err
}

func New(db *sql.DB, amqpURL string) (*Server, error) {
	if err := initStore(db); err != nil {
		return nil, err
	}
	broker, err := openBroker(amqpURL)
	if err != nil {
		return nil, err
	}
	return &Server{
		db: db, broker: broker, limits: newRateLimits(),
		tokens: make(map[string]loginSession), live: make(map[int64]*liveRoom),
	}, nil
}

func (s *Server) Close() error { return s.broker.conn.Close() }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /contacts", s.authorize(s.contacts))
	mux.HandleFunc("POST /contacts", s.authorize(s.requestContact))
	mux.HandleFunc("POST /contacts/{login}/{action}", s.authorize(s.updateContact))
	mux.HandleFunc("GET /rooms", s.authorize(s.rooms))
	mux.HandleFunc("POST /rooms", s.authorize(s.createRoom))
	mux.HandleFunc("POST /rooms/{room}/join", s.authorize(s.join))
	mux.HandleFunc("POST /rooms/{room}/leave", s.authorize(s.leave))
	mux.HandleFunc("DELETE /rooms/{room}", s.authorize(s.closeRoom))
	mux.HandleFunc("POST /rooms/{room}/fragments", s.authorize(s.send))
	mux.HandleFunc("GET /rooms/{room}/fragments", s.authorize(s.receive))
	mux.HandleFunc("POST /rooms/{room}/ack/{receipt}", s.authorize(s.ack))
	return mux
}

func (s *Server) authorize(handler func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		s.mu.Lock()
		session, exists := s.tokens[token]
		if exists && time.Now().After(session.expires) {
			delete(s.tokens, token)
			exists = false
		}
		s.mu.Unlock()
		if !ok || !exists {
			fail(w, 401, "Войдите в систему")
			return
		}
		handler(w, r, session.user)
	}
}

func randomID() string {
	var value [16]byte
	_, _ = rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

func decode(w http.ResponseWriter, r *http.Request, destination any) bool {
	reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024))
	reader.DisallowUnknownFields()
	if reader.Decode(destination) != nil || reader.Decode(new(any)) != io.EOF {
		fail(w, 400, "Некорректный запрос")
		return false
	}
	return true
}

func reply(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func fail(w http.ResponseWriter, status int, message string) {
	http.Error(w, message, status)
}

func (s *Server) roomView(room roomRecord, user string) chat.Room {
	view := chat.Room{ID: room.ID, Options: room.Options, Peer: room.peer(user)}
	if live := s.live[room.ID]; live != nil {
		view.Session = live.id
		_, view.Connected = live.keys[user]
		view.PeerPublic, view.PeerConnected = live.keys[view.Peer]
	}
	return view
}

func (s *Server) accessRoom(w http.ResponseWriter, r *http.Request, user string) (roomRecord, bool) {
	room, err := s.readRoom(r, user)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "Чат не найден")
	} else if err != nil {
		fail(w, 500, "Ошибка чтения чата")
	}
	return room, err == nil
}

func (s *Server) rotate(room roomRecord, live *liveRoom) {
	if live.id != "" {
		for _, user := range []string{room.Owner, room.Contact} {
			if pending, ok := live.pending[user]; ok {
				_ = pending.message.Nack(false, false)
			}
			s.broker.delete(live.id, user)
		}
	}
	live.id = randomID()
	clear(live.pending)
}

func (s *Server) join(w http.ResponseWriter, r *http.Request, user string) {
	var input struct{ Public []byte }
	if !decode(w, r, &input) {
		return
	}
	if err := dh.ValidatePublic(input.Public); err != nil {
		fail(w, 400, "Некорректный публичный ключ")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return
	}
	live := s.live[room.ID]
	if live == nil {
		live = &liveRoom{keys: make(map[string][]byte), pending: make(map[string]inFlight)}
		s.live[room.ID] = live
		s.rotate(room, live)
	}
	if key := live.keys[user]; len(key) != 0 && !bytes.Equal(key, input.Public) {
		s.rotate(room, live)
	}
	live.keys[user] = input.Public
	reply(w, s.roomView(room, user))
}

func (s *Server) leave(w http.ResponseWriter, r *http.Request, user string) {
	var input struct{ Both bool }
	if !decode(w, r, &input) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return
	}
	if live := s.live[room.ID]; live != nil {
		delete(live.keys, user)
		if input.Both {
			clear(live.keys)
		}
		s.rotate(room, live)
		if len(live.keys) == 0 {
			delete(s.live, room.ID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) closeRoom(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return
	}
	if _, err := s.db.Exec("DELETE FROM rooms WHERE id=?", room.ID); err != nil {
		fail(w, 500, "Ошибка закрытия чата")
		return
	}
	if live := s.live[room.ID]; live != nil {
		s.rotate(room, live)
		delete(s.live, room.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}
