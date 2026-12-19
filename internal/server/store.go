package server

import (
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"time"

	"mai-cryptography-project/internal/chat"

	"golang.org/x/crypto/bcrypt"
)

var loginPattern = regexp.MustCompile(`^[\pL\pN_.-]{1,40}$`)

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var input chat.Credentials
	if !decode(w, r, &input) {
		return
	}
	if !loginPattern.MatchString(input.Login) || len(input.Password) == 0 || len(input.Password) > 72 {
		fail(w, 400, "Введите логин и пароль длиной до 72 байт")
		return
	}
	if wait := s.limits.beginPassword(""); wait > 0 {
		tooManyRequests(w, wait)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	s.limits.endPassword("")
	if err != nil {
		fail(w, 500, "Ошибка хеширования пароля")
		return
	}
	s.changed(w, "INSERT INTO users VALUES (?, ?) ON CONFLICT DO NOTHING", "Логин занят", input.Login, hash)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var input chat.Credentials
	if !decode(w, r, &input) {
		return
	}
	if !loginPattern.MatchString(input.Login) || len(input.Password) == 0 || len(input.Password) > 72 {
		fail(w, 401, "Неверный логин или пароль")
		return
	}
	if wait := s.limits.beginPassword(input.Login); wait > 0 {
		tooManyRequests(w, wait)
		return
	}
	var hash []byte
	err := s.db.QueryRow("SELECT password FROM users WHERE login = ?", input.Login).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		_, _ = bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	} else if err != nil {
		s.limits.endPassword(input.Login)
		fail(w, 500, "Ошибка базы данных")
		return
	} else {
		err = bcrypt.CompareHashAndPassword(hash, []byte(input.Password))
	}
	s.limits.loginResult(input.Login, err == nil)
	s.limits.endPassword(input.Login)
	if err != nil {
		fail(w, 401, "Неверный логин или пароль")
		return
	}
	token := randomID()
	s.mu.Lock()
	s.tokens[token] = loginSession{input.Login, time.Now().Add(24 * time.Hour)}
	s.mu.Unlock()
	reply(w, struct{ Token string }{token})
}

func (s *Server) contacts(w http.ResponseWriter, _ *http.Request, user string) {
	rows, err := s.db.Query(
		"SELECT sender, recipient, accepted FROM contacts WHERE sender = ? OR recipient = ? ORDER BY sender, recipient", user, user)
	if err != nil {
		fail(w, 500, "Ошибка чтения контактов")
		return
	}
	defer rows.Close()
	contacts := make([]chat.Contact, 0)
	for rows.Next() {
		var sender, recipient string
		var accepted bool
		if err := rows.Scan(&sender, &recipient, &accepted); err != nil {
			fail(w, 500, "Ошибка чтения контактов")
			return
		}
		contact := chat.Contact{Login: sender, State: "incoming"}
		if user == sender {
			contact = chat.Contact{Login: recipient, State: "outgoing"}
		}
		if accepted {
			contact.State = "accepted"
		}
		contacts = append(contacts, contact)
	}
	if rows.Err() != nil {
		fail(w, 500, "Ошибка чтения контактов")
		return
	}
	reply(w, contacts)
}

func (s *Server) requestContact(w http.ResponseWriter, r *http.Request, user string) {
	if wait := s.limits.takeRequest(user, r.Pattern); wait > 0 {
		tooManyRequests(w, wait)
		return
	}
	var input struct{ Login string }
	if !decode(w, r, &input) {
		return
	}
	if input.Login == user {
		fail(w, 400, "Укажите логин другого пользователя")
		return
	}
	s.changed(w, `INSERT INTO contacts(sender,recipient)
		SELECT ?, login FROM users WHERE login = ?
		AND NOT EXISTS (SELECT 1 FROM contacts WHERE sender = ? AND recipient = ?)
		ON CONFLICT DO NOTHING`, "Пользователь не найден или запрос уже существует",
		user, input.Login, input.Login, user)
}

func (s *Server) updateContact(w http.ResponseWriter, r *http.Request, user string) {
	other := r.PathValue("login")
	switch r.PathValue("action") {
	case "accept":
		s.changed(w, "UPDATE contacts SET accepted=1 WHERE sender=? AND recipient=? AND accepted=0", "Запрос не найден", other, user)
	case "reject":
		s.changed(w, "DELETE FROM contacts WHERE sender=? AND recipient=? AND accepted=0", "Запрос не найден", other, user)
	case "remove":
		s.changed(w, `DELETE FROM contacts WHERE accepted=1 AND
			((sender=? AND recipient=?) OR (sender=? AND recipient=?))`, "Контакт не найден", other, user, user, other)
	default:
		fail(w, 400, "Неизвестное действие")
	}
}

func (s *Server) changed(w http.ResponseWriter, query, conflict string, args ...any) {
	result, err := s.db.Exec(query, args...)
	if err != nil {
		fail(w, 500, "Ошибка базы данных")
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		fail(w, 500, "Ошибка базы данных")
		return
	}
	if count == 0 {
		fail(w, 409, conflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type roomRecord struct {
	ID             int64
	Owner, Contact string
	Options        chat.Options
}

func (room roomRecord) peer(user string) string {
	if user == room.Owner {
		return room.Contact
	}
	return room.Owner
}

const roomColumns = "id, owner, contact, algorithm, mode, padding"

func (s *Server) readRoom(r *http.Request, user string) (roomRecord, error) {
	row := s.db.QueryRow("SELECT "+roomColumns+" FROM rooms WHERE id=? AND (owner=? OR contact=?)",
		r.PathValue("room"), user, user)
	return scanRoom(row)
}

func scanRoom(row interface{ Scan(...any) error }) (roomRecord, error) {
	var room roomRecord
	err := row.Scan(&room.ID, &room.Owner, &room.Contact, &room.Options.Algorithm, &room.Options.Mode, &room.Options.Padding)
	return room, err
}

func (s *Server) createRoom(w http.ResponseWriter, r *http.Request, user string) {
	if wait := s.limits.takeRequest(user, r.Pattern); wait > 0 {
		tooManyRequests(w, wait)
		return
	}
	var input struct {
		Peer    string
		Options chat.Options
	}
	if !decode(w, r, &input) {
		return
	}
	if _, err := input.Options.Cipher(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	room := roomRecord{Owner: user, Contact: input.Peer, Options: input.Options}
	err := s.db.QueryRow(`INSERT INTO rooms(owner,contact,algorithm,mode,padding)
		SELECT ?, ?, ?, ?, ? WHERE EXISTS (
			SELECT 1 FROM contacts WHERE accepted=1 AND
			((sender=? AND recipient=?) OR (sender=? AND recipient=?))
		) RETURNING id`, user, room.Contact, room.Options.Algorithm, room.Options.Mode, room.Options.Padding,
		user, room.Contact, room.Contact, user).Scan(&room.ID)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 409, "Чат доступен только с подтверждённым контактом")
		return
	}
	if err != nil {
		fail(w, 500, "Ошибка создания чата")
		return
	}
	reply(w, chat.Room{ID: room.ID, Peer: room.Contact, Options: room.Options})
}

func (s *Server) rooms(w http.ResponseWriter, _ *http.Request, user string) {
	rows, err := s.db.Query("SELECT "+roomColumns+" FROM rooms WHERE owner=? OR contact=? ORDER BY id", user, user)
	if err != nil {
		fail(w, 500, "Ошибка чтения чатов")
		return
	}
	var records []roomRecord
	for rows.Next() {
		room, err := scanRoom(rows)
		if err != nil {
			rows.Close()
			fail(w, 500, "Ошибка чтения чатов")
			return
		}
		records = append(records, room)
	}
	rows.Close()
	if rows.Err() != nil {
		fail(w, 500, "Ошибка чтения чатов")
		return
	}
	s.mu.Lock()
	rooms := make([]chat.Room, 0, len(records))
	for _, room := range records {
		rooms = append(rooms, s.roomView(room, user))
	}
	s.mu.Unlock()
	reply(w, rooms)
}
