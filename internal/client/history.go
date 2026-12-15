package client

import (
	"database/sql"
	"errors"
	"time"

	"mai-cryptography-project/internal/chat"
)

type History struct {
	db   *sql.DB
	user string
}

type Message struct {
	ID, Sender, Name, Kind string
	Text                   string
	Created                int64
}

func NewHistory(db *sql.DB, user string) (*History, error) {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS messages(
		account TEXT, room INTEGER, id TEXT, sender TEXT, name TEXT, kind TEXT, data BLOB, created INTEGER,
		PRIMARY KEY(account,room,id));
		CREATE TABLE IF NOT EXISTS fragments(
		account TEXT, room INTEGER, id TEXT, seq INTEGER, data BLOB, PRIMARY KEY(account,room,id,seq));`)
	return &History{db, user}, err
}

func (h *History) List(room int64) ([]Message, error) {
	rows, err := h.db.Query(`SELECT id,sender,name,kind,CASE WHEN kind='text' THEN data ELSE '' END,created
		FROM messages WHERE account=? AND room=? ORDER BY created,id`, h.user, room)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	messages := make([]Message, 0)
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.Sender, &m.Name, &m.Kind, &m.Text, &m.Created); err != nil {
			return nil, err
		}
		messages = append(messages, m)
	}
	return messages, rows.Err()
}

func (h *History) File(room int64, id string) ([]byte, error) {
	var data []byte
	err := h.db.QueryRow("SELECT data FROM messages WHERE account=? AND room=? AND id=? AND kind='file'",
		h.user, room, id).Scan(&data)
	return data, err
}

func (h *History) store(room int64, id, sender string, part chat.Part) error {
	_, err := h.db.Exec(`INSERT INTO messages VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		h.user, room, id, sender, part.Name, part.Kind, part.Data, time.Now().UnixMilli())
	return err
}

func (h *History) accept(room int64, id, sender string, seq, count int, part chat.Part) (int, error) {
	tx, err := h.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var present int
	err = tx.QueryRow("SELECT 1 FROM messages WHERE account=? AND room=? AND id=?", h.user, room, id).Scan(&present)
	if err == nil {
		return count, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if part.Kind == "cancel" {
		_, err := tx.Exec("DELETE FROM fragments WHERE account=? AND room=? AND id=?", h.user, room, id)
		if err != nil {
			return 0, err
		}
		return 0, tx.Commit()
	}
	_, err = tx.Exec("INSERT INTO fragments VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING", h.user, room, id, seq, part.Data)
	if err != nil {
		return 0, err
	}
	var received int
	err = tx.QueryRow("SELECT COUNT(*) FROM fragments WHERE account=? AND room=? AND id=?", h.user, room, id).Scan(&received)
	if err != nil {
		return 0, err
	}
	if received < count {
		return received, tx.Commit()
	}
	rows, err := tx.Query("SELECT data FROM fragments WHERE account=? AND room=? AND id=? ORDER BY seq", h.user, room, id)
	if err != nil {
		return 0, err
	}
	var data []byte
	for rows.Next() {
		var block []byte
		if err := rows.Scan(&block); err != nil {
			rows.Close()
			return 0, err
		}
		data = append(data, block...)
	}
	rows.Close()
	if rows.Err() != nil {
		return 0, rows.Err()
	}
	_, err = tx.Exec("INSERT INTO messages VALUES(?,?,?,?,?,?,?,?)", h.user, room, id, sender, part.Name, part.Kind, data, time.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec("DELETE FROM fragments WHERE account=? AND room=? AND id=?", h.user, room, id); err != nil {
		return 0, err
	}
	return received, tx.Commit()
}
