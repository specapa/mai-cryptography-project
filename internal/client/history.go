package client

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"

	"mai-cryptography-project/internal/chat"
)

type History struct {
	db   *sql.DB
	user string
}

type Message struct {
	Cursor                 int64
	ID, Sender, Name, Kind string
	Text                   string
	Created                int64
}

func NewHistory(db *sql.DB, user string) (*History, error) {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS messages(
		account TEXT, room INTEGER, id TEXT, sender TEXT, name TEXT, kind TEXT, data BLOB, created INTEGER,
		PRIMARY KEY(account,room,id));
		CREATE TABLE IF NOT EXISTS fragments(
		account TEXT, room INTEGER, id TEXT, seq INTEGER, data BLOB, PRIMARY KEY(account,room,id,seq));
        CREATE TABLE IF NOT EXISTS partial_transfers(
          account TEXT, room INTEGER, id TEXT, session TEXT, name TEXT, total INTEGER,
          created INTEGER, updated INTEGER, cancelled INTEGER DEFAULT 0,
          PRIMARY KEY(account,room,id));
        CREATE INDEX IF NOT EXISTS partial_age ON partial_transfers(updated);
        CREATE TRIGGER IF NOT EXISTS discard_chunks AFTER DELETE ON partial_transfers
        BEGIN
          DELETE FROM fragments WHERE account=OLD.account AND room=OLD.room AND id=OLD.id;
        END;`)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	_, err = db.Exec(`INSERT OR IGNORE INTO partial_transfers(account,room,id,session,name,total,created,updated)
        SELECT DISTINCT account,room,id,'','',0,?,? FROM fragments`, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	h := &History{db, user}
	return h, h.cleanup(now)
}

func (h *History) cleanup(now time.Time) error {
	_, err := h.db.Exec("DELETE FROM partial_transfers WHERE updated<=?", now.Add(-24*time.Hour).UnixMilli())
	return err
}

func StartMaintenance(ctx context.Context, db *sql.DB) error {
	h, err := NewHistory(db, "")
	if err != nil {
		return err
	}
	go h.maintain(ctx)
	return nil
}

func (h *History) maintain(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := h.cleanup(now); err != nil {
				log.Printf("partial transfer cleanup: %v", err)
			}
		}
	}
}

func (h *History) Pending() ([]Progress, error) {
	rows, err := h.db.Query(`SELECT p.room,p.id,p.session,p.name,p.total,p.updated,
        (SELECT COUNT(*) FROM fragments f WHERE f.account=p.account AND f.room=p.room AND f.id=p.id)
        FROM partial_transfers p WHERE account=? AND cancelled=0 AND total>0`, h.user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Progress
	for rows.Next() {
		p := Progress{Stage: "waiting", Direction: "in"}
		if err := rows.Scan(&p.Room, &p.ID, &p.Session, &p.Name, &p.Total, &p.Updated, &p.Done); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (h *History) List(room int64) ([]Message, error) {
	return h.ListAfter(room, 0)
}

func (h *History) ListAfter(room, after int64) ([]Message, error) {
	rows, err := h.db.Query(`SELECT rowid,id,sender,name,kind,CASE WHEN kind='text' THEN data ELSE '' END,created
		FROM messages WHERE account=? AND room=? AND rowid>? ORDER BY rowid`, h.user, room, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	messages := make([]Message, 0)
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.Cursor, &m.ID, &m.Sender, &m.Name, &m.Kind, &m.Text, &m.Created); err != nil {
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

const alreadyHandled = -1

func (h *History) accept(room int64, id, sender, session string, seq, count int, part chat.Part) (int, error) {
	tx, err := h.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var present int
	err = tx.QueryRow("SELECT 1 FROM messages WHERE account=? AND room=? AND id=?", h.user, room, id).Scan(&present)
	if err == nil {
		return alreadyHandled, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	now := time.Now().UnixMilli()
	var cancelled bool
	err = tx.QueryRow("SELECT cancelled FROM partial_transfers WHERE account=? AND room=? AND id=?", h.user, room, id).Scan(&cancelled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if cancelled {
		return alreadyHandled, nil
	}
	_, err = tx.Exec(`INSERT INTO partial_transfers(account,room,id,session,name,total,created,updated,cancelled)
        VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(account,room,id) DO UPDATE SET
        updated=excluded.updated,cancelled=excluded.cancelled,session=excluded.session,
        total=excluded.total,name=excluded.name`, h.user, room, id, session, part.Name, count, now, now, part.Kind == "cancel")
	if err != nil {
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
	if _, err := tx.Exec("DELETE FROM partial_transfers WHERE account=? AND room=? AND id=?", h.user, room, id); err != nil {
		return 0, err
	}
	return received, tx.Commit()
}
