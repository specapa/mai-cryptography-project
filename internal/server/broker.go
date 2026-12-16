package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"mai-cryptography-project/internal/chat"
)

type broker struct {
	conn    *amqp.Connection
	channel *amqp.Channel
}

func openBroker(url string) (*broker, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, err
	}
	channel, err := conn.Channel()
	if err == nil {
		err = channel.Confirm(false)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &broker{conn, channel}, nil
}

func queueName(session, user string) string { return "mai.chat." + session + "." + user }

func (b *broker) queue(session, user string) (string, error) {
	name := queueName(session, user)
	_, err := b.channel.QueueDeclare(name, false, false, true, false, amqp.Table{
		"x-expires":     int32(60 * 60 * 1000),
		"x-message-ttl": int32(10 * 60 * 1000),
	})
	return name, err
}

func (b *broker) delete(session, user string) {
	if name, err := b.queue(session, user); err == nil {
		_, _ = b.channel.QueueDelete(name, false, false, false)
	}
}

func (b *broker) publish(ctx context.Context, user string, fragment chat.Fragment) error {
	queue, err := b.queue(fragment.Session, user)
	if err != nil {
		return err
	}
	body, err := json.Marshal(fragment)
	if err != nil {
		return err
	}
	confirm, err := b.channel.PublishWithDeferredConfirmWithContext(ctx, "", queue, false, false,
		amqp.Publishing{ContentType: "application/json", Body: body, DeliveryMode: amqp.Transient})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ok, err := confirm.WaitContext(ctx)
	if err == nil && !ok {
		err = errors.New("rabbitmq: publish rejected")
	}
	return err
}

type inFlight struct {
	message amqp.Delivery
	receipt string
}

func (s *Server) send(w http.ResponseWriter, r *http.Request, user string) {
	var fragment chat.Fragment
	if !decode(w, r, &fragment) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return
	}
	view := s.roomView(room, user)
	if !view.Connected || !view.PeerConnected || view.Session != fragment.Session {
		fail(w, 409, "Сеанс чата завершён")
		return
	}
	if !fragment.Validate(room.Options) {
		fail(w, 400, "Повреждён фрагмент сообщения")
		return
	}
	if err := s.broker.publish(r.Context(), view.Peer, fragment); err != nil {
		fail(w, 503, "Очередь сообщений недоступна")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) receive(w http.ResponseWriter, r *http.Request, user string) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		done := s.tryReceive(w, r, user)
		s.mu.Unlock()
		if done {
			return
		}
		select {
		case <-ctx.Done():
			w.WriteHeader(http.StatusNoContent)
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) tryReceive(w http.ResponseWriter, r *http.Request, user string) bool {
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return true
	}
	view := s.roomView(room, user)
	if !view.Connected || view.Session != r.URL.Query().Get("session") {
		fail(w, 409, "Сеанс чата завершён")
		return true
	}
	live := s.live[room.ID]
	if _, ok := live.pending[user]; ok || !view.PeerConnected {
		return false
	}
	queue, err := s.broker.queue(view.Session, user)
	if err != nil {
		fail(w, 503, "Очередь сообщений недоступна")
		return true
	}
	message, found, err := s.broker.channel.Get(queue, false)
	if err != nil {
		fail(w, 503, "Очередь сообщений недоступна")
		return true
	}
	if !found {
		return false
	}
	var fragment chat.Fragment
	if err := json.Unmarshal(message.Body, &fragment); err != nil {
		_ = message.Nack(false, false)
		return false
	}
	receipt := randomID()
	live.pending[user] = inFlight{message, receipt}
	time.AfterFunc(time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if pending := live.pending[user]; pending.receipt == receipt {
			_ = pending.message.Nack(false, true)
			delete(live.pending, user)
		}
	})
	reply(w, chat.Delivery{Sender: view.Peer, Receipt: receipt, Fragment: fragment})
	return true
}

func (s *Server) ack(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	room, ok := s.accessRoom(w, r, user)
	if !ok {
		return
	}
	if live := s.live[room.ID]; live != nil {
		if pending := live.pending[user]; pending.receipt == r.PathValue("receipt") {
			if err := pending.message.Ack(false); err != nil {
				fail(w, 503, "Не удалось подтвердить доставку")
				return
			}
			delete(live.pending, user)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
