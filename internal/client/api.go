package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mai-cryptography-project/internal/chat"
)

type API struct {
	address, token string
	http           *http.Client
}

func Login(ctx context.Context, address string, credentials chat.Credentials) (*API, error) {
	api, err := newAPI(address)
	if err != nil {
		return nil, err
	}
	var result struct{ Token string }
	err = api.call(ctx, "POST", "/login", credentials, &result)
	if err != nil {
		return nil, err
	}
	api.token = result.Token
	return api, nil
}

func Register(ctx context.Context, address string, credentials chat.Credentials) error {
	api, err := newAPI(address)
	if err != nil {
		return err
	}
	return api.call(ctx, "POST", "/register", credentials, nil)
}

func newAPI(address string) (*API, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(address), "/"))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("Укажите URL сервера")
	}
	return &API{address: parsed.String(), http: &http.Client{Timeout: 23 * time.Second}}, nil
}

type apiError struct {
	status  int
	message string
}

func (e apiError) Error() string { return e.message }

func (a *API) call(ctx context.Context, method, path string, payload, result any) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.address+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	reply, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode == http.StatusTooManyRequests {
		message := "Слишком много запросов. Повторите попытку позже."
		if seconds, err := strconv.Atoi(reply.Header.Get("Retry-After")); err == nil && seconds > 0 {
			message = "Слишком много запросов. Повторите через " + strconv.Itoa(seconds) + " сек."
		}
		return apiError{reply.StatusCode, message}
	}
	if reply.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(reply.Body, 1024))
		return apiError{reply.StatusCode, strings.TrimSpace(string(message))}
	}
	if result == nil || reply.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(io.LimitReader(reply.Body, 1024*1024)).Decode(result)
}

func (a *API) Contacts(ctx context.Context) ([]chat.Contact, error) {
	var contacts []chat.Contact
	err := a.call(ctx, "GET", "/contacts", nil, &contacts)
	return contacts, err
}

func (a *API) Contact(ctx context.Context, user, action string) error {
	if action == "request" {
		return a.call(ctx, "POST", "/contacts", struct{ Login string }{user}, nil)
	}
	return a.call(ctx, "POST", "/contacts/"+url.PathEscape(user)+"/"+url.PathEscape(action), nil, nil)
}

func (a *API) Rooms(ctx context.Context) ([]chat.Room, error) {
	var rooms []chat.Room
	err := a.call(ctx, "GET", "/rooms", nil, &rooms)
	return rooms, err
}

func (a *API) Room(ctx context.Context, id int64) (chat.Room, error) {
	rooms, err := a.Rooms(ctx)
	if err != nil {
		return chat.Room{}, err
	}
	for _, room := range rooms {
		if room.ID == id {
			return room, nil
		}
	}
	return chat.Room{}, apiError{404, "Чат закрыт"}
}

func roomPath(id int64) string { return "/rooms/" + strconv.FormatInt(id, 10) }

func (a *API) Create(ctx context.Context, peer string, options chat.Options) (chat.Room, error) {
	var room chat.Room
	err := a.call(ctx, "POST", "/rooms", struct {
		Peer    string
		Options chat.Options
	}{peer, options}, &room)
	return room, err
}

func (a *API) Join(ctx context.Context, id int64, public []byte) error {
	return a.call(ctx, "POST", roomPath(id)+"/join", struct{ Public []byte }{public}, nil)
}

func (a *API) Leave(ctx context.Context, id int64, both bool) error {
	return a.call(ctx, "POST", roomPath(id)+"/leave", struct{ Both bool }{both}, nil)
}

func (a *API) Close(ctx context.Context, id int64) error {
	return a.call(ctx, "DELETE", roomPath(id), nil, nil)
}

func (a *API) send(ctx context.Context, id int64, fragment chat.Fragment) error {
	return a.call(ctx, "POST", roomPath(id)+"/fragments", fragment, nil)
}

func (a *API) receive(ctx context.Context, room chat.Room) (chat.Delivery, error) {
	var message chat.Delivery
	err := a.call(ctx, "GET", roomPath(room.ID)+"/fragments?session="+url.QueryEscape(room.Session), nil, &message)
	return message, err
}

func (a *API) ack(ctx context.Context, id int64, receipt string) error {
	return a.call(ctx, "POST", roomPath(id)+"/ack/"+url.PathEscape(receipt), nil, nil)
}
