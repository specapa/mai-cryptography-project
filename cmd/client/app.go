package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"mai-cryptography-project/internal/chat"
	"mai-cryptography-project/internal/client"
)

type App struct {
	ctx      context.Context
	db       *sql.DB
	mu       sync.Mutex
	transfer *client.Transfer
	cancel   context.CancelFunc
}

func (a *App) Register(address, login, password string) error {
	return client.Register(a.ctx, address, chat.Credentials{Login: login, Password: password})
}

func (a *App) Login(address, login, password string) error {
	api, err := client.Login(a.ctx, address, chat.Credentials{Login: login, Password: password})
	if err != nil {
		return err
	}
	history, err := client.NewHistory(a.db, address+"\n"+login)
	if err != nil {
		return err
	}
	a.Logout()
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithCancel(a.ctx)
	a.transfer = client.NewTransfer(ctx, api, history, login, func(update client.Progress) {
		if ctx.Err() == nil {
			runtime.EventsEmit(a.ctx, "progress", update)
		}
	})
	a.cancel = cancel
	return nil
}

func (a *App) Logout() {
	a.mu.Lock()
	current, cancel := a.transfer, a.cancel
	a.transfer, a.cancel = nil, nil
	a.mu.Unlock()
	if current != nil {
		cancel()
		current.Disconnect()
	}
}

func (a *App) session() (*client.Transfer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.transfer == nil {
		return nil, errors.New("Войдите в систему")
	}
	return a.transfer, nil
}

func (a *App) Contacts() ([]chat.Contact, error) {
	t, err := a.session()
	if err != nil {
		return nil, err
	}
	return t.API.Contacts(a.ctx)
}

func (a *App) Contact(login, action string) error {
	t, err := a.session()
	if err != nil {
		return err
	}
	return t.API.Contact(a.ctx, login, action)
}

func (a *App) Rooms() ([]chat.Room, error) {
	t, err := a.session()
	if err != nil {
		return nil, err
	}
	return t.API.Rooms(a.ctx)
}

func (a *App) CreateRoom(peer string, options chat.Options) (chat.Room, error) {
	t, err := a.session()
	if err != nil {
		return chat.Room{}, err
	}
	return t.API.Create(a.ctx, peer, options)
}

func (a *App) Join(room int64) error {
	t, err := a.session()
	if err != nil {
		return err
	}
	return t.Join(room)
}

func (a *App) Leave(room int64, action string) error {
	t, err := a.session()
	if err != nil {
		return err
	}
	return t.Leave(room, action == "both", action == "close")
}

func (a *App) Pending() ([]client.Progress, error) {
	t, err := a.session()
	if err != nil {
		return nil, err
	}
	return t.History.Pending()
}

func (a *App) History(room, after int64) ([]client.Message, error) {
	t, err := a.session()
	if err != nil {
		return nil, err
	}
	return t.History.ListAfter(room, after)
}

func (a *App) ChooseFile() (string, error) {
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Выбрать файл для отправки"})
}

func (a *App) Send(room int64, text, path string) error {
	t, err := a.session()
	if err != nil {
		return err
	}
	if path == "" {
		if text == "" {
			return errors.New("Введите сообщение или выберите файл")
		}
		return t.Send(room, chat.Part{Kind: "text", Data: []byte(text)})
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, chat.ChunkSize*chat.MaxChunks+1))
	if err != nil {
		return err
	}
	return t.Send(room, chat.Part{Kind: "file", Name: filepath.Base(path), Data: data})
}

func (a *App) Cancel(room int64, operation string) {
	if t, err := a.session(); err == nil {
		t.Cancel(room, operation)
	}
}

func (a *App) File(room int64, id string) ([]byte, error) {
	t, err := a.session()
	if err != nil {
		return nil, err
	}
	return t.History.File(room, id)
}

func (a *App) SaveFile(room int64, id, name string) error {
	data, err := a.File(room, id)
	if err != nil {
		return err
	}
	name = filepath.Base(name)
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title: "Сохранить полученный файл", DefaultFilename: name,
	})
	if err != nil || path == "" {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
