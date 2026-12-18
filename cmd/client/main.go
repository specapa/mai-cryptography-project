package main

import (
	"context"
	"database/sql"
	"embed"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"mai-cryptography-project/internal/client"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	_ "modernc.org/sqlite"
)

//go:embed ui/*
var assets embed.FS

func main() {
	config, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	path := os.Getenv("MAI_CLIENT_DB")
	if path == "" {
		dir := filepath.Join(config, "mai-secret-chat")
		if err := os.MkdirAll(dir, 0700); err != nil {
			log.Fatal(err)
		}
		path = filepath.Join(dir, "messages.sqlite")
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	if err := client.StartMaintenance(lifetime, db); err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		log.Fatal(err)
	}
	app := &App{db: db}
	if err := wails.Run(&options.App{
		Title: "Секретные чаты", Width: 1050, Height: 740, MinWidth: 780, MinHeight: 540,
		AssetServer: &assetserver.Options{Assets: ui},
		OnStartup:   func(ctx context.Context) { app.ctx = ctx },
		OnShutdown:  func(context.Context) { app.Logout() },
		Bind:        []interface{}{app},
	}); err != nil {
		log.Fatal(err)
	}
}
