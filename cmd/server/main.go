package main

import (
	"database/sql"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"mai-cryptography-project/internal/server"
	_ "modernc.org/sqlite"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "HTTP address")
	data := flag.String("db", "server.sqlite", "SQLite database path")
	brokerURL := os.Getenv("AMQP_URL")
	if brokerURL == "" {
		brokerURL = "amqp://guest:guest@127.0.0.1:5672/"
	}
	cert := flag.String("tls-cert", "", "TLS certificate")
	key := flag.String("tls-key", "", "TLS key")
	flag.Parse()
	db, err := sql.Open("sqlite", *data)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	app, err := server.New(db, brokerURL)
	if err != nil {
		log.Fatal(err)
	}
	defer app.Close()
	httpServer := &http.Server{Addr: *address, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("Сервер слушает %s", *address)
	if *cert != "" || *key != "" {
		log.Fatal(httpServer.ListenAndServeTLS(*cert, *key))
	}
	log.Fatal(httpServer.ListenAndServe())
}
