# Как пользоваться?

1. Скачать последний [release](https://github.com/specapa/mai-cryptography-project/releases/latest)
2. В качестве сервера использовать `https://chat.smotryashiy.ru`

# Как собрать локально?

Из корня проекта. Go 1.25.5+, Docker Compose.

Windows (PowerShell, WebView2 Runtime)

    docker compose up -d
    go build -buildvcs=false -o chat-server.exe ./cmd/server
    go build -buildvcs=false -tags production -o chat-client.exe ./cmd/client
    .\chat-server.exe

В другом терминале

    .\chat-client.exe

Linux (Ubuntu/Debian)

    sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
    docker compose up -d
    go build -buildvcs=false -o chat-server ./cmd/server
    go build -buildvcs=false -tags production,webkit2_41 -o chat-client ./cmd/client
    ./chat-server

В другом терминале

    ./chat-client

macOS (Xcode Command Line Tools)

    docker compose up -d
    go build -buildvcs=false -o chat-server ./cmd/server
    go build -buildvcs=false -tags production -o chat-client ./cmd/client
    ./chat-server

В другом терминале

    ./chat-client

Адрес в клиенте: http://127.0.0.1:8080
