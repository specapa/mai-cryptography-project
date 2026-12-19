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

# Как собрать под сервер

| Архитектура сервера (`uname -m`) | `GOARCH` |
|---|---|
| x86_64 | `amd64` |
| aarch64, arm64 | `arm64` |

| ОС сервера | `GOOS` |
|---|---|
| Linux | `linux` |
| Windows | `windows` |
| macOS | `darwin` |

Windows (в отдельном окне PowerShell)

    $env:GOOS = "linux"
    $env:CGO_ENABLED = "0"
    $env:GOARCH = "amd64"
    go build -buildvcs=false -o chat-server-linux-amd64 ./cmd/server
    $env:GOARCH = "arm64"
    go build -buildvcs=false -o chat-server-linux-arm64 ./cmd/server

Linux / macOS

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -o chat-server-linux-amd64 ./cmd/server
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -buildvcs=false -o chat-server-linux-arm64 ./cmd/server
