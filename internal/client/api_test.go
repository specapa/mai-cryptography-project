package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"mai-cryptography-project/internal/chat"
)

func TestRateLimitMessage(t *testing.T) {
	for _, tt := range []struct{ retry, want string }{
		{"5", "Слишком много запросов. Повторите через 5 сек."},
		{"", "Слишком много запросов. Повторите попытку позже."},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.retry != "" {
				w.Header().Set("Retry-After", tt.retry)
			}
			http.Error(w, "<html>429 Too Many Requests</html>", 429)
		}))
		_, err := Login(t.Context(), srv.URL, chat.Credentials{})
		srv.Close()
		var response apiError
		if !errors.As(err, &response) || response.status != 429 || err.Error() != tt.want {
			t.Fatalf("unexpected rate limit error: %v", err)
		}
	}
}
