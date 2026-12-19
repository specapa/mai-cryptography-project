package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if err := initStore(db); err != nil {
		t.Fatal(err)
	}
	return &Server{db: db, limits: newRateLimits(), tokens: make(map[string]loginSession)}
}

func checkRequest(t *testing.T, h http.Handler, method, path, token, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	return w
}

func TestLoginBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := testServer(t)
		h := s.Handler()
		hash, err := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("INSERT INTO users VALUES ('alice', ?)", hash); err != nil {
			t.Fatal(err)
		}
		const wrong = `{"Login":"alice","Password":"wrong"}`
		const right = `{"Login":"alice","Password":"correct"}`
		for range 5 {
			checkRequest(t, h, "POST", "/login", "", wrong, 401)
		}
		w := checkRequest(t, h, "POST", "/login", "", right, 429)
		if w.Header().Get("Retry-After") != "5" {
			t.Fatal(w.Header())
		}
		checkRequest(t, h, "POST", "/login", "", `{"Login":"bob","Password":"wrong"}`, 401)
		time.Sleep(4500 * time.Millisecond)
		w = checkRequest(t, h, "POST", "/login", "", wrong, 429)
		if w.Header().Get("Retry-After") != "1" {
			t.Fatal(w.Header())
		}
		time.Sleep(500 * time.Millisecond)
		checkRequest(t, h, "POST", "/login", "", right, 200)
		checkRequest(t, h, "POST", "/login", "", wrong, 401)
		if s.limits.logins["alice"].failures != 1 || s.limits.logins["bob"].failures != 1 {
			t.Fatal("login counters were not reset independently")
		}
	})
}

func TestBackoffScheduleAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newRateLimits()
		for _, delay := range []int{0, 0, 0, 0, 5, 10, 20, 40, 60, 60} {
			if wait := l.beginPassword("alice"); wait != 0 {
				t.Fatal(wait)
			}
			l.loginResult("alice", false)
			l.endPassword("alice")
			if delay > 0 {
				want := time.Duration(delay) * time.Second
				if got := l.beginPassword("alice"); got != want {
					t.Fatalf("got %s, want %s", got, want)
				}
				time.Sleep(want)
			}
		}
		l.takeRequest("alice", "/contacts")
		time.Sleep(15 * time.Minute)
		l.beginPassword("bob")
		if _, exists := l.logins["alice"]; exists || len(l.requests) != 0 {
			t.Fatal("stale entries were not removed")
		}
	})
}

func TestPasswordCapacity(t *testing.T) {
	s := testServer(t)
	h := s.Handler()
	const body = `{"Login":"bob","Password":"example"}`
	if s.limits.beginPassword("alice") != 0 || s.limits.beginPassword("alice") == 0 {
		t.Fatal("expected only one concurrent check per login")
	}
	for range maxPasswordChecks - 1 {
		if s.limits.beginPassword("") != 0 {
			t.Fatal("unexpected registration limit")
		}
	}
	checkRequest(t, h, "POST", "/register", "", body, 429)
	checkRequest(t, h, "POST", "/login", "", body, 429)
	s.limits.endPassword("alice")
	checkRequest(t, h, "POST", "/register", "", body, 204)
	checkRequest(t, h, "POST", "/login", "", body, 200)
}

func TestAccountLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := testServer(t)
		h := s.Handler()
		s.tokens["one"] = loginSession{"alice", time.Now().Add(time.Hour)}
		s.tokens["two"] = s.tokens["one"]
		s.tokens["other"] = loginSession{"bob", time.Now().Add(time.Hour)}
		for path, body := range map[string]string{
			"/contacts": `{"Login":"nobody"}`,
			"/rooms":    `{"Peer":"nobody","Options":{"Algorithm":"Camellia"}}`,
		} {
			checkRequest(t, h, "POST", path, "", body, 401)
			for range 10 {
				checkRequest(t, h, "POST", path, "one", body, 409)
			}
			w := checkRequest(t, h, "POST", path, "two", body, 429)
			if w.Header().Get("Retry-After") != "60" {
				t.Fatal(w.Header())
			}
			checkRequest(t, h, "POST", path, "other", body, 409)
			checkRequest(t, h, "GET", path, "one", "", 200)
		}
		time.Sleep(time.Minute)
		checkRequest(t, h, "POST", "/contacts", "two", `{"Login":"nobody"}`, 409)
	})
}

func TestSlidingWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newRateLimits()
		take := func() time.Duration { return l.takeRequest("alice", "/contacts") }
		take()
		time.Sleep(20 * time.Second)
		for range 9 {
			take()
		}
		if take() != 40*time.Second {
			t.Fatal("expected to wait for the first request to expire")
		}
		time.Sleep(40 * time.Second)
		if take() != 0 || take() != 20*time.Second {
			t.Fatal("only the oldest request should have expired")
		}
	})
}

func TestConcurrentRequests(t *testing.T) {
	l := newRateLimits()
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if l.takeRequest("alice", "/contacts") == 0 {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 10 {
		t.Fatalf("allowed %d requests", allowed.Load())
	}
}
