package server

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxPasswordChecks = 4
	firstDelayAfter   = 5
	loginReset        = 15 * time.Minute
	requestLimit      = 10
	requestWindow     = time.Minute
)

var loginDelays = [...]time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute}

type loginState struct {
	failures int
	last     time.Time
	busy     bool
}

type actionKey struct {
	user, path string
}

type rateLimits struct {
	mu        sync.Mutex
	checks    int
	logins    map[string]loginState
	requests  map[actionKey][]time.Time
	nextPurge time.Time
}

func newRateLimits() *rateLimits {
	return &rateLimits{
		logins:   make(map[string]loginState),
		requests: make(map[actionKey][]time.Time),
	}
}

func (l *rateLimits) purge(now time.Time) {
	if now.Before(l.nextPurge) {
		return
	}
	l.nextPurge = now.Add(time.Minute)
	for login, state := range l.logins {
		if !state.busy && now.Sub(state.last) >= loginReset {
			delete(l.logins, login)
		}
	}
	for key, times := range l.requests {
		if now.Sub(times[len(times)-1]) >= requestWindow {
			delete(l.requests, key)
		}
	}
}

func (l *rateLimits) beginPassword(login string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.purge(now)
	state := l.logins[login]
	if login != "" {
		if now.Sub(state.last) >= loginReset {
			state.failures = 0
		}
		if state.failures >= firstDelayAfter {
			delay := loginDelays[min(state.failures-firstDelayAfter, len(loginDelays)-1)]
			if wait := state.last.Add(delay).Sub(now); wait > 0 {
				return wait
			}
		}
	}
	if state.busy || l.checks >= maxPasswordChecks {
		return time.Second
	}
	if login != "" {
		state.busy = true
		l.logins[login] = state
	}
	l.checks++
	return 0
}

func (l *rateLimits) endPassword(login string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checks--
	state := l.logins[login]
	if state.failures == 0 {
		delete(l.logins, login)
		return
	}
	state.busy = false
	l.logins[login] = state
}

func (l *rateLimits) loginResult(login string, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := l.logins[login]
	if success {
		state.failures = 0
	} else {
		state.failures++
		state.last = time.Now()
	}
	l.logins[login] = state
}

func (l *rateLimits) takeRequest(user, path string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.purge(now)
	key := actionKey{user, path}
	times := l.requests[key]
	for len(times) > 0 && now.Sub(times[0]) >= requestWindow {
		times = times[1:]
	}
	if len(times) >= requestLimit {
		return times[0].Add(requestWindow).Sub(now)
	}
	l.requests[key] = append(times, now)
	return 0
}

func tooManyRequests(w http.ResponseWriter, wait time.Duration) {
	seconds := strconv.Itoa(int((wait + time.Second - 1) / time.Second))
	w.Header().Set("Retry-After", seconds)
	fail(w, http.StatusTooManyRequests, "Слишком много запросов. Повторите через "+seconds+" сек.")
}
