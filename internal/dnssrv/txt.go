package dnssrv

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/viaveritas/opendns/internal/txtstore"
)

const (
	txtCacheTTL = 5 * time.Second
	// txtCacheMax bounds the cache when queries name many different challenges.
	txtCacheMax = 10_000
)

var errBusy = errors.New("too many TXT lookups in flight")

// txtLookup serves TXT records to anonymous queries: only _acme-challenge names reach the store,
// at most txtstore.MaxConcurrentGets at once, and answers (empty ones too) are kept for txtCacheTTL.
type txtLookup struct {
	store txtstore.Store
	slots chan struct{}
	mu    sync.Mutex
	cache map[string]cachedTXT
	swept time.Time
	now   func() time.Time
}

type cachedTXT struct {
	vals    []string
	expires time.Time
}

func newTXTLookup(store txtstore.Store) *txtLookup {
	return &txtLookup{
		store: store,
		slots: make(chan struct{}, txtstore.MaxConcurrentGets),
		cache: map[string]cachedTXT{},
		now:   time.Now,
	}
}

// get returns the values for name (lower-case FQDN); errBusy when the lookups in flight are at the cap.
func (t *txtLookup) get(name string) ([]string, error) {
	if !strings.HasPrefix(name, "_acme-challenge.") {
		return nil, nil
	}
	t.mu.Lock()
	c, ok := t.cache[name]
	t.mu.Unlock()
	if ok && t.now().Before(c.expires) {
		return c.vals, nil
	}

	select {
	case t.slots <- struct{}{}:
	default:
		return nil, errBusy
	}
	vals, err := t.store.Get(name)
	<-t.slots
	if err != nil {
		return nil, err
	}
	t.put(name, vals)
	return vals, nil
}

func (t *txtLookup) put(name string, vals []string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.cache[name]; !ok && len(t.cache) >= txtCacheMax {
		if now.Sub(t.swept) < time.Second {
			return
		}
		for k, c := range t.cache {
			if !now.Before(c.expires) {
				delete(t.cache, k)
			}
		}
		t.swept = now
		if len(t.cache) >= txtCacheMax {
			return
		}
	}
	t.cache[name] = cachedTXT{vals: vals, expires: now.Add(txtCacheTTL)}
}
