package hearth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	jwksDefaultTTL = 5 * time.Minute
	jwksMaxAge     = 24 * time.Hour
	// unknownKidPause is the least time between two re-fetches for a kid that
	// is not cached. Anyone can send tokens that name unknown keys.
	unknownKidPause = 10 * time.Second
)

type jwksKeyEntry struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type jwksDocument struct {
	Keys []json.RawMessage `json:"keys"`
}

// JwksCache is a spec §2 JWKS key cache for Ed25519/OKP signing keys.
//
// Keys are stored by kid. Each fetch replaces the whole key set, so a key that
// the issuer withdraws stops verifying tokens at the next fetch. During a
// planned rotation the issuer publishes the old and the new key. The TTL is
// read from Cache-Control: max-age on each fetch and capped at 24 h. On a kid cache miss, the endpoint is re-fetched
// once before returning an error (spec §2 rule 3).
type JwksCache struct {
	url           string
	http          *http.Client
	configuredTTL time.Duration
	fetches       sharedCall

	mu        sync.RWMutex
	keys      map[string]ed25519.PublicKey
	fetchedAt time.Time
	// missFetchedAt is when the last re-fetch for an unknown kid succeeded.
	missFetchedAt time.Time
	ttl           time.Duration // effective TTL, updated on each fetch
}

// NewJwksCache creates a JWKS cache for the given URL.
//
// If httpClient is nil a default client with a 10 s timeout is used.
// If ttl is 0 the default (5 min, or Cache-Control from the server) applies.
func NewJwksCache(url string, httpClient *http.Client, ttl time.Duration) *JwksCache {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	httpClient = guardedClient(httpClient, nil)
	if ttl == 0 {
		ttl = jwksDefaultTTL
	}
	return &JwksCache{
		url:           url,
		http:          httpClient,
		configuredTTL: ttl,
		keys:          make(map[string]ed25519.PublicKey),
		ttl:           ttl,
	}
}

// GetKey is GetKeyContext without a deadline of its own.
func (j *JwksCache) GetKey(kid string) (ed25519.PublicKey, error) {
	return j.GetKeyContext(context.Background(), kid)
}

// GetKeyContext returns the Ed25519 public key for the given kid.
//
// If the cache is stale it is refreshed first. Whether the staleness-triggered
// refresh found the key or not, if the key is still absent a second fetch is
// performed (spec §2 rule 3: re-fetch once on cache miss), at most once per 10 s
// for all unknown kids together. If the key is still
// not found after that single re-fetch, JWKSFetchError is returned.
// Its Cause wraps errKidNotFound, which VerifyToken reports as TokenInvalidError.
//
// Concurrent callers share one fetch. A caller whose ctx ends stops waiting.
func (j *JwksCache) GetKeyContext(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	j.mu.RLock()
	stale := j.fetchedAt.IsZero() || time.Since(j.fetchedAt) > j.ttl
	key, found := j.keys[kid]
	// Read together with keys: a pause then means that keys is the newer set.
	paused := time.Since(j.missFetchedAt) < unknownKidPause
	j.mu.RUnlock()

	if stale {
		if err := j.refresh(ctx); err != nil {
			return nil, err
		}
		j.mu.RLock()
		key, found = j.keys[kid]
		paused = time.Since(j.missFetchedAt) < unknownKidPause
		j.mu.RUnlock()
	}

	if !found && !paused {
		// Spec §2 rule 3: re-fetch once on cache miss (covers both cold-start
		// misses and rotation-induced misses on an otherwise fresh cache).
		if err := j.refresh(ctx); err != nil {
			return nil, err
		}
		j.mu.Lock()
		key, found = j.keys[kid]
		j.missFetchedAt = time.Now()
		j.mu.Unlock()
	}
	if !found {
		return nil, &JWKSFetchError{URL: j.url, Cause: fmt.Errorf("%w: kid=%q", errKidNotFound, kid)}
	}

	return key, nil
}

// refresh fetches the key set, or waits for the fetch that is running.
func (j *JwksCache) refresh(ctx context.Context) error {
	err := j.fetches.do(ctx, j.fetch)
	var fetchErr *JWKSFetchError
	if err != nil && !errors.As(err, &fetchErr) {
		return &JWKSFetchError{URL: j.url, Cause: err}
	}
	return err
}

func (j *JwksCache) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return &JWKSFetchError{URL: j.url, Cause: err}
	}
	resp, err := j.http.Do(req)
	if err != nil {
		return &JWKSFetchError{URL: j.url, Cause: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &JWKSFetchError{URL: j.url, Cause: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}

	// Honour Cache-Control: max-age, fall back to configured TTL.
	ttl := j.configuredTTL
	if cc := resp.Header.Get("Cache-Control"); cc != "" {
		for _, part := range strings.Split(cc, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "max-age=") {
				if secs, parseErr := strconv.ParseFloat(part[8:], 64); parseErr == nil {
					ttl = time.Duration(secs * float64(time.Second))
				}
			}
		}
	}
	if ttl > jwksMaxAge {
		ttl = jwksMaxAge // spec §2 rule 5
	}

	body, err := readLimited(resp.Body, maxMetadataBody)
	if err != nil {
		return &JWKSFetchError{URL: j.url, Cause: err}
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return &JWKSFetchError{URL: j.url, Cause: fmt.Errorf("parse failed: %w", err)}
	}

	if doc.Keys == nil {
		return &JWKSFetchError{URL: j.url, Cause: errors.New(`the document has no "keys" array`)}
	}

	newKeys := make(map[string]ed25519.PublicKey)
	for _, rawKey := range doc.Keys {
		var entry jwksKeyEntry
		if err := json.Unmarshal(rawKey, &entry); err != nil {
			continue
		}
		if entry.Kty != "OKP" {
			// Spec §2 rule 6: skip unrecognised key types without error.
			continue
		}
		if entry.Crv != "Ed25519" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil {
			// Try padded variant (some issuers emit padding).
			x, err = base64.URLEncoding.DecodeString(entry.X)
			if err != nil {
				continue
			}
		}
		if len(x) != ed25519.PublicKeySize {
			continue
		}
		newKeys[entry.Kid] = ed25519.PublicKey(x)
	}

	j.mu.Lock()
	j.keys = newKeys
	j.ttl = ttl
	j.fetchedAt = time.Now()
	j.mu.Unlock()

	return nil
}
