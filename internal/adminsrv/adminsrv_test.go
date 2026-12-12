package adminsrv

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/viaveritas/opendns/internal/txtstore"
)

func do(t *testing.T, h http.Handler, method, path, body, authz string) *http.Response {
	t.Helper()
	var br *bytes.Reader
	if body != "" {
		br = bytes.NewReader([]byte(body))
	} else {
		br = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, br)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Result()
}

// noAuth sends a challenge write to a tokenless Handler bound to bind; headers holds Host, Content-Type and Origin.
func noAuth(t *testing.T, bind, method string, headers map[string]string) int {
	t.Helper()
	h := Handler(txtstore.NewMem(), "", bind)
	req := httptest.NewRequest(method, "/acme-challenge", strings.NewReader(`{"fqdn":"_acme-challenge.test.","value":"v"}`))
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Result().StatusCode
}

func TestAuthDisabledWhenTokenEmpty(t *testing.T) {
	headers := map[string]string{"Host": "127.0.0.1:8080", "Content-Type": "application/json"}
	if code := noAuth(t, "127.0.0.1:8080", http.MethodPost, headers); code != http.StatusNoContent {
		t.Fatalf("no-token mode: POST got %d, want 204", code)
	}
	if code := noAuth(t, "127.0.0.1:8080", http.MethodDelete, headers); code != http.StatusNoContent {
		t.Fatalf("no-token mode: DELETE got %d, want 204", code)
	}
}

func TestNoAuthRequiresJSON(t *testing.T) {
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		for _, method := range []string{http.MethodPost, http.MethodDelete} {
			code := noAuth(t, "127.0.0.1:8080", method, map[string]string{"Host": "127.0.0.1:8080", "Content-Type": ct})
			if code != http.StatusUnsupportedMediaType {
				t.Fatalf("%s with Content-Type %q: got %d, want 415", method, ct, code)
			}
		}
	}
	code := noAuth(t, "127.0.0.1:8080", http.MethodPost, map[string]string{"Host": "127.0.0.1:8080", "Content-Type": "application/json; charset=utf-8"})
	if code != http.StatusNoContent {
		t.Fatalf("JSON with charset: got %d, want 204", code)
	}
}

func TestNoAuthRefusesForeignOrigin(t *testing.T) {
	for origin, want := range map[string]int{
		"http://127.0.0.1:8080": http.StatusNoContent,
		"http://evil.example":   http.StatusForbidden,
		"http://127.0.0.1:3000": http.StatusForbidden,
		"null":                  http.StatusForbidden,
		"":                      http.StatusForbidden,
	} {
		code := noAuth(t, "127.0.0.1:8080", http.MethodPost, map[string]string{"Host": "127.0.0.1:8080", "Content-Type": "application/json", "Origin": origin})
		if code != want {
			t.Fatalf("Origin %q: got %d, want %d", origin, code, want)
		}
	}
}

func TestNoAuthRefusesOtherHost(t *testing.T) {
	cases := []struct {
		bind, host string
		want       int
	}{
		{"127.0.0.1:8080", "127.0.0.1:8080", http.StatusNoContent},
		{"127.0.0.1:8080", "localhost:8080", http.StatusNoContent},
		{"127.0.0.1:8080", "evil.example:8080", http.StatusForbidden},
		{"127.0.0.1:8080", "192.168.1.5:8080", http.StatusForbidden},
		{"0.0.0.0:8080", "192.168.1.5:8080", http.StatusNoContent},
		{"0.0.0.0:8080", "[::1]:8080", http.StatusNoContent},
		{"0.0.0.0:8080", "evil.example:8080", http.StatusForbidden},
		{":8080", "localhost", http.StatusNoContent},
		{":8080", "opendns:8080", http.StatusForbidden},
		{"10.0.0.2:8080", "10.0.0.2:8080", http.StatusNoContent},
		{"10.0.0.2:8080", "10.0.0.3:8080", http.StatusForbidden},
		{"10.0.0.2:8080", "localhost:8080", http.StatusForbidden},
		{"admin.internal:8080", "ADMIN.internal:8080", http.StatusNoContent},
		{"admin.internal:8080", "127.0.0.1:8080", http.StatusForbidden},
	}
	for _, c := range cases {
		code := noAuth(t, c.bind, http.MethodPost, map[string]string{"Host": c.host, "Content-Type": "application/json"})
		if code != c.want {
			t.Fatalf("bind %q, Host %q: got %d, want %d", c.bind, c.host, code, c.want)
		}
	}
}

func TestNoAuthOtherMethodsStillNotAllowed(t *testing.T) {
	if code := noAuth(t, "127.0.0.1:8080", http.MethodGet, map[string]string{"Host": "evil.example"}); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: got %d, want 405", code)
	}
}

func TestTokenModeSkipsBrowserChecks(t *testing.T) {
	h := Handler(txtstore.NewMem(), "s3cret", "127.0.0.1:8080")
	req := httptest.NewRequest(http.MethodPost, "/acme-challenge", strings.NewReader(`{"fqdn":"_acme-challenge.test.","value":"v"}`))
	req.Host = "opendns-acme.example.com"
	req.Header.Set("Authorization", "Bearer s3cret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("token mode behind a proxy hostname: got %d, want 204", w.Code)
	}
}

func TestAuthRequiredWhenTokenSet(t *testing.T) {
	h := Handler(txtstore.NewMem(), "s3cret", "127.0.0.1:8080")
	body := `{"fqdn":"_acme-challenge.test.","value":"v"}`

	if r := do(t, h, http.MethodPost, "/acme-challenge", body, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no header: got %d, want 401", r.StatusCode)
	}
	if r := do(t, h, http.MethodPost, "/acme-challenge", body, "Bearer wrong"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", r.StatusCode)
	}
	if r := do(t, h, http.MethodPost, "/acme-challenge", body, "Bearer s3cret"); r.StatusCode != http.StatusNoContent {
		t.Fatalf("correct token: got %d, want 204", r.StatusCode)
	}
	// Bearer is case-insensitive per RFC 7235 §2.1.
	if r := do(t, h, http.MethodPost, "/acme-challenge", body, "bearer s3cret"); r.StatusCode != http.StatusNoContent {
		t.Fatalf("lowercase scheme: got %d, want 204", r.StatusCode)
	}
}

func TestDebugTxtAlsoGated(t *testing.T) {
	store := txtstore.NewMem()
	h := Handler(store, "s3cret", "127.0.0.1:8080")

	if r := do(t, h, http.MethodGet, "/debug/txt", "", ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /debug/txt: got %d, want 401", r.StatusCode)
	}
	if r := do(t, h, http.MethodGet, "/debug/txt", "", "Bearer s3cret"); r.StatusCode != http.StatusOK {
		t.Fatalf("auth /debug/txt: got %d, want 200", r.StatusCode)
	}
}

func TestHealthzAlwaysOpen(t *testing.T) {
	h := Handler(txtstore.NewMem(), "s3cret", "127.0.0.1:8080")
	if r := do(t, h, http.MethodGet, "/healthz", "", ""); r.StatusCode != http.StatusOK {
		t.Fatalf("healthz: got %d, want 200", r.StatusCode)
	}
}

func TestUnauthorizedAdvertisesBearer(t *testing.T) {
	h := Handler(txtstore.NewMem(), "s3cret", "127.0.0.1:8080")
	r := do(t, h, http.MethodPost, "/acme-challenge", `{}`, "")
	if !strings.Contains(r.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("missing WWW-Authenticate: %q", r.Header.Get("WWW-Authenticate"))
	}
}
