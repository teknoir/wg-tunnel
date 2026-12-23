package gateway

import (
	"net/http"
	"testing"
)

func TestStripRequestHeadersRemovesVerifiedJwt(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer secret")
	h.Set("Verified-Jwt", "eyJhbGciOiJSUzI1NiJ9.payload.sig")
	h.Set("X-Auth-Request-Email", "alice@teknoir.ai")
	h.Set("X-Custom-App-Header", "keep-me")

	stripRequestHeaders(h, nil)

	for _, stripped := range []string{"Authorization", "Verified-Jwt", "X-Auth-Request-Email"} {
		if got := h.Get(stripped); got != "" {
			t.Errorf("header %s was not stripped: got %q", stripped, got)
		}
	}
	if got := h.Get("X-Custom-App-Header"); got != "keep-me" {
		t.Errorf("unrelated header was altered: got %q", got)
	}
}
