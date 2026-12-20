package controllers

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestExternalClientIPOnlyTrustsLoopbackProxyPeer(t *testing.T) {
	for _, test := range []struct{ peer, forwarded, want string }{
		{"198.51.100.2:4000", "203.0.113.2", "198.51.100.2"},
		{"127.0.0.1:4000", "203.0.113.2, 198.51.100.2", "198.51.100.2"},
		{"[::1]:4000", "203.0.113.2, 2001:db8::2", "2001:db8::2"},
		{"127.0.0.1:4000", "203.0.113.2, malformed", "127.0.0.1"},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/external-auth/flows", nil)
		c.Request.RemoteAddr = test.peer
		c.Request.Header.Set("X-Forwarded-For", test.forwarded)
		if got := externalClientIP(c); got != test.want {
			t.Fatalf("proxy peer = %q, forwarded = %q: got %q, want %q", test.peer, test.forwarded, got, test.want)
		}
	}
}
