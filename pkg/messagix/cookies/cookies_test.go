package cookies

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/types"
)

const concurrencyIterations = 500

// Cookies is stored in the user login metadata, so it gets marshaled from
// whichever goroutine calls UserLogin.Save while HTTP responses keep updating
// it. Run both at once to make sure the map is never touched without the lock.
func TestCookiesConcurrentMarshalAndUpdate(t *testing.T) {
	c := &Cookies{}
	c.UpdateValues(map[MetaCookieName]string{IGCookieSessionID: "session"})

	errs := make(chan error, concurrencyIterations)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range concurrencyIterations {
			c.Set(IGCookieRUR, strconv.Itoa(i))
		}
	}()
	go func() {
		defer wg.Done()
		for range concurrencyIterations {
			if _, err := json.Marshal(c); err != nil {
				errs <- err
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range concurrencyIterations {
			if err := json.Unmarshal([]byte(`{"sessionid":"other"}`), c); err != nil {
				errs <- err
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Unexpected error: %v", err)
	}
}

func TestCookiesConcurrentWWWClaim(t *testing.T) {
	c := &Cookies{}
	c.UpdateValues(nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range concurrencyIterations {
			c.SetWWWClaim(strconv.Itoa(i))
		}
	}()
	go func() {
		defer wg.Done()
		for range concurrencyIterations {
			c.GetWWWClaim()
		}
	}()
	wg.Wait()
}

func cookieHeaderMap(t *testing.T, header string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			t.Fatalf("invalid cookie pair %q", part)
		}
		out[name] = value
	}
	return out
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("failed to parse URL %q: %v", raw, err)
	}
	return u
}

func TestCookieHeaderForURLScopesCookies(t *testing.T) {
	c := &Cookies{Platform: types.Facebook}
	c.UpdateValues(nil)
	c.SetWithScope(FBCookieXS, "xs-secret", CookieScope{Domain: ".facebook.com", Path: "/", Secure: true, Issuer: "www.facebook.com"})
	c.SetWithScope(FBCookieCUser, "123", CookieScope{Domain: "facebook.com", Path: "/", Issuer: "www.facebook.com"})
	c.SetWithScope(MetaCookieDatr, "host-only", CookieScope{HostOnly: true, Host: "www.facebook.com", Path: "/", Secure: true})
	c.SetWithScope(FBCookieWindowDimensions, "800x600", CookieScope{Domain: ".facebook.com", Path: "/messages", Secure: true, Issuer: "www.facebook.com"})
	c.SetWithScope(FBCookieFR, "expired", CookieScope{Domain: ".facebook.com", Path: "/", Expires: time.Now().Add(-time.Hour), Issuer: "www.facebook.com"})
	c.Set(FBCookieSB, "unknown")

	tests := []struct {
		name     string
		url      string
		fallback string
		want     []string
		absent   []string
	}{
		{
			name:     "sibling host gets domain cookies only",
			url:      "https://web.facebook.com/messages",
			fallback: "www.facebook.com",
			want:     []string{"xs", "c_user", "wd"},
			absent:   []string{"datr", "fr", "sb"},
		},
		{
			name:     "same host gets host-only and unknown cookies",
			url:      "https://www.facebook.com/messages",
			fallback: "www.facebook.com",
			want:     []string{"xs", "c_user", "datr", "wd", "sb"},
			absent:   []string{"fr"},
		},
		{
			name:     "path restricted cookie stays on its path",
			url:      "https://www.facebook.com/other",
			fallback: "www.facebook.com",
			want:     []string{"xs", "c_user", "datr", "sb"},
			absent:   []string{"wd", "fr"},
		},
		{
			name:     "secure cookies are not sent over http",
			url:      "http://web.facebook.com/messages",
			fallback: "www.facebook.com",
			want:     []string{"c_user"},
			absent:   []string{"xs", "datr", "wd", "fr", "sb"},
		},
		{
			name:     "unrelated host gets no cookies",
			url:      "https://example.com/messages",
			fallback: "www.facebook.com",
			want:     nil,
			absent:   []string{"xs", "c_user", "datr", "wd", "fr", "sb"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cookieHeaderMap(t, c.CookieHeaderForURL(mustParseURL(t, tt.url), tt.fallback))
			for _, name := range tt.want {
				if _, ok := got[name]; !ok {
					t.Errorf("expected cookie %q in header %q", name, c.CookieHeaderForURL(mustParseURL(t, tt.url), tt.fallback))
				}
			}
			for _, name := range tt.absent {
				if _, ok := got[name]; ok {
					t.Errorf("unexpected cookie %q in header %q", name, c.CookieHeaderForURL(mustParseURL(t, tt.url), tt.fallback))
				}
			}
		})
	}
}

func TestUpdateFromResponseStoresCookieScope(t *testing.T) {
	requestURL := mustParseURL(t, "https://www.facebook.com/messages")
	response := &http.Response{
		Request: &http.Request{URL: requestURL},
		Header: http.Header{
			"Set-Cookie": {
				"xs=domain-secret; Path=/; Domain=.facebook.com; Secure; Expires=Wed, 21 Oct 2037 07:28:00 GMT",
				"datr=host-secret; Path=/",
				"sb=deleted; Max-Age=-1; Path=/",
			},
		},
	}
	c := &Cookies{Platform: types.Facebook}
	c.UpdateValues(map[MetaCookieName]string{FBCookieSB: "old"})
	c.UpdateFromResponse(response)

	webHeader := cookieHeaderMap(t, c.CookieHeaderForURL(mustParseURL(t, "https://web.facebook.com/messages"), ""))
	if webHeader["xs"] != "domain-secret" {
		t.Fatalf("expected domain cookie on sibling host, got %v", webHeader)
	}
	if _, ok := webHeader["datr"]; ok {
		t.Fatalf("host-only cookie leaked to sibling host: %v", webHeader)
	}
	if _, ok := webHeader["sb"]; ok {
		t.Fatalf("deleted cookie was not removed: %v", webHeader)
	}

	wwwHeader := cookieHeaderMap(t, c.CookieHeaderForURL(requestURL, ""))
	if wwwHeader["datr"] != "host-secret" || wwwHeader["xs"] != "domain-secret" {
		t.Fatalf("expected scoped cookies on origin host, got %v", wwwHeader)
	}
}

func TestCookiesJSONPreservesScopeAndReadsLegacyMap(t *testing.T) {
	c := &Cookies{Platform: types.Facebook}
	c.UpdateValues(nil)
	c.SetWithScope(FBCookieXS, "xs-secret", CookieScope{Domain: ".facebook.com", Path: "/", Secure: true, Issuer: "www.facebook.com"})

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("failed to marshal cookies: %v", err)
	}
	if !strings.Contains(string(data), `"scopes"`) {
		t.Fatalf("expected scoped cookies JSON to include scopes, got %s", data)
	}
	var decoded Cookies
	decoded.Platform = types.Facebook
	if err = json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal scoped cookies: %v", err)
	}
	header := cookieHeaderMap(t, decoded.CookieHeaderForURL(mustParseURL(t, "https://web.facebook.com/messages"), ""))
	if header["xs"] != "xs-secret" {
		t.Fatalf("scope did not survive JSON round trip: %v", header)
	}

	var legacy Cookies
	legacy.Platform = types.Facebook
	if err = json.Unmarshal([]byte(`{"xs":"legacy","c_user":"123"}`), &legacy); err != nil {
		t.Fatalf("failed to unmarshal legacy cookies: %v", err)
	}
	if got := legacy.CookieHeaderForURL(mustParseURL(t, "https://web.facebook.com/messages"), "www.facebook.com"); got != "" {
		t.Fatalf("legacy cookies without scope leaked to sibling host: %q", got)
	}
	if got := legacy.CookieHeaderForURL(mustParseURL(t, "https://www.facebook.com/messages"), "www.facebook.com"); !strings.Contains(got, "xs=legacy") {
		t.Fatalf("legacy cookies missing on origin host: %q", got)
	}
}

func TestCookieScopeRejectsInvalidDomainAndPublicSuffix(t *testing.T) {
	c := &Cookies{Platform: types.Facebook}
	c.UpdateValues(nil)
	c.SetWithScope(FBCookieXS, "public-suffix", CookieScope{Domain: "com", Issuer: "www.facebook.com", Path: "/"})
	c.SetWithScope(FBCookieCUser, "wrong-origin", CookieScope{Domain: "example.com", Issuer: "www.facebook.com", Path: "/"})
	c.SetWithScope(MetaCookieDatr, "valid", CookieScope{Domain: ".facebook.com", Issuer: "www.facebook.com", Path: "/"})

	for _, target := range []string{"https://web.facebook.com/messages", "https://example.com/"} {
		got := cookieHeaderMap(t, c.CookieHeaderForURL(mustParseURL(t, target), ""))
		if _, ok := got["xs"]; ok {
			t.Fatalf("public-suffix cookie sent to %s: %v", target, got)
		}
		if _, ok := got["c_user"]; ok {
			t.Fatalf("wrong-origin cookie sent to %s: %v", target, got)
		}
	}
	got := cookieHeaderMap(t, c.CookieHeaderForURL(mustParseURL(t, "https://web.facebook.com/messages"), ""))
	if got["datr"] != "valid" {
		t.Fatalf("valid scoped cookie missing: %v", got)
	}
}
