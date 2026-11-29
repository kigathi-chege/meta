package httpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"
)

type redirectTestParent struct {
	log      zerolog.Logger
	platform types.Platform
	cookies  *cookies.Cookies
}

func (p *redirectTestParent) GetPlatform() types.Platform  { return p.platform }
func (p *redirectTestParent) GetLogger() *zerolog.Logger   { return &p.log }
func (p *redirectTestParent) GetCookies() *cookies.Cookies { return p.cookies }
func (p *redirectTestParent) GetEndpoint(name string) string {
	return "https://www.facebook.com/" + name
}
func (p *redirectTestParent) IsAuthenticated() bool { return true }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func redirectTestResponse(request *http.Request, statusCode int, location, body string, headers http.Header) *http.Response {
	if headers == nil {
		headers = http.Header{}
	}
	if location != "" {
		headers.Set("Location", location)
	}
	return &http.Response{
		StatusCode:    statusCode,
		Header:        headers,
		Body:          io.NopCloser(strings.NewReader(body)),
		Request:       request,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		ContentLength: int64(len(body)),
	}
}

func newRedirectTestClient(parent Client, handler func(*http.Request) *http.Response) *HTTPClient {
	httpClient := &http.Client{}
	hc := &HTTPClient{parent: parent, log: parent.GetLogger(), HTTP: httpClient}
	httpClient.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return handler(request), nil
	})
	httpClient.CheckRedirect = hc.checkHTTPRedirect
	return hc
}

func redirectTestCookies() *cookies.Cookies {
	c := &cookies.Cookies{Platform: types.Facebook}
	c.UpdateValues(nil)
	c.SetWithScope(cookies.FBCookieXS, "xs-secret", cookies.CookieScope{Domain: ".facebook.com", Path: "/", Secure: true, Issuer: "www.facebook.com"})
	c.SetWithScope(cookies.FBCookieCUser, "123", cookies.CookieScope{Domain: "facebook.com", Path: "/", Issuer: "www.facebook.com"})
	c.SetWithScope(cookies.MetaCookieDatr, "host-only", cookies.CookieScope{HostOnly: true, Host: "www.facebook.com", Path: "/", Secure: true})
	c.Set(cookies.FBCookieSB, "unknown")
	return c
}

func TestRedirectToSiblingHostPreservesScopedCookies(t *testing.T) {
	loginCookies := redirectTestCookies()
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: loginCookies}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		switch request.URL.Hostname() {
		case "www.facebook.com":
			return redirectTestResponse(request, http.StatusFound, "https://web.facebook.com/messages", "", nil)
		case "web.facebook.com":
			return redirectTestResponse(request, http.StatusOK, "", "ok", nil)
		default:
			return redirectTestResponse(request, http.StatusOK, "", "unexpected host", nil)
		}
	})

	_, body, err := hc.MakeRequestOnce(
		context.Background(),
		"https://www.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(true, true),
		nil,
		types.NONE,
	)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("unexpected response body %q", body)
	}
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(requests))
	}
	if got := requests[0].URL.Hostname(); got != "www.facebook.com" {
		t.Fatalf("unexpected first request host %q", got)
	}
	initialCookies := requests[0].Header.Get("Cookie")
	for _, name := range []string{"xs", "c_user", "datr", "sb"} {
		if !strings.Contains(initialCookies, name+"=") {
			t.Fatalf("initial request missing cookie %q in %q", name, initialCookies)
		}
	}
	if got := requests[1].URL.Hostname(); got != "web.facebook.com" {
		t.Fatalf("unexpected redirect host %q", got)
	}
	redirectCookies := requests[1].Header.Get("Cookie")
	for _, name := range []string{"xs", "c_user"} {
		if !strings.Contains(redirectCookies, name+"=") {
			t.Fatalf("redirect request missing scoped cookie %q in %q", name, redirectCookies)
		}
	}
	for _, name := range []string{"datr", "sb"} {
		if strings.Contains(redirectCookies, name+"=") {
			t.Fatalf("redirect request leaked out-of-scope cookie %q in %q", name, redirectCookies)
		}
	}
}

func TestRedirectToUnrelatedHostDoesNotLeakCookies(t *testing.T) {
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: redirectTestCookies()}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		switch request.URL.Hostname() {
		case "www.facebook.com":
			return redirectTestResponse(request, http.StatusFound, "https://example.com/messages", "", nil)
		default:
			return redirectTestResponse(request, http.StatusOK, "", "ok", nil)
		}
	})

	if _, _, err := hc.MakeRequestOnce(
		context.Background(),
		"https://www.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(true, true),
		nil,
		types.NONE,
	); err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(requests))
	}
	if got := requests[1].Header.Get("Cookie"); got != "" {
		t.Fatalf("unrelated redirect host received cookies %q", got)
	}
}

func TestRedirectToLoginPHPStaysTokenInvalidatedRedirect(t *testing.T) {
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: redirectTestCookies()}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		if request.URL.Hostname() == "www.facebook.com" {
			return redirectTestResponse(request, http.StatusFound, "https://web.facebook.com/login.php", "", nil)
		}
		return redirectTestResponse(request, http.StatusOK, "", "unexpected", nil)
	})

	_, _, err := hc.MakeRequestOnce(
		context.Background(),
		"https://www.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(true, true),
		nil,
		types.NONE,
	)
	if !errors.Is(err, ErrTokenInvalidatedRedirect) {
		t.Fatalf("expected token-invalidated redirect, got %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("login redirect was followed to %d requests", len(requests))
	}
}

func TestDeletedSessionCookieStaysTokenInvalidated(t *testing.T) {
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: redirectTestCookies()}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		if request.URL.Hostname() == "www.facebook.com" {
			return redirectTestResponse(request, http.StatusFound, "https://web.facebook.com/messages", "", http.Header{
				"Set-Cookie": {"xs=deleted; Max-Age=-1; Path=/; Domain=.facebook.com"},
			})
		}
		return redirectTestResponse(request, http.StatusOK, "", "unexpected", nil)
	})

	_, _, err := hc.MakeRequestOnce(
		context.Background(),
		"https://www.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(true, true),
		nil,
		types.NONE,
	)
	if !errors.Is(err, ErrTokenInvalidated) {
		t.Fatalf("expected token-invalidated error, got %v", err)
	}
	if errors.Is(err, ErrTokenInvalidatedRedirect) {
		t.Fatalf("cookie deletion was misclassified as a login redirect: %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("deleted-cookie redirect was followed to %d requests", len(requests))
	}
}

func TestUnauthenticatedRedirectDoesNotGainCookies(t *testing.T) {
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: redirectTestCookies()}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		switch request.URL.Hostname() {
		case "www.facebook.com":
			return redirectTestResponse(request, http.StatusFound, "https://web.facebook.com/messages", "", nil)
		default:
			return redirectTestResponse(request, http.StatusOK, "", "ok", nil)
		}
	})

	_, _, err := hc.MakeRequestOnce(
		context.Background(),
		"https://www.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(false, true),
		nil,
		types.NONE,
	)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(requests))
	}
	for i, request := range requests {
		if got := request.Header.Get("Cookie"); got != "" {
			t.Fatalf("unauthenticated request %d gained cookies %q", i, got)
		}
	}
}

func TestInitialRequestUsesCookieScope(t *testing.T) {
	parent := &redirectTestParent{log: zerolog.Nop(), platform: types.Facebook, cookies: redirectTestCookies()}
	var requests []*http.Request
	hc := newRedirectTestClient(parent, func(request *http.Request) *http.Response {
		requests = append(requests, request)
		return redirectTestResponse(request, http.StatusOK, "", "ok", nil)
	})

	_, _, err := hc.MakeRequestOnce(
		context.Background(),
		"https://web.facebook.com/messages",
		http.MethodGet,
		hc.BuildHeaders(true, true),
		nil,
		types.NONE,
	)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(requests))
	}
	got := cookieNames(requests[0].Header.Get("Cookie"))
	for _, name := range []string{"xs", "c_user"} {
		if !got[name] {
			t.Fatalf("initial sibling request missing scoped cookie %q in %q", name, requests[0].Header.Get("Cookie"))
		}
	}
	for _, name := range []string{"datr", "sb"} {
		if got[name] {
			t.Fatalf("initial sibling request leaked out-of-scope cookie %q in %q", name, requests[0].Header.Get("Cookie"))
		}
	}
}

func cookieNames(header string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		out[name] = true
	}
	return out
}
