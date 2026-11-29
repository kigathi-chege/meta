package cookies

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/types"
)

type MetaCookieName string

const (
	// MetaCookieDatr seems to be a session ID that's displayed in security settings
	MetaCookieDatr             MetaCookieName = "datr"
	MetaCookieDevicePixelRatio MetaCookieName = "dpr"

	// FBCookieXS is the main session cookie for Facebook
	FBCookieXS MetaCookieName = "xs"
	// FBCookieCUser contains the user ID for Facebook
	FBCookieCUser MetaCookieName = "c_user"

	FBCookieSB               MetaCookieName = "sb"
	FBCookieFR               MetaCookieName = "fr"
	FBCookieWindowDimensions MetaCookieName = "wd"
	FBCookiePresence         MetaCookieName = "presence"
	FBCookieOO               MetaCookieName = "oo"

	// IGCookieSessionID is the main session cookie for Instagram
	IGCookieSessionID MetaCookieName = "sessionid"
	// IGCookieCSRFToken is the CSRF token for Instagram which must match the one in request headers
	IGCookieCSRFToken MetaCookieName = "csrftoken"
	// IGCookieDSUserID contains the user ID for Instagram
	IGCookieDSUserID MetaCookieName = "ds_user_id"

	IGCookieMachineID MetaCookieName = "mid"
	IGCookieDeviceID  MetaCookieName = "ig_did"
	IGCookieRUR       MetaCookieName = "rur"
	IGCookieSHBID     MetaCookieName = "shbid"
	IGCookieSHBTS     MetaCookieName = "shbts"
)

var FBRequiredCookies = []MetaCookieName{FBCookieXS, FBCookieCUser, MetaCookieDatr}
var IGRequiredCookies = []MetaCookieName{IGCookieSessionID, IGCookieCSRFToken, IGCookieDSUserID}
var IGOptionalCookies = []MetaCookieName{IGCookieRUR, IGCookieSHBID, IGCookieSHBTS, IGCookieMachineID, IGCookieDeviceID}

// CookieScope is the provider-issued scope for a cookie. Cookies without a
// scope entry are treated as unknown and are only sent back to the host that
// originated the request they were attached to.
type CookieScope struct {
	Domain   string    `json:"domain,omitempty"`
	Host     string    `json:"host,omitempty"`
	HostOnly bool      `json:"host_only,omitempty"`
	Path     string    `json:"path,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
}

type Cookies struct {
	Platform types.Platform
	values   map[MetaCookieName]string
	scopes   map[MetaCookieName]CookieScope
	lock     sync.RWMutex

	igWWWClaim string
}

func (c *Cookies) UpdateValues(newValues map[MetaCookieName]string) {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.values = make(map[MetaCookieName]string)
	c.scopes = nil
	for k, v := range newValues {
		c.values[MetaCookieName(k)] = v
	}
}

type cookiesJSON struct {
	Values map[MetaCookieName]string      `json:"values"`
	Scopes map[MetaCookieName]CookieScope `json:"scopes,omitempty"`
}

func (c *Cookies) MarshalJSON() ([]byte, error) {
	c.lock.RLock()
	defer c.lock.RUnlock()
	if len(c.scopes) == 0 {
		return json.Marshal(c.values)
	}
	return json.Marshal(cookiesJSON{Values: c.values, Scopes: c.scopes})
}

func (c *Cookies) UnmarshalJSON(data []byte) error {
	c.lock.Lock()
	defer c.lock.Unlock()
	var values map[MetaCookieName]string
	if err := json.Unmarshal(data, &values); err == nil {
		c.values = values
		c.scopes = nil
		return nil
	}
	var decoded cookiesJSON
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	c.values = decoded.Values
	c.scopes = decoded.Scopes
	if c.values == nil {
		c.values = make(map[MetaCookieName]string)
	}
	return nil
}

func (c *Cookies) String() string {
	c.lock.RLock()
	defer c.lock.RUnlock()
	var out []string
	for k, v := range c.values {
		out = append(out, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(out, "; ")
}

func (c *Cookies) GetViewports() (width, height string) {
	c.lock.RLock()
	defer c.lock.RUnlock()
	pxs := strings.Split(c.values[FBCookieWindowDimensions], "x")
	if len(pxs) != 2 {
		return "1920", "1003"
	}
	return pxs[0], pxs[1]
}

func (c *Cookies) GetMissingCookieNames() []MetaCookieName {
	c.lock.RLock()
	defer c.lock.RUnlock()
	var missingCookies []MetaCookieName
	if c.Platform.IsMessenger() {
		missingCookies = slices.Clone(FBRequiredCookies)
	} else {
		missingCookies = slices.Clone(IGRequiredCookies)
	}
	return slices.DeleteFunc(missingCookies, func(name MetaCookieName) bool {
		return c.values[name] != ""
	})
}

func (c *Cookies) IsLoggedIn() bool {
	if c == nil {
		return false
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	var cookieKey MetaCookieName
	if c.Platform.IsMessenger() {
		cookieKey = FBCookieXS
	} else {
		cookieKey = IGCookieSessionID
	}
	return c.values[cookieKey] != ""
}

func (c *Cookies) GetUserID() int64 {
	c.lock.RLock()
	defer c.lock.RUnlock()
	var cookieKey MetaCookieName
	if c.Platform.IsMessenger() {
		cookieKey = FBCookieCUser
	} else {
		cookieKey = IGCookieDSUserID
	}
	userID, _ := strconv.ParseInt(c.values[cookieKey], 10, 64)
	return userID
}

func (c *Cookies) Get(key MetaCookieName) string {
	c.lock.RLock()
	defer c.lock.RUnlock()
	return c.values[key]
}

func (c *Cookies) GetAll() map[MetaCookieName]string {
	c.lock.RLock()
	defer c.lock.RUnlock()
	newMap := map[MetaCookieName]string{}
	for key, val := range c.values {
		newMap[key] = val
	}
	return newMap
}

func (c *Cookies) GetNames() []string {
	if c == nil {
		return nil
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	names := make([]string, 0, len(c.values))
	for key, val := range c.values {
		if val != "" {
			names = append(names, string(key))
		}
	}
	slices.Sort(names)
	return names
}

func (c *Cookies) Set(key MetaCookieName, value string) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.values == nil {
		c.values = make(map[MetaCookieName]string)
	}
	c.values[key] = value
	delete(c.scopes, key)
}

func (c *Cookies) SetWithScope(key MetaCookieName, value string, scope CookieScope) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.values == nil {
		c.values = make(map[MetaCookieName]string)
	}
	c.values[key] = value
	if normalized, ok := normalizeCookieScope(scope); ok {
		if c.scopes == nil {
			c.scopes = make(map[MetaCookieName]CookieScope)
		}
		c.scopes[key] = normalized
	} else {
		delete(c.scopes, key)
	}
}

func (c *Cookies) CopyFrom(other *Cookies) {
	if c == nil || other == nil {
		return
	}
	values, scopes, claim := other.snapshot()
	c.lock.Lock()
	defer c.lock.Unlock()
	c.values = values
	c.scopes = scopes
	c.igWWWClaim = claim
}

func (c *Cookies) snapshot() (map[MetaCookieName]string, map[MetaCookieName]CookieScope, string) {
	if c == nil {
		return nil, nil, ""
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	values := make(map[MetaCookieName]string, len(c.values))
	for key, value := range c.values {
		values[key] = value
	}
	var scopes map[MetaCookieName]CookieScope
	if len(c.scopes) > 0 {
		scopes = make(map[MetaCookieName]CookieScope, len(c.scopes))
		for key, scope := range c.scopes {
			scopes[key] = scope
		}
	}
	return values, scopes, c.igWWWClaim
}

func (c *Cookies) GetWWWClaim() string {
	if c == nil {
		return ""
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	return c.igWWWClaim
}

func (c *Cookies) SetWWWClaim(claim string) {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.igWWWClaim = claim
}

func (c *Cookies) UpdateFromResponse(r *http.Response) {
	if c == nil || r == nil {
		return
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.values == nil {
		c.values = make(map[MetaCookieName]string)
	}
	now := time.Now()
	for _, rawCookie := range r.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(rawCookie)
		if err != nil {
			continue
		}
		name := MetaCookieName(cookie.Name)
		if cookie.MaxAge < 0 || (cookie.MaxAge == 0 && !cookie.Expires.IsZero() && cookie.Expires.Before(now)) {
			delete(c.values, name)
			delete(c.scopes, name)
			continue
		}
		c.values[name] = cookie.Value
		if scope, ok := cookieScopeFromSetCookie(cookie, r, now); ok {
			if c.scopes == nil {
				c.scopes = make(map[MetaCookieName]CookieScope)
			}
			c.scopes[name] = scope
		} else {
			delete(c.scopes, name)
		}
	}
	if c.Platform == types.Instagram {
		for _, rawCookie := range r.Header.Values("Set-Cookie") {
			c.updateRawIGRoutingCookie(rawCookie, now)
		}
	}
	if wwwClaim := r.Header.Get("x-ig-set-www-claim"); wwwClaim != "" {
		c.igWWWClaim = wwwClaim
	}
}

func (c *Cookies) updateRawIGRoutingCookie(rawCookie string, now time.Time) {
	pair, attributes, _ := strings.Cut(rawCookie, ";")
	name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
	if !ok {
		return
	}
	cookieName := MetaCookieName(strings.TrimSpace(name))
	if !slices.Contains(IGOptionalCookies, cookieName) {
		return
	}

	var maxAge *int64
	expired := false
	for _, rawAttribute := range strings.Split(attributes, ";") {
		attribute, attributeValue, hasValue := strings.Cut(strings.TrimSpace(rawAttribute), "=")
		if !hasValue {
			continue
		}
		switch strings.ToLower(attribute) {
		case "max-age":
			parsedMaxAge, err := strconv.ParseInt(strings.TrimSpace(attributeValue), 10, 64)
			if err == nil {
				maxAge = &parsedMaxAge
			}
		case "expires":
			expires, err := http.ParseTime(strings.TrimSpace(attributeValue))
			expired = err == nil && expires.Before(now)
		}
	}
	remove := (maxAge != nil && *maxAge <= 0) || (maxAge == nil && expired)
	if remove {
		delete(c.values, cookieName)
		delete(c.scopes, cookieName)
	} else if c.values != nil {
		c.values[cookieName] = strings.TrimSpace(value)
	}
}

func cookieScopeFromSetCookie(cookie *http.Cookie, r *http.Response, now time.Time) (CookieScope, bool) {
	var requestURL *url.URL
	if r != nil && r.Request != nil {
		requestURL = r.Request.URL
	}
	path := cookie.Path
	if path == "" && requestURL != nil {
		path = defaultCookiePath(requestURL.Path)
	}
	expires := cookie.Expires
	if cookie.MaxAge > 0 {
		expires = now.Add(time.Duration(cookie.MaxAge) * time.Second)
	}
	scope := CookieScope{
		Path:    path,
		Secure:  cookie.Secure,
		Expires: expires,
	}
	if domain := normalizeCookieDomain(cookie.Domain); domain != "" {
		scope.Domain = domain
		return normalizeCookieScope(scope)
	}
	if requestURL != nil {
		scope.HostOnly = true
		scope.Host = strings.ToLower(requestURL.Hostname())
		return normalizeCookieScope(scope)
	}
	return CookieScope{}, false
}

func normalizeCookieScope(scope CookieScope) (CookieScope, bool) {
	scope.Domain = normalizeCookieDomain(scope.Domain)
	scope.Host = strings.ToLower(strings.TrimSpace(scope.Host))
	if scope.Path == "" {
		scope.Path = "/"
	} else if !strings.HasPrefix(scope.Path, "/") {
		scope.Path = "/" + scope.Path
	}
	if scope.Domain != "" {
		scope.HostOnly = false
		scope.Host = ""
		return scope, true
	}
	if scope.HostOnly && scope.Host != "" {
		return scope, true
	}
	return CookieScope{}, false
}

func normalizeCookieDomain(domain string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func defaultCookiePath(requestPath string) string {
	if requestPath == "" || requestPath[0] != '/' {
		return "/"
	}
	lastSlash := strings.LastIndex(requestPath, "/")
	if lastSlash <= 0 {
		return "/"
	}
	return requestPath[:lastSlash]
}

func cookiePathMatch(requestPath, cookiePath string) bool {
	if requestPath == "" {
		requestPath = "/"
	}
	if cookiePath == "" {
		cookiePath = "/"
	}
	if !strings.HasPrefix(cookiePath, "/") {
		cookiePath = "/" + cookiePath
	}
	if requestPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(requestPath, cookiePath) {
		return false
	}
	if strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return len(requestPath) > len(cookiePath) && requestPath[len(cookiePath)] == '/'
}

func (scope CookieScope) matches(requestURL *url.URL, host string, now time.Time) bool {
	if !scope.Expires.IsZero() && !scope.Expires.After(now) {
		return false
	}
	if scope.Secure && requestURL.Scheme != "https" {
		return false
	}
	if scope.Path != "" && !cookiePathMatch(requestURL.Path, scope.Path) {
		return false
	}
	if scope.HostOnly {
		return scope.Host != "" && strings.EqualFold(host, scope.Host)
	}
	return scope.Domain != "" && (host == scope.Domain || strings.HasSuffix(host, "."+scope.Domain))
}

// CookieHeaderForURL returns the Cookie header value for cookies whose known
// scope matches the given URL. Cookies without scope information are only
// included when unknownCookieHost exactly matches the URL host.
func (c *Cookies) CookieHeaderForURL(u *url.URL, unknownCookieHost string) string {
	if c == nil || u == nil {
		return ""
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	host := strings.ToLower(u.Hostname())
	unknownCookieHost = strings.ToLower(strings.TrimSpace(unknownCookieHost))
	now := time.Now()
	var out []string
	for name, value := range c.values {
		scope, known := c.scopes[name]
		if known {
			if !scope.matches(u, host, now) {
				continue
			}
		} else if unknownCookieHost == "" || host != unknownCookieHost {
			continue
		}
		out = append(out, string(name)+"="+value)
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}
