package session

import (
	"net/http"
	"net/url"

	cookiejar "github.com/juju/persistent-cookiejar"

	toolhttp "github.com/MrZerone29/ipa/engine/ipatool/pkg/http"
)

// jarAdapter exposes the shared juju cookie jar to the ipatool engine, whose
// CookieJar interface is net/http's plus Save.
type jarAdapter struct {
	jar *cookiejar.Jar
}

func (a jarAdapter) Cookies(u *url.URL) []*http.Cookie       { return a.jar.Cookies(u) }
func (a jarAdapter) SetCookies(u *url.URL, c []*http.Cookie) { a.jar.SetCookies(u, c) }
func (a jarAdapter) Save() error                             { return a.jar.Save() }

var _ toolhttp.CookieJar = jarAdapter{}

// NewSharedCookieJar wraps the persistent jar for the ipatool engine.
func NewSharedCookieJar(jar *cookiejar.Jar) toolhttp.CookieJar {
	if jar == nil {
		return nil
	}

	return jarAdapter{jar: jar}
}
