package session

import (
	"net/url"
	"regexp"
	"strings"
)

// AppRef is a parsed app reference: a bundle ID, an App Store ID, or both
// when the input was an App Store URL.
type AppRef struct {
	BundleID string
	AppID    string
}

// IsEmpty reports that nothing usable was found in the input.
func (r AppRef) IsEmpty() bool {
	return r.BundleID == "" && r.AppID == ""
}

var numericID = regexp.MustCompile(`^[0-9]+$`)

// ParseAppRef accepts what people paste into a search box: an App Store URL
// (apps.apple.com/.../id123456, with or without a slug, country or query),
// an "id123456" ID, a bare numeric ID, or a bundle ID. An unrecognized
// single word is treated as a search term (BundleID empty, no AppID).
func ParseAppRef(input string) AppRef {
	s := strings.TrimSpace(input)
	if s == "" {
		return AppRef{}
	}

	if u, err := url.Parse(s); err == nil && u.Host != "" && strings.Contains(s, "://") {
		if strings.Contains(strings.ToLower(u.Host), "apple.com") {
			return parseStoreURL(u)
		}

		// Some other link: never mistake it for a bundle ID.
		return AppRef{}
	}

	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "id") && numericID.MatchString(lower[2:]) {
		return AppRef{AppID: lower[2:]}
	}

	if numericID.MatchString(s) {
		return AppRef{AppID: s}
	}

	// A bundle ID looks like reverse-DNS: at least one dot, no spaces.
	if strings.Contains(s, ".") && !strings.ContainsAny(s, " \t\n") {
		return AppRef{BundleID: s}
	}

	return AppRef{}
}

// parseStoreURL pulls the numeric ID (and a bundle ID when the URL carries
// one, e.g. ?mt=8&bundleId=...) out of an App Store link.
func parseStoreURL(u *url.URL) AppRef {
	var ref AppRef

	for _, part := range strings.Split(u.Path, "/") {
		if strings.HasPrefix(strings.ToLower(part), "id") && numericID.MatchString(part[2:]) {
			ref.AppID = part[2:]

			break
		}
	}

	if ref.AppID == "" {
		// Some links put the ID in a query parameter.
		if id := u.Query().Get("id"); numericID.MatchString(id) {
			ref.AppID = id
		}
	}

	if b := u.Query().Get("bundleId"); b != "" {
		ref.BundleID = b
	}

	return ref
}
