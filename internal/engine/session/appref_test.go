package session

import "testing"

func TestParseAppRef(t *testing.T) {
	cases := []struct {
		in       string
		bundleID string
		appID    string
	}{
		{"https://apps.apple.com/us/app/youtube/id544007664", "", "544007664"},
		{"https://apps.apple.com/app/id544007664?mt=8", "", "544007664"},
		{"https://apps.apple.com/vn/app/youtube-watch-listen-stream/id544007664", "", "544007664"},
		{"https://apps.apple.com/us/app/youtube/id544007664?bundleId=com.google.ios.youtube", "com.google.ios.youtube", "544007664"},
		{"id544007664", "", "544007664"},
		{"ID544007664", "", "544007664"},
		{"544007664", "", "544007664"},
		{"com.google.ios.youtube", "com.google.ios.youtube", ""},
		{"  com.google.ios.youtube  ", "com.google.ios.youtube", ""},
		{"minecraft", "", ""},
		{"", "", ""},
		{"id", "", ""},
		{"https://example.com/id123", "", ""},
	}

	for _, c := range cases {
		got := ParseAppRef(c.in)
		if got.BundleID != c.bundleID || got.AppID != c.appID {
			t.Errorf("ParseAppRef(%q) = %+v, want bundle %q id %q", c.in, got, c.bundleID, c.appID)
		}
	}
}
