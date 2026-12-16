// Package webui embeds the single-page web interface served by the HTTP
// server. The UI drives every feature of the tool from a browser.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed assets
var assets embed.FS

// FS returns the embedded UI rooted at the assets directory.
func FS() (http.FileSystem, error) {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		return nil, err
	}

	return http.FS(sub), nil
}
