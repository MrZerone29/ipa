package server

import (
	"net/http"
	"path"
	"strings"
)

// Version is the build version, overridden at link time by the release
// workflow (-X ...internal/server.Version=...).
var Version = "dev"

// webHandler serves the embedded UI, falling back to index.html for client
// side routes.
func (s *Server) webHandler() http.Handler {
	fs := s.opts.WebFS

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")

		if clean != "" && clean != "." {
			f, err := fs.Open(clean)
			if err == nil {
				info, statErr := f.Stat()
				f.Close()

				if statErr == nil && !info.IsDir() {
					// Assets are revalidated so an upgraded binary never serves
					// a stale UI.
					w.Header().Set("Cache-Control", "no-cache")
					http.FileServer(fs).ServeHTTP(w, r)

					return
				}
			}
		}

		serveIndex(w, r, fs)
	})
}

// serveIndex writes index.html for a client-side route. It bypasses
// http.FileServer, which would redirect /index.html to /.
func serveIndex(w http.ResponseWriter, r *http.Request, fs http.FileSystem) {
	f, err := fs.Open("index.html")
	if err != nil {
		http.NotFound(w, r)

		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		http.Error(w, "index.html unavailable", http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")

	http.ServeContent(w, r, "index.html", info.ModTime(), f)
}
