package passkey

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
)

//go:embed page.html page.js page.css
var files embed.FS

var errExpired = errors.New("this link is no longer valid")

// Handler returns the web server. It only answers requests with the random id
// of a login or registration.
func (s *Service) Handler() http.Handler {
	local := s.LocalHandler()
	mux := http.NewServeMux()
	mux.Handle("/", local)
	mux.HandleFunc("POST /{kind}/{id}/{step}", func(w http.ResponseWriter, r *http.Request) {
		if s.Peer != nil && !s.knows(r.PathValue("id")) {
			s.Peer.Forward(w, r)
			return
		}
		local.ServeHTTP(w, r)
	})
	return mux
}

// LocalHandler does not ask the other server.
func (s *Service) LocalHandler() http.Handler {
	mux := http.NewServeMux()
	for _, name := range []string{"page.js", "page.css"} {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, files, name) })
	}
	for path, registration := range map[string]bool{"login": false, "register": true} {
		mux.HandleFunc("GET /"+path+"/{id}", func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, files, "page.html")
		})
		mux.HandleFunc("POST /"+path+"/{id}/options", func(w http.ResponseWriter, r *http.Request) {
			options, err := s.options(r.PathValue("id"), registration)
			reply(w, options, err)
		})
		mux.HandleFunc("POST /"+path+"/{id}/finish", func(w http.ResponseWriter, r *http.Request) {
			answer, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			var next string
			if err == nil {
				next, err = s.finish(r.PathValue("id"), registration, answer)
			}
			reply(w, map[string]string{"next": next}, err)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := "failed"
		if errors.Is(err, errExpired) {
			code = "expired"
		} else {
			log.Printf("passkey: %s", strings.ReplaceAll(err.Error(), "\n", " "))
		}
		w.WriteHeader(http.StatusBadRequest)
		v = map[string]string{"error": code}
	}
	json.NewEncoder(w).Encode(v)
}
