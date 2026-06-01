package server

import (
	"fmt"
	"log"
	"net/http"

	"github.com/wayngo/evalscanner/internal/handler"
)

// Server wraps the HTTP server and its routes.
type Server struct {
	httpServer *http.Server
}

// New builds a Server that will listen on addr when Run is called.
// addr uses Go's listen format, e.g. ":8080" (port 8080 on all network interfaces).
func New(addr string) *Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handler.Health)
	mux.HandleFunc("POST /scan", handler.Scan)

	return &Server{
		httpServer: &http.Server{
			Addr:    addr,
			Handler: mux,
		},
	}
}

// Run starts listening for HTTP requests and blocks until the server stops or errors.
func (s *Server) Run() error {
	log.Printf("server listening on http://localhost%s", s.httpServer.Addr)
	log.Print("press Ctrl+C in this terminal to stop")

	if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("listen and serve: %w", err)
	}
	return nil
}
