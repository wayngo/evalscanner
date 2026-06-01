package main

import (
	"log"
	"os"

	"github.com/wayngo/evalscanner/internal/server"
)

func main() {
	// Listen address: host:port. ":8080" means port 8080 on this machine (all interfaces).
	addr := ":8080"
	if port := os.Getenv("PORT"); port != "" {
		if port[0] == ':' {
			addr = port
		} else {
			addr = ":" + port
		}
	}

	srv := server.New(addr)

	// Run blocks here — the process stays alive until you stop it or an error occurs.
	if err := srv.Run(); err != nil {
		log.Fatal(err)
	}
}
