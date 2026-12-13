package main

import (
	"log"

	"stun-server/pkg/config"
	"stun-server/server"
)

func main() {
	// Load .env file if it exists
	if err := config.LoadEnv(".env"); err != nil {
		log.Printf("Warning: Could not load .env file: %v", err)
	}

	// Get addresses from environment or use defaults
	tcpAddr := config.GetEnv("TCP_ADDRESS", ":3478")
	udpAddr := config.GetEnv("UDP_ADDRESS", ":3478")

	log.Printf("Starting STUN server on TCP: %s, UDP: %s", tcpAddr, udpAddr)

	if err := server.Run(tcpAddr, udpAddr); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
