package server

import (
	"log"
	"net"
	"sync"

	"stun-server/pkg/stun"
)

// handleUDPConnection handles incoming UDP packets
func handleUDPConnection(conn net.PacketConn, wg *sync.WaitGroup) {
	defer wg.Done()
	defer conn.Close()
	defer log.Println("UDP listener closed")

	// Buffer for incoming UDP packets
	buffer := make([]byte, 1500)

	for {
		n, addr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Printf("Error reading from UDP connection: %v", err)
			continue
		}

		// Validate packet before processing
		if n < stun.HeaderSize {
			log.Printf("Packet too short from %s: %d bytes", addr, n)
			continue
		}

		// Check if it's a Binding Request
		if !stun.IsBindingRequest(buffer[:n]) {
			log.Printf("Invalid STUN message type from %s", addr)
			continue
		}

		// Validate magic cookie
		if !stun.ValidateMagicCookie(buffer[:n]) {
			log.Printf("Invalid magic cookie from %s", addr)
			continue
		}

		// Copy packet data
		packet := make([]byte, n)
		copy(packet, buffer[:n])

		// Process in a goroutine to not block the read loop
		go processSTUNMessage(packet, addr, conn)
	}
}

// processSTUNMessage processes a STUN message and sends a response
func processSTUNMessage(packet []byte, addr net.Addr, conn net.PacketConn) {
	log.Printf("Received %d bytes from %s", len(packet), addr)

	// Extract transaction ID
	transactionID, err := stun.TransactionID(packet)
	if err != nil {
		log.Printf("Failed to extract transaction ID from %s: %v", addr, err)
		return
	}

	// Build and send STUN Binding Response with XOR-MAPPED-ADDRESS
	response, err := buildBindingResponse(transactionID, addr)
	if err != nil {
		log.Printf("Failed to build response for %s: %v", addr, err)
		return
	}

	if _, err := conn.WriteTo(response, addr); err != nil {
		log.Printf("Failed to send response to %s: %v", addr, err)
		return
	}

	log.Printf("Sent STUN Binding Response to %s", addr)
}
