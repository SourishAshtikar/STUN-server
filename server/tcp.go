package server

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"

	"stun-server/pkg/stun"
)

// handleTCPListener accepts incoming TCP connections and spawns a goroutine for each
func handleTCPListener(l net.Listener, wg *sync.WaitGroup) {
	defer wg.Done()
	defer l.Close()
	defer log.Println("TCP listener closed")

	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("Error accepting TCP connection: %v", err)
			continue
		}
		go handleTCPConnection(conn)
	}
}

// handleTCPConnection handles a single TCP connection
func handleTCPConnection(conn net.Conn) {
	defer conn.Close()
	log.Printf("New TCP connection from %s", conn.RemoteAddr())

	// Read at least the 20-byte STUN header
	header := make([]byte, stun.HeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		log.Printf("Failed reading TCP STUN header from %s: %v", conn.RemoteAddr(), err)
		return
	}

	// Validate it's a Binding Request
	if !stun.IsBindingRequest(header) {
		log.Printf("Invalid TCP STUN message type from %s", conn.RemoteAddr())
		return
	}

	// Validate magic cookie
	if !stun.ValidateMagicCookie(header) {
		log.Printf("Invalid magic cookie from %s", conn.RemoteAddr())
		return
	}

	// Extract transaction ID
	transactionID, err := stun.TransactionID(header)
	if err != nil {
		log.Printf("Failed to extract transaction ID: %v", err)
		return
	}

	// Build and send STUN Binding Response with XOR-MAPPED-ADDRESS
	response, err := buildBindingResponse(transactionID, conn.RemoteAddr())
	if err != nil {
		log.Printf("Failed to build response: %v", err)
		return
	}

	if _, err := conn.Write(response); err != nil {
		log.Printf("Failed to write response: %v", err)
		return
	}

	log.Printf("Sent STUN Binding Response to %s", conn.RemoteAddr())
}

// buildBindingResponse creates a STUN Binding Response with XOR-MAPPED-ADDRESS
func buildBindingResponse(transactionID []byte, remoteAddr net.Addr) ([]byte, error) {
	// Parse the remote address
	ip, port, err := parseAddr(remoteAddr)
	if err != nil {
		return nil, err
	}

	// Build XOR-MAPPED-ADDRESS attribute
	xorMappedAddr := stun.BuildXORMappedAddress(ip, port)

	// Calculate message length (attribute header 4 bytes + value + padding)
	attrLen := len(xorMappedAddr)
	padding := (4 - (attrLen % 4)) % 4
	messageLength := uint16(4 + attrLen + padding)

	// Build response
	response := make([]byte, stun.HeaderSize+4+attrLen+padding)
	binary.BigEndian.PutUint16(response[0:2], stun.BindingResponse)
	binary.BigEndian.PutUint16(response[2:4], messageLength)
	binary.BigEndian.PutUint32(response[4:8], stun.MagicCookie)
	copy(response[8:20], transactionID)

	// Add XOR-MAPPED-ADDRESS attribute (type 0x0020)
	offset := stun.HeaderSize
	binary.BigEndian.PutUint16(response[offset:offset+2], 0x0020) // XOR-MAPPED-ADDRESS
	binary.BigEndian.PutUint16(response[offset+2:offset+4], uint16(attrLen))
	copy(response[offset+4:offset+4+attrLen], xorMappedAddr)
	// Padding is already zeroed

	return response, nil
}

// parseAddr extracts IP and port from a net.Addr
func parseAddr(addr net.Addr) (net.IP, int, error) {
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, 0, err
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid IP address: %s", host)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, 0, err
	}

	return ip, port, nil
}
