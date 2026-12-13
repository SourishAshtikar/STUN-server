package main

import (
	"fmt"
	"log"
	"net"
	"time"

	"stun-server/pkg/config"
	"stun-server/pkg/stun"
)

func main() {
	// Load .env file
	if err := config.LoadEnv(".env"); err != nil {
		log.Fatal("Error loading .env file:", err)
	}
	serverAddr := config.GetEnvRequired("SERVER_ADDRESS")

	// Generate a transaction ID
	transactionID, err := stun.GenerateTransactionID()
	if err != nil {
		log.Fatalf("Failed to generate transaction ID: %v", err)
	}

	// Build a valid 20-byte STUN Binding Request using the stun package
	packet, err := stun.NewBindingRequest(transactionID)
	if err != nil {
		log.Fatalf("Failed to create STUN request: %v", err)
	}

	// 1. Test UDP
	udpConn, err := net.DialTimeout("udp", serverAddr, 2*time.Second)
	if err != nil {
		log.Fatalf("UDP dial error: %v", err)
	}
	defer udpConn.Close()

	if _, err = udpConn.Write(packet); err != nil {
		log.Fatalf("UDP write error: %v", err)
	}
	fmt.Println("Sent 20-byte STUN packet over UDP")

	// Receive UDP response
	udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	udpBuf := make([]byte, 1024)
	n, err := udpConn.Read(udpBuf)
	if err != nil {
		log.Fatalf("UDP read error: %v", err)
	}
	fmt.Printf("UDP Response (%d bytes): %s\n", n, string(udpBuf[:n]))

	// 2. Test TCP
	tcpConn, err := net.DialTimeout("tcp", serverAddr, 2*time.Second)
	if err != nil {
		log.Fatalf("TCP dial error: %v", err)
	}
	defer tcpConn.Close()

	if _, err = tcpConn.Write(packet); err != nil {
		log.Fatalf("TCP write error: %v", err)
	}
	fmt.Println("Sent 20-byte STUN packet over TCP")

	// Receive TCP response
	tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	tcpBuf := make([]byte, 1024)
	n, err = tcpConn.Read(tcpBuf)
	if err != nil {
		log.Fatalf("TCP read error: %v", err)
	}
	fmt.Printf("TCP Response (%d bytes): %s\n", n, string(tcpBuf[:n]))
}
