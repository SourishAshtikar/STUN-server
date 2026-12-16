package main

import (
	"encoding/binary"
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
	fmt.Println("Sent 20-byte STUN Binding Request over UDP")

	// Receive UDP response
	udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	udpBuf := make([]byte, 1024)
	n, err := udpConn.Read(udpBuf)
	if err != nil {
		log.Fatalf("UDP read error: %v", err)
	}
	fmt.Println("--- UDP Response ---")
	printSTUNResponse(udpBuf[:n])

	// 2. Test TCP
	tcpConn, err := net.DialTimeout("tcp", serverAddr, 2*time.Second)
	if err != nil {
		log.Fatalf("TCP dial error: %v", err)
	}
	defer tcpConn.Close()

	if _, err = tcpConn.Write(packet); err != nil {
		log.Fatalf("TCP write error: %v", err)
	}
	fmt.Println("Sent 20-byte STUN Binding Request over TCP")

	// Receive TCP response
	tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	tcpBuf := make([]byte, 1024)
	n, err = tcpConn.Read(tcpBuf)
	if err != nil {
		log.Fatalf("TCP read error: %v", err)
	}
	fmt.Println("--- TCP Response ---")
	printSTUNResponse(tcpBuf[:n])
}

// printSTUNResponse parses and displays a STUN response in human-readable format
func printSTUNResponse(data []byte) {
	if len(data) < stun.HeaderSize {
		fmt.Printf("  ERROR: Response too short (%d bytes)\n", len(data))
		return
	}

	// Parse header
	msgType := binary.BigEndian.Uint16(data[0:2])
	msgLength := binary.BigEndian.Uint16(data[2:4])
	magicCookie := binary.BigEndian.Uint32(data[4:8])
	transactionID := data[8:20]

	fmt.Printf("  Message Type: 0x%04X (%s)\n", msgType, messageTypeName(msgType))
	fmt.Printf("  Message Length: %d bytes\n", msgLength)
	fmt.Printf("  Magic Cookie: 0x%08X (%s)\n", magicCookie, validateMagicCookie(magicCookie))
	fmt.Printf("  Transaction ID: %X\n", transactionID)

	// Parse attributes
	offset := stun.HeaderSize
	attrCount := 0
	for offset < len(data) {
		if offset+4 > len(data) {
			fmt.Printf("  ERROR: Truncated attribute header at offset %d\n", offset)
			break
		}

		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLength := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4

		if offset+int(attrLength) > len(data) {
			fmt.Printf("  ERROR: Truncated attribute value (type 0x%04X, length %d)\n", attrType, attrLength)
			break
		}

		attrValue := data[offset : offset+int(attrLength)]
		offset += int(attrLength)

		// Align to 4-byte boundary
		padding := (4 - (int(attrLength) % 4)) % 4
		offset += padding

		attrCount++
		fmt.Printf("  Attribute %d: Type=0x%04X (%s), Length=%d\n", attrCount, attrType, attributeTypeName(attrType), attrLength)

		// Parse known attributes
		switch attrType {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if len(attrValue) >= 8 {
				family := attrValue[1]
				if family == 0x01 { // IPv4
					xorPort := binary.BigEndian.Uint16(attrValue[2:4])
					xorAddr := binary.BigEndian.Uint32(attrValue[4:8])
					port := xorPort ^ uint16(stun.MagicCookie>>16)
					addr := xorAddr ^ stun.MagicCookie
					ip := make(net.IP, 4)
					binary.BigEndian.PutUint32(ip, addr)
					fmt.Printf("    XOR-MAPPED-ADDRESS: %s:%d\n", ip.String(), port)
				}
			}
		case 0x0001: // MAPPED-ADDRESS (legacy)
			if len(attrValue) >= 8 {
				family := attrValue[1]
				if family == 0x01 {
					port := binary.BigEndian.Uint16(attrValue[2:4])
					addr := binary.BigEndian.Uint32(attrValue[4:8])
					ip := make(net.IP, 4)
					binary.BigEndian.PutUint32(ip, addr)
					fmt.Printf("    MAPPED-ADDRESS: %s:%d\n", ip.String(), port)
				}
			}
		case 0x8022: // SOFTWARE
			fmt.Printf("    SOFTWARE: %s\n", string(attrValue))
		case 0x0009: // ERROR-CODE
			if len(attrValue) >= 4 {
				code := uint16(attrValue[2])*100 + uint16(attrValue[3])*10 + uint16(attrValue[4])
				reason := string(attrValue[4:])
				fmt.Printf("    ERROR-CODE: %d (%s)\n", code, reason)
			}
		case 0x8028: // FINGERPRINT
			fmt.Printf("    FINGERPRINT: 0x%08X\n", binary.BigEndian.Uint32(attrValue))
		default:
			if len(attrValue) <= 32 {
				fmt.Printf("    Value: %X\n", attrValue)
			} else {
				fmt.Printf("    Value: %X... (%d bytes)\n", attrValue[:32], len(attrValue))
			}
		}
	}

	if attrCount == 0 {
		fmt.Println("  No attributes found")
	}
	fmt.Println()
}

func messageTypeName(msgType uint16) string {
	switch msgType {
	case stun.BindingRequest:
		return "Binding Request"
	case stun.BindingResponse:
		return "Binding Response"
	case stun.BindingErrorResponse:
		return "Binding Error Response"
	default:
		return "Unknown"
	}
}

func attributeTypeName(attrType uint16) string {
	switch attrType {
	case 0x0001:
		return "MAPPED-ADDRESS"
	case 0x0020:
		return "XOR-MAPPED-ADDRESS"
	case 0x8022:
		return "SOFTWARE"
	case 0x0009:
		return "ERROR-CODE"
	case 0x8028:
		return "FINGERPRINT"
	case 0x0006:
		return "USERNAME"
	case 0x0008:
		return "MESSAGE-INTEGRITY"
	case 0x0014:
		return "REALM"
	case 0x0015:
		return "NONCE"
	default:
		return "Unknown"
	}
}

func validateMagicCookie(cookie uint32) string {
	if cookie == stun.MagicCookie {
		return "VALID"
	}
	return "INVALID"
}
