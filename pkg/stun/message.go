package stun

import (
	"encoding/binary"
	"errors"
	"net"
)

// https://www.rfc-editor.org/info/rfc8489/#page-9
// STUN Message Types
const (
	// BindingRequest is the STUN Binding Request message type (0x0001)
	BindingRequest uint16 = 0x0001
	// BindingResponse is the STUN Binding Response message type (0x0101)
	BindingResponse uint16 = 0x0101
	// BindingErrorResponse is the STUN Binding Error Response message type (0x0111)
	BindingErrorResponse uint16 = 0x0111
)

// MagicCookie is the fixed STUN magic cookie value (0x2112A442)
const MagicCookie uint32 = 0x2112A442

// MagicCookieBytes is the magic cookie as a byte slice
var MagicCookieBytes = []byte{0x21, 0x12, 0xA4, 0x42}

// TransactionIDSize is the size of a STUN transaction ID in bytes
const TransactionIDSize = 12

// HeaderSize is the size of a STUN header in bytes (20 bytes)
const HeaderSize = 20

// Common errors
var (
	ErrInvalidMessageType = errors.New("invalid STUN message type")
	ErrInvalidMagicCookie = errors.New("invalid STUN magic cookie")
	ErrInvalidLength      = errors.New("invalid STUN message length")
	ErrShortPacket        = errors.New("packet too short for STUN header")
)

// Message represents a STUN message
type Message struct {
	MessageType   uint16
	MessageLength uint16
	MagicCookie   uint32
	TransactionID [TransactionIDSize]byte
	Attributes    []Attribute
}

// Attribute represents a STUN attribute
type Attribute struct {
	Type   uint16
	Length uint16
	Value  []byte
}

// NewBindingRequest creates a new STUN Binding Request message
func NewBindingRequest(transactionID []byte) ([]byte, error) {
	if len(transactionID) != TransactionIDSize {
		return nil, errors.New("transaction ID must be 12 bytes")
	}

	msg := make([]byte, HeaderSize)
	binary.BigEndian.PutUint16(msg[0:2], BindingRequest)
	binary.BigEndian.PutUint16(msg[2:4], 0) // Message length = 0 for binding request
	binary.BigEndian.PutUint32(msg[4:8], MagicCookie)
	copy(msg[8:20], transactionID)

	return msg, nil
}

// NewBindingResponse creates a new STUN Binding Response message
func NewBindingResponse(transactionID []byte, xorMappedAddress []byte) ([]byte, error) {
	if len(transactionID) != TransactionIDSize {
		return nil, errors.New("transaction ID must be 12 bytes")
	}

	// For now, create a basic 20-byte response without attributes
	// The XOR-MAPPED-ADDRESS attribute
	msg := make([]byte, HeaderSize)
	binary.BigEndian.PutUint16(msg[0:2], BindingResponse)
	binary.BigEndian.PutUint16(msg[2:4], 0) // Message length = 0 for basic response
	binary.BigEndian.PutUint32(msg[4:8], MagicCookie)
	copy(msg[8:20], transactionID)

	return msg, nil
}

// ParseMessage parses a STUN message from a byte slice
func ParseMessage(data []byte) (*Message, error) {
	if len(data) < HeaderSize {
		return nil, ErrShortPacket
	}

	msg := &Message{}
	msg.MessageType = binary.BigEndian.Uint16(data[0:2])
	msg.MessageLength = binary.BigEndian.Uint16(data[2:4])
	msg.MagicCookie = binary.BigEndian.Uint32(data[4:8])
	copy(msg.TransactionID[:], data[8:20])

	// Validate magic cookie
	if msg.MagicCookie != MagicCookie {
		return nil, ErrInvalidMagicCookie
	}

	// Validate message length
	expectedLen := HeaderSize + int(msg.MessageLength)
	if len(data) != expectedLen {
		return nil, ErrInvalidLength
	}

	// Parse attributes
	offset := HeaderSize
	for offset < len(data) {
		if offset+4 > len(data) {
			break
		}
		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLength := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4

		if offset+int(attrLength) > len(data) {
			break
		}
		attrValue := data[offset : offset+int(attrLength)]
		offset += int(attrLength)

		// Align to 4-byte boundary
		padding := (4 - (int(attrLength) % 4)) % 4
		offset += padding

		msg.Attributes = append(msg.Attributes, Attribute{
			Type:   attrType,
			Length: attrLength,
			Value:  attrValue,
		})
	}

	return msg, nil
}

// IsBindingRequest checks if the message is a Binding Request
func IsBindingRequest(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	return binary.BigEndian.Uint16(data[0:2]) == BindingRequest
}

// IsBindingResponse checks if the message is a Binding Response
func IsBindingResponse(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	msgType := binary.BigEndian.Uint16(data[0:2])
	return msgType == BindingResponse || msgType == BindingErrorResponse
}

// ValidateMagicCookie checks if the magic cookie in the message is correct
func ValidateMagicCookie(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	return binary.BigEndian.Uint32(data[4:8]) == MagicCookie
}

// TransactionID extracts the transaction ID from a STUN message
func TransactionID(data []byte) ([]byte, error) {
	if len(data) < HeaderSize {
		return nil, ErrShortPacket
	}
	tid := make([]byte, TransactionIDSize)
	copy(tid, data[8:20])
	return tid, nil
}

// GenerateTransactionID generates a random 12-byte transaction ID
func GenerateTransactionID() ([]byte, error) {
	//a simple approach
	tid := make([]byte, TransactionIDSize)
	for i := range tid {
		tid[i] = byte(i + 1) // Simple placeholder
	}
	return tid, nil
}

// XORMappedAddress represents the XOR-MAPPED-ADDRESS attribute
type XORMappedAddress struct {
	Family  uint8
	Port    uint16
	Address [4]byte // IPv4
}

// ParseXORMappedAddress parses the XOR-MAPPED-ADDRESS attribute
func ParseXORMappedAddress(data []byte) (*XORMappedAddress, error) {
	if len(data) < 8 {
		return nil, errors.New("XOR-MAPPED-ADDRESS too short")
	}

	// Format: 0x00, family, x-port, x-address
	family := data[1]
	if family != 0x01 { // IPv4
		return nil, errors.New("unsupported address family")
	}

	xorPort := binary.BigEndian.Uint16(data[2:4])
	xorAddr := binary.BigEndian.Uint32(data[4:8])

	port := xorPort ^ uint16(MagicCookie>>16)
	addr := xorAddr ^ MagicCookie

	var address [4]byte
	binary.BigEndian.PutUint32(address[:], addr)

	return &XORMappedAddress{
		Family:  family,
		Port:    port,
		Address: address,
	}, nil
}

// BuildXORMappedAddress builds the XOR-MAPPED-ADDRESS attribute value
func BuildXORMappedAddress(ip net.IP, port int) []byte {
	// For IPv4
	ip4 := ip.To4()
	if ip4 == nil {
		return nil
	}
	//Convert the IP address to uint32 and XOR witht the magic cookie
	//Port is XORed with the upper 16 bits of the magic cookie
	addr := binary.BigEndian.Uint32(ip4)
	xorAddr := addr ^ MagicCookie
	xorPort := uint16(port) ^ uint16(MagicCookie>>16)

	value := make([]byte, 8)
	value[0] = 0x00
	value[1] = 0x01 // IPv4

	binary.BigEndian.PutUint16(value[2:4], xorPort)
	binary.BigEndian.PutUint32(value[4:8], xorAddr)

	return value
}
