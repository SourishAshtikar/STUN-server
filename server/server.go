package server

import (
	"log"
	"net"
	"sync"
)

// Run starts the STUN server on the specified TCP and UDP addresses
func Run(tcpAddr, udpAddr string) error {
	var wg sync.WaitGroup

	// Start TCP listener if an address is provided
	if tcpAddr != "" {
		tcpListener, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			return err
		}

		log.Printf("STUN TCP listening on %s", tcpAddr)

		wg.Add(1)
		go handleTCPListener(tcpListener, &wg)
	}

	// Start UDP listener if an address is provided
	if udpAddr != "" {
		udpListener, err := net.ListenPacket("udp", udpAddr)
		if err != nil {
			return err
		}

		log.Printf("STUN UDP listening on %s", udpAddr)

		wg.Add(1)
		go handleUDPConnection(udpListener, &wg)
	}

	// Block until listeners finish
	wg.Wait()
	return nil
}
