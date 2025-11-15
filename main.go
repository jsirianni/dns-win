package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	// DNS query types
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsClassIN   = 1
	
	// DNS header flags
	dnsFlagRecursionDesired = 1 << 8
)

// DNSHeader represents a DNS message header
type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QdCount uint16
	AnCount uint16
	NsCount uint16
	ArCount uint16
}

// DNSQuestion represents a DNS question
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// buildDNSQuery builds a DNS query packet
func buildDNSQuery(domain string, queryType uint16) ([]byte, error) {
	// Generate random ID
	id := uint16(time.Now().UnixNano() & 0xFFFF)
	
	// Build header
	header := DNSHeader{
		ID:      id,
		Flags:   dnsFlagRecursionDesired,
		QdCount: 1,
		AnCount: 0,
		NsCount: 0,
		ArCount: 0,
	}
	
	// Encode header (12 bytes)
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], header.ID)
	binary.BigEndian.PutUint16(buf[2:4], header.Flags)
	binary.BigEndian.PutUint16(buf[4:6], header.QdCount)
	binary.BigEndian.PutUint16(buf[6:8], header.AnCount)
	binary.BigEndian.PutUint16(buf[8:10], header.NsCount)
	binary.BigEndian.PutUint16(buf[10:12], header.ArCount)
	
	// Encode domain name
	parts := splitDomain(domain)
	for _, part := range parts {
		buf = append(buf, byte(len(part)))
		buf = append(buf, []byte(part)...)
	}
	buf = append(buf, 0) // null terminator
	
	// Encode question type and class
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], queryType)
	binary.BigEndian.PutUint16(question[2:4], dnsClassIN)
	buf = append(buf, question...)
	
	return buf, nil
}

// splitDomain splits a domain name into labels
func splitDomain(domain string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' {
			if i > start {
				parts = append(parts, domain[start:i])
			}
			start = i + 1
		}
	}
	if start < len(domain) {
		parts = append(parts, domain[start:])
	}
	return parts
}

// parseDNSResponse parses a DNS response packet
func parseDNSResponse(data []byte) ([]string, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("response too short")
	}
	
	// Read header
	qdCount := binary.BigEndian.Uint16(data[4:6])
	anCount := binary.BigEndian.Uint16(data[6:8])
	
	// Skip question section
	offset := 12
	for i := uint16(0); i < qdCount; i++ {
		// Skip domain name
		for offset < len(data) && data[offset] != 0 {
			if data[offset]&0xC0 == 0xC0 {
				// Compression pointer
				offset += 2
				break
			}
			offset += int(data[offset]) + 1
		}
		if offset < len(data) && data[offset] == 0 {
			offset++
		}
		// Skip type and class (4 bytes)
		offset += 4
	}
	
	// Parse answer section
	var ips []string
	for i := uint16(0); i < anCount && offset < len(data); i++ {
		// Skip name (with compression support)
		if offset >= len(data) {
			break
		}
		if data[offset]&0xC0 == 0xC0 {
			// Compression pointer
			offset += 2
		} else {
			// Skip domain name
			for offset < len(data) && data[offset] != 0 {
				offset += int(data[offset]) + 1
			}
			if offset < len(data) {
				offset++
			}
		}
		
		if offset+10 > len(data) {
			break
		}
		
		// Read type, class, TTL
		typ := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 8 // skip class, TTL
		dataLen := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
		
		if typ == dnsTypeA && dataLen == 4 {
			// IPv4 address
			if offset+4 <= len(data) {
				ip := net.IP(data[offset : offset+4])
				ips = append(ips, ip.String())
			}
		} else if typ == dnsTypeAAAA && dataLen == 16 {
			// IPv6 address
			if offset+16 <= len(data) {
				ip := net.IP(data[offset : offset+16])
				ips = append(ips, ip.String())
			}
		}
		
		offset += int(dataLen)
	}
	
	return ips, nil
}

// pureGoDNSLookup performs a DNS lookup using pure Go (no syscalls)
func pureGoDNSLookup(domain string) ([]string, error) {
	// Use well-known public DNS servers (pure Go, no syscalls)
	dnsServers := []string{"8.8.8.8:53", "1.1.1.1:53", "208.67.222.222:53"}
	
	for _, dnsServer := range dnsServers {
		result, err := queryDNSServer(domain, dnsServer)
		if err == nil && len(result) > 0 {
			return result, nil
		}
	}
	return nil, fmt.Errorf("all DNS servers failed")
}

// queryDNSServer sends a DNS query to a specific DNS server
func queryDNSServer(domain, server string) ([]string, error) {
	// Build query
	query, err := buildDNSQuery(domain, dnsTypeA)
	if err != nil {
		return nil, err
	}
	
	// Create UDP connection
	conn, err := net.DialTimeout("udp", server, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	
	// Set deadline
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	
	// Send query
	_, err = conn.Write(query)
	if err != nil {
		return nil, err
	}
	
	// Read response
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil {
		return nil, err
	}
	
	// Parse response
	ips, err := parseDNSResponse(response[:n])
	if err != nil {
		return nil, err
	}
	
	return ips, nil
}

// loop1 uses Go's standard DNS lookup (Windows syscalls)
func loop1(domain string, interval time.Duration) {
	for {
		ips, err := net.LookupHost(domain)
		if err != nil {
			fmt.Printf("[Loop 1 - Standard DNS] Error: %v\n", err)
		} else {
			fmt.Printf("[Loop 1 - Standard DNS] %s -> %v\n", domain, ips)
		}
		time.Sleep(interval)
	}
}

// loop2 uses pure Go DNS client (no syscalls)
func loop2(domain string, interval time.Duration) {
	for {
		ips, err := pureGoDNSLookup(domain)
		if err != nil {
			fmt.Printf("[Loop 2 - Pure Go DNS] Error: %v\n", err)
		} else {
			fmt.Printf("[Loop 2 - Pure Go DNS] %s -> %v\n", domain, ips)
		}
		time.Sleep(interval)
	}
}

func main() {
	domain := "google.com"
	interval := 3 * time.Second
	
	fmt.Printf("Starting DNS lookup program\n")
	fmt.Printf("Domain: %s\n", domain)
	fmt.Printf("Interval: %v\n\n", interval)
	
	// Start both loops concurrently
	go loop1(domain, interval)
	go loop2(domain, interval)
	
	// Keep main goroutine alive
	select {}
}

