package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	AddressTypeIPv4   byte = 0x01
	AddressTypeDomain byte = 0x03
	AddressTypeIPv6   byte = 0x04

	IPv4AddressSize = 4
	IPv6AddressSize = 16
	AddressPortSize = 2

	MaxDomainLength = 253
	MaxAddressSize  = 1 + 1 + MaxDomainLength + 2
)

var (
	ErrInvalidAddress = errors.New("invalid destination address")
	ErrInvalidPort    = errors.New("invalid destination port")
	ErrInvalidDomain  = errors.New("invalid destination domain")
)

// Address represents a network destination.
type Address struct {
	Host string
	Port uint16
}

// Validate checks the destination address.
func (a Address) Validate() error {
	if strings.TrimSpace(a.Host) == "" {
		return fmt.Errorf(
			"%w: empty host",
			ErrInvalidAddress,
		)
	}

	if a.Port == 0 {
		return ErrInvalidPort
	}

	if ip := net.ParseIP(a.Host); ip != nil {
		return nil
	}

	if strings.ContainsAny(a.Host, "[]:") {
		return fmt.Errorf(
			"%w: invalid host",
			ErrInvalidAddress,
		)
	}

	if err := validateDomain(a.Host); err != nil {
		return err
	}

	return nil
}

// String returns the host and port in network address notation.
func (a Address) String() string {
	return net.JoinHostPort(
		a.Host,
		strconv.Itoa(int(a.Port)),
	)

}

// EncodeAddress serializes an address using SOCKS5 address encoding.
//
// IPv4:
//
//	ATYP(1) + IPv4(4) + PORT(2)
//
// Domain:
//
//	ATYP(1) + LENGTH(1) + DOMAIN(N) + PORT(2)
//
// IPv6:
//
//	ATYP(1) + IPv6(16) + PORT(2)
func EncodeAddress(addr Address) ([]byte, error) {
	if err := addr.Validate(); err != nil {
		return nil, err
	}

	ip := net.ParseIP(addr.Host)

	if ip4 := ip.To4(); ip4 != nil {
		result := make([]byte, 1+IPv4AddressSize+AddressPortSize)

		result[0] = AddressTypeIPv4

		copy(
			result[1:1+IPv4AddressSize],
			ip4,
		)

		binary.BigEndian.PutUint16(
			result[1+IPv4AddressSize:],
			addr.Port,
		)

		return result, nil
	}

	if ip6 := ip.To16(); ip6 != nil {
		result := make([]byte, 1+IPv6AddressSize+AddressPortSize)

		result[0] = AddressTypeIPv6

		copy(
			result[1:1+IPv6AddressSize],
			ip6,
		)

		binary.BigEndian.PutUint16(
			result[1+IPv6AddressSize:],
			addr.Port,
		)

		return result, nil
	}

	domain := strings.ToLower(addr.Host)

	result := make(
		[]byte,
		1+1+len(domain)+AddressPortSize,
	)

	result[0] = AddressTypeDomain
	result[1] = byte(len(domain))

	copy(result[2:], domain)

	binary.BigEndian.PutUint16(
		result[2+len(domain):],
		addr.Port,
	)

	return result, nil
}

// DecodeAddress parses an address encoded using SOCKS5 address format.
//
// Trailing bytes are rejected to ensure that one SYN payload
// contains exactly one destination address.
func DecodeAddress(data []byte) (Address, error) {
	if len(data) < 1 {
		return Address{}, ErrInvalidAddress
	}

	var (
		host       string
		portOffset int
	)

	switch data[0] {
	case AddressTypeIPv4:
		expected := 1 + IPv4AddressSize + AddressPortSize

		if len(data) != expected {
			return Address{}, fmt.Errorf(
				"%w: invalid IPv4 address length",
				ErrInvalidAddress,
			)
		}

		ip := net.IP(
			data[1 : 1+IPv4AddressSize],
		)

		host = ip.String()
		portOffset = 1 + IPv4AddressSize

	case AddressTypeIPv6:

		expected := 1 + IPv6AddressSize + AddressPortSize

		if len(data) != expected {
			return Address{}, fmt.Errorf(
				"%w: invalid IPv6 address length",
				ErrInvalidAddress,
			)
		}

		ip := net.IP(
			data[1 : 1+IPv6AddressSize],
		)

		host = ip.String()
		portOffset = 1 + IPv6AddressSize

	case AddressTypeDomain:
		if len(data) < 1+1+AddressPortSize {
			return Address{}, ErrInvalidAddress
		}

		domainLength := int(data[1])

		if domainLength < 1 ||
			domainLength > MaxDomainLength {
			return Address{}, ErrInvalidDomain
		}

		expected := 1 + 1 + domainLength + AddressPortSize

		if len(data) != expected {
			return Address{}, fmt.Errorf(
				"%w: invalid domain address length",
				ErrInvalidAddress,
			)
		}

		host = string(
			data[2 : 2+domainLength],
		)

		if err := validateDomain(host); err != nil {
			return Address{}, err
		}

		portOffset = 2 + domainLength

	default:
		return Address{}, fmt.Errorf(
			"%w: unsupported address type 0x%02x",
			ErrInvalidAddress,
			data[0],
		)
	}

	port := binary.BigEndian.Uint16(
		data[portOffset : portOffset+AddressPortSize],
	)

	if port == 0 {
		return Address{}, ErrInvalidPort
	}

	return Address{
		Host: host,
		Port: port,
	}, nil
}

// ParseAddress parses a host:port string.
func ParseAddress(value string) (Address, error) {
	host, portString, err := net.SplitHostPort(value)
	if err != nil {
		return Address{}, fmt.Errorf(

			"%w: %v",
			ErrInvalidAddress,
			err,
		)
	}

	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil || port == 0 {
		return Address{}, ErrInvalidPort
	}

	addr := Address{
		Host: host,
		Port: uint16(port),
	}

	if err := addr.Validate(); err != nil {
		return Address{}, err
	}

	return addr, nil
}

// validateDomain validates an ASCII DNS hostname.
//
// Internationalized domain names must be supplied in their
// ASCII-compatible IDNA representation (Punycode).
func validateDomain(domain string) error {
	if len(domain) == 0 || len(domain) > MaxDomainLength {
		return ErrInvalidDomain
	}

	if strings.HasSuffix(domain, ".") {
		return fmt.Errorf(
			"%w: trailing dot is not supported",
			ErrInvalidDomain,
		)

	}

	if strings.HasPrefix(domain, ".") {
		return ErrInvalidDomain
	}

	if strings.Contains(domain, "..") {
		return ErrInvalidDomain
	}

	labels := strings.Split(domain, ".")

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return ErrInvalidDomain
		}

		if label[0] == '-' ||
			label[len(label)-1] == '-' {
			return ErrInvalidDomain
		}

		for i := 0; i < len(label); i++ {
			c := label[i]

			valid := (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '-'

			if !valid {
				return fmt.Errorf(
					"%w: invalid character",
					ErrInvalidDomain,
				)
			}
		}

	}

	return nil
}
