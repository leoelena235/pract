package scope

import (
	"fmt"
	"net"
	"strings"
)

func IsPrivateish(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	if lower == "localhost" {
		return true
	}
	if ip := net.ParseIP(lower); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if strings.Contains(lower, "/") {
		_, ipnet, err := net.ParseCIDR(lower)
		if err != nil || ipnet == nil {
			return false
		}
		return cidrIsPrivate(ipnet)
	}
	return false
}

func ValidateTarget(target string) error {
	if strings.TrimSpace(target) == "" {
		return fmt.Errorf("empty target")
	}
	return nil
}

func cidrIsPrivate(n *net.IPNet) bool {
	ip := n.IP
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
