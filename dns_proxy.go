package main

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/gopacket"
	layers "github.com/google/gopacket/layers"
)

func sentinelIngestionHost(dceURI string) string {
	if dceURI == "" {
		return ""
	}
	parsed, err := url.Parse(dceURI)
	if err == nil && parsed.Host != "" {
		return strings.TrimSuffix(strings.ToLower(parsed.Host), ".")
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(dceURI, "https://")), ".")
}

func sentinelWorkspaceHost(workspaceID string) string {
	if workspaceID == "" {
		return ""
	}
	return strings.ToLower(workspaceID) + ".ods.opinsights.azure.com"
}

func checkWildcard(wildcard string, domain string, greedy bool) bool {
	// Non-greedy matching: * matches one domain segment only, and the
	// number of segments must match
	if !greedy {
		wildcardParts := strings.Split(wildcard, ".")
		domainParts := strings.Split(domain, ".")
		if len(wildcardParts) != len(domainParts) {
			return false
		}
		for i, part := range wildcardParts {
			if part != "*" && part != domainParts[i] {
				return false
			}
		}
		return true
	}

	// Greedy matching: * can match zero or more domain segments
	escaped := regexp.QuoteMeta(wildcard)
	regexStr := strings.ReplaceAll(escaped, `\*\.`, `([^.]+\.)*`)
	regexStr = strings.ReplaceAll(regexStr, `\*`, `.*`)
	return regexp.MustCompile("^" + regexStr + "$").MatchString(domain)
}

func dnsProxyServer(config *Config) {
	// Set up a UDP listener
	listenAddr := fmt.Sprintf("%s:%d", config.Host, config.Port)
	um, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		config.Logger.Error().Err(err).Msg("Error listening on UDP socket")
		return
	}
	defer um.Close()

	config.Logger.Info().Msg("DNS proxy server listening on " + listenAddr)

	// Loop to handle incoming DNS requests
	for {
		buf := make([]byte, 65535)
		n, clientAddr, err := um.ReadFrom(buf)
		if err != nil {
			config.Logger.Warn().Err(err).Msg("Error reading from UDP connection")
			continue
		}

		// Parse the DNS request
		packet := gopacket.NewPacket(buf[:n], layers.LayerTypeDNS, gopacket.Default)
		if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
			dnsRequest := dnsLayer.(*layers.DNS)
			go proxyRequest(um.(*net.UDPConn), clientAddr, dnsRequest, config)
		}
	}
}

func filterDns(request *layers.DNS, config *Config) bool {
	// Check if the DNS request is a query
	if request.QR {
		return false
	}

	// A query without questions has no domain to evaluate and is never legitimate.
	if len(request.Questions) == 0 {
		config.Logger.Warn().Str("action", "blocked").Msg("DNS request with no questions")
		return true
	}

	// Evaluate every question (any type) so none can bypass policy or logging.
	blocked := false
	for _, question := range request.Questions {
		if filterQuestion(question, config) {
			blocked = true
		}
	}
	return blocked
}

func filterQuestion(question layers.DNSQuestion, config *Config) bool {
	domain := string(question.Name)

	normalizedDomain := strings.TrimSuffix(strings.ToLower(domain), ".")

	// If forwarding is enabled, never block DNS resolution for Sentinel ingestion domains.
	if config.ForwardToSentinel && ((useLegacySentinelForwarding(config) && normalizedDomain == sentinelWorkspaceHost(config.LogAnalyticsWorkspaceId)) || (!useLegacySentinelForwarding(config) && sentinelIngestionHost(config.SentinelDCEURI) != "" && normalizedDomain == sentinelIngestionHost(config.SentinelDCEURI))) {
		return false
	}

	config.Logger.Info().
		Str("domain", domain).
		Str("type", question.Type.String()).
		Str("action", "query").
		Msg("DNS request")

	// Check if we are using a safelist or a blocklist
	if len(config.SafeList) > 0 {
		for _, safeDomain := range config.SafeList {
			if checkWildcard(safeDomain, normalizedDomain, config.WildcardGreedy) {
				config.Logger.Info().
					Str("domain", domain).
					Str("action", "passed").
					Msg("DNS request")
				return false
			}
		}
		config.Logger.Info().
			Str("domain", domain).
			Str("action", "blocked").
			Msg("DNS request")
		return true
	} else {
		for _, blockedDomain := range config.BlockList {
			if checkWildcard(blockedDomain, normalizedDomain, config.WildcardGreedy) {
				config.Logger.Info().
					Str("domain", domain).
					Str("action", "blocked").
					Msg("DNS request")
				return true
			}
		}
	}
	config.Logger.Info().
		Str("domain", domain).
		Str("action", "passed").
		Msg("DNS request")
	return false
}

func proxyRequest(um *net.UDPConn, clientAddr net.Addr, request *layers.DNS, config *Config) {
	if filterDns(request, config) {
		// Create a DNS response
		response := &layers.DNS{
			ID:           request.ID,
			QR:           true,
			OpCode:       request.OpCode,
			AA:           false,
			TC:           false,
			RD:           request.RD,
			RA:           false,
			Z:            request.Z,
			ResponseCode: layers.DNSResponseCodeNoErr,
			QDCount:      uint16(len(request.Questions)),
			ANCount:      0,
			NSCount:      0,
			ARCount:      0,
			Questions:    request.Questions,
		}

		// Serialize the DNS response and send it to the client
		responseBuf := gopacket.NewSerializeBuffer()
		gopacket.SerializeLayers(responseBuf, gopacket.SerializeOptions{},
			response,
		)
		_, err := um.WriteTo(responseBuf.Bytes(), clientAddr)
		if err != nil {
			config.Logger.Warn().Err(err).Msg("Error sending DNS response to client")
		}
	} else {
		// Create a connection to the upstream DNS server
		upstreamAddr := fmt.Sprintf("%s:53", config.UpstreamServer)
		upstreamConn, err := net.Dial("udp", upstreamAddr)
		if err != nil {
			config.Logger.Warn().Err(err).Msg("Error connecting to upstream DNS server")
			return
		}
		defer upstreamConn.Close()

		// Serialize the DNS request and send it to the upstream DNS server
		requestBuf := gopacket.NewSerializeBuffer()
		gopacket.SerializeLayers(requestBuf, gopacket.SerializeOptions{},
			request,
		)
		_, err = upstreamConn.Write(requestBuf.Bytes())
		if err != nil {
			config.Logger.Warn().Err(err).Msg("Error sending DNS request to upstream")
			return
		}

		// Set a timeout for reading the response from the upstream DNS server
		upstreamConn.SetReadDeadline(time.Now().Add(5 * time.Second))

		// Read the response from the upstream DNS server
		responseBuf := make([]byte, 65535)
		n, err := upstreamConn.Read(responseBuf)
		if err != nil {
			config.Logger.Warn().Err(err).Msg("Error reading DNS response from upstream")
			return
		}

		// Parse the DNS response
		responsePacket := gopacket.NewPacket(responseBuf[:n], layers.LayerTypeDNS, gopacket.Default)
		if dnsLayer := responsePacket.Layer(layers.LayerTypeDNS); dnsLayer != nil {
			dnsResponse := dnsLayer.(*layers.DNS)
			// Send the DNS response back to the client
			_, err := um.WriteTo(dnsResponse.BaseLayer.Contents, clientAddr)
			if err != nil {
				config.Logger.Warn().Err(err).Msg("Error sending DNS response to client")
			}
		}

	}
}
