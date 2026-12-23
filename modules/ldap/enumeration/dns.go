package enumeration

import (
	"fmt"
	"net"
	"strings"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
	msdnsp "github.com/TheManticoreProject/Manticore/windows/protocols/ms-dnsp"
)

// DNSRecord is one decoded value of a dnsNode's dnsRecord attribute.
type DNSRecord struct {
	Name  string // relative record name under the zone (e.g. "winterfell", "@")
	Zone  string // DNS zone (e.g. "north.sevenkingdoms.local")
	Type  string // "A", "AAAA", "CNAME", "NS", "PTR", "SOA", ...
	Value string // IPv4/IPv6 address or target FQDN; empty for types we do not decode
}

// EnumDNSRecords reads the AD-integrated DNS zones (the DomainDnsZones and
// ForestDnsZones partitions) and decodes every dnsNode's dnsRecord values,
// equivalent to nxc's get-network module. Works over an anonymous bind on DCs
// that allow it. A/AAAA/CNAME/NS/PTR/DNAME are decoded; other types are listed
// by name only.
func EnumDNSRecords(s *ldap.Session) ([]DNSRecord, error) {
	ncs, err := s.LdapSession.GetAllNamingContexts()
	if err != nil {
		return nil, fmt.Errorf("failed to read naming contexts: %w", err)
	}
	var zoneNCs []string
	for _, nc := range ncs {
		if strings.Contains(strings.ToLower(nc), "dnszones") {
			zoneNCs = append(zoneNCs, nc)
		}
	}
	if len(zoneNCs) == 0 {
		return nil, fmt.Errorf("no DNS partitions found (DomainDnsZones/ForestDnsZones); the account may lack access")
	}

	var records []DNSRecord
	for _, nc := range zoneNCs {
		entries, err := s.LdapSession.QueryWholeSubtree(nc, "(objectClass=dnsNode)", []string{"name", "dnsRecord", "distinguishedName"})
		if err != nil {
			continue // a partition we cannot read should not abort the others
		}
		for _, entry := range entries {
			name := entry.GetAttributeValue("name")
			zone := zoneFromDN(entry.GetAttributeValue("distinguishedName"), name)
			for _, blob := range entry.GetRawAttributeValues("dnsRecord") {
				if rec, ok := decodeDNSRecord(blob); ok {
					rec.Name, rec.Zone = name, zone
					records = append(records, rec)
				}
			}
		}
	}
	return records, nil
}

// decodeDNSRecord parses one DNS_RECORD blob and fills Type/Value. ok is false
// when the blob is malformed.
func decodeDNSRecord(blob []byte) (DNSRecord, bool) {
	var rec msdnsp.DNS_RECORD
	if _, err := rec.Unmarshal(blob); err != nil {
		return DNSRecord{}, false
	}
	switch rec.Type {
	case msdnsp.DNS_TYPE_A:
		var a msdnsp.DNS_RPC_RECORD_A
		if _, err := a.Unmarshal(rec.Data); err != nil {
			return DNSRecord{}, false
		}
		return DNSRecord{Type: "A", Value: a.GetIPv4().String()}, true
	case msdnsp.DNS_TYPE_AAAA:
		var a msdnsp.DNS_RPC_RECORD_AAAA
		if _, err := a.Unmarshal(rec.Data); err != nil {
			return DNSRecord{}, false
		}
		return DNSRecord{Type: "AAAA", Value: a.GetIPv6().String()}, true
	case msdnsp.DNS_TYPE_CNAME, msdnsp.DNS_TYPE_NS, msdnsp.DNS_TYPE_PTR, msdnsp.DNS_TYPE_DNAME:
		var n msdnsp.DNS_RPC_RECORD_NODE_NAME
		if _, err := n.Unmarshal(rec.Data); err != nil {
			return DNSRecord{}, false
		}
		fqdn, _ := n.NameNode.GetFQDN()
		return DNSRecord{Type: dnsTypeName(rec.Type), Value: strings.TrimSuffix(fqdn, ".")}, true
	default:
		return DNSRecord{Type: dnsTypeName(rec.Type)}, true
	}
}

func dnsTypeName(t msdnsp.RecordType) string {
	switch t {
	case msdnsp.DNS_TYPE_CNAME:
		return "CNAME"
	case msdnsp.DNS_TYPE_NS:
		return "NS"
	case msdnsp.DNS_TYPE_PTR:
		return "PTR"
	case msdnsp.DNS_TYPE_DNAME:
		return "DNAME"
	case msdnsp.DNS_TYPE_SOA:
		return "SOA"
	case msdnsp.DNS_TYPE_SRV:
		return "SRV"
	case msdnsp.DNS_TYPE_MX:
		return "MX"
	case msdnsp.DNS_TYPE_TXT:
		return "TXT"
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

// IsIP reports whether the record's value is a usable IP address (A/AAAA).
func (r DNSRecord) IsIP() bool {
	return r.Value != "" && net.ParseIP(r.Value) != nil
}

// zoneFromDN pulls the zone out of a dnsNode DN. The DN looks like
// DC=<name>,DC=<zone>,CN=MicrosoftDNS,DC=DomainDnsZones,... so the zone is the
// value of the RDN right after the record's own name.
// shortcut: flat record under its zone (the common case); nested names fall
// back to empty zone. Revisit if reverse-lookup zones need full handling.
func zoneFromDN(dn, name string) string {
	rdns := strings.Split(dn, ",")
	if len(rdns) < 2 {
		return ""
	}
	zone := strings.TrimPrefix(rdns[1], "DC=")
	if strings.EqualFold(zone, "MicrosoftDNS") || strings.Contains(strings.ToLower(zone), "dnszones") {
		return ""
	}
	return zone
}
