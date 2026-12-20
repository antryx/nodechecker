package unlock

import (
	"fmt"
	"testing"
	"time"
)

func TestP2EvaluateCleanIPModelWordBoundaries(t *testing.T) {
	// False-positive regressions: substrings inside legitimate non-hosting/gov/edu names.
	fpCases := []struct {
		name          string
		prof          *IPProfile
		forbidPrimary string
	}{
		{
			name: "Dawson Broadband must not match aws",
			prof: &IPProfile{
				IP: "203.0.113.10", LandingCountry: "US", WHOISCountry: "US",
				ASN: 64501, ASOrg: "Dawson Broadband LLC", OrgName: "Dawson Broadband LLC",
				HasIPAPI: true, HasWHOIS: true,
			},
			forbidPrimary: TypeHosting,
		},
		{
			name: "Observer Telecom must not match server",
			prof: &IPProfile{
				IP: "203.0.113.11", LandingCountry: "US", WHOISCountry: "US",
				ASN: 64502, ASOrg: "Observer Telecom", OrgName: "Observer Telecom",
				HasIPAPI: true, HasWHOIS: true,
			},
			forbidPrimary: TypeHosting,
		},
		{
			name: "Federal Credit Union must not match gov",
			prof: &IPProfile{
				IP: "203.0.113.12", LandingCountry: "US", WHOISCountry: "US",
				ASN: 64503, ASOrg: "Federal Credit Union", OrgName: "Federal Credit Union",
				HasIPAPI: true, HasWHOIS: true,
			},
			forbidPrimary: TypeGovernment,
		},
		{
			name: "mail.ac.example.com must not match edu rDNS",
			prof: &IPProfile{
				IP: "203.0.113.13", LandingCountry: "US", WHOISCountry: "US",
				ASN: 64504, ASOrg: "Example ISP", OrgName: "Example ISP",
				ReverseDNS: "mail.ac.example.com",
				HasIPAPI:   true, HasWHOIS: true,
			},
			forbidPrimary: TypeEducation,
		},
	}
	for _, tc := range fpCases {
		t.Run(tc.name, func(t *testing.T) {
			EvaluateCleanIPModel(tc.prof)
			if tc.prof.PrimaryType == tc.forbidPrimary {
				t.Fatalf("got unexpected PrimaryType=%q for %+v", tc.prof.PrimaryType, tc.prof)
			}
		})
	}

	// True positives must still match accurately.
	tpCases := []struct {
		name string
		prof *IPProfile
		want string
	}{
		{
			name: "Amazon AWS hosting",
			prof: &IPProfile{IP: "203.0.113.20", LandingCountry: "US", WHOISCountry: "US", ASOrg: "Amazon AWS", HasIPAPI: true, HasWHOIS: true},
			want: TypeHosting,
		},
		{
			name: "Federal Government Agency",
			prof: &IPProfile{IP: "203.0.113.21", LandingCountry: "US", WHOISCountry: "US", ASOrg: "U.S. Federal Agency", HasIPAPI: true, HasRawHosting: true, HasWHOIS: true},
			want: TypeGovernment,
		},
		{
			name: "UK gov rDNS",
			prof: &IPProfile{IP: "203.0.113.22", LandingCountry: "GB", WHOISCountry: "GB", ReverseDNS: "www.cabinet.gov.uk", HasIPAPI: true, HasRawHosting: true, HasWHOIS: true},
			want: TypeGovernment,
		},
		{
			name: "Oxford ac.uk rDNS",
			prof: &IPProfile{IP: "203.0.113.23", LandingCountry: "GB", WHOISCountry: "GB", ReverseDNS: "host.ox.ac.uk", HasIPAPI: true, HasRawHosting: true, HasWHOIS: true},
			want: TypeEducation,
		},
		{
			name: "MIT edu rDNS",
			prof: &IPProfile{IP: "203.0.113.24", LandingCountry: "US", WHOISCountry: "US", ReverseDNS: "foo.mit.edu", HasIPAPI: true, HasRawHosting: true, HasWHOIS: true},
			want: TypeEducation,
		},
	}
	for _, tc := range tpCases {
		t.Run(tc.name, func(t *testing.T) {
			EvaluateCleanIPModel(tc.prof)
			if tc.prof.PrimaryType != tc.want {
				t.Fatalf("got PrimaryType=%q want %q for %+v", tc.prof.PrimaryType, tc.want, tc.prof)
			}
		})
	}
}

func TestP2NoteIPAPICooldownBounded(t *testing.T) {
	ipapiCooldowns.Range(func(k, _ any) bool {
		ipapiCooldowns.Delete(k)
		return true
	})
	ipapiCooldownsCount.Store(0)
	defer func() {
		ipapiCooldowns.Range(func(k, _ any) bool {
			ipapiCooldowns.Delete(k)
			return true
		})
		ipapiCooldownsCount.Store(0)
	}()

	for i := 0; i < maxIPCacheEntries; i++ {
		key := fmt.Sprintf("198.51.100.%d-%d", i%256, i)
		ipapiCooldowns.Store(key, time.Now().Add(-time.Second))
		ipapiCooldownsCount.Add(1)
	}
	noteIPAPICooldown("203.0.113.99", 10)
	if got := ipapiCooldownsCount.Load(); got != 1 {
		t.Fatalf("expected expired cooldowns purged leaving count=1, got %d", got)
	}
}
