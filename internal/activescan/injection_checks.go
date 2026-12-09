package activescan

import (
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/scanner"
)

// errorProbe is a payload plus the response markers that indicate the payload
// reached an interpreter and produced an error.
type errorProbe struct {
	name    string
	payload string
	markers []string
}

// markerHit returns the first marker present in body but absent from the
// baseline, so a page that always mentions "error" cannot produce a finding.
func markerHit(body, baseline string, markers []string) string {
	for _, m := range markers {
		if strings.Contains(body, m) && !strings.Contains(baseline, m) {
			return m
		}
	}
	return ""
}

var ldapXPathProbes = []errorProbe{
	{"LDAP", "*)(uid=*))(|(uid=*", []string{"javax.naming", "namingexception", "invalid dn", "ldap_search", "ldaperror", "ldap exception"}},
	{"LDAP", "admin*", []string{"javax.naming", "namingexception", "invalid dn", "ldap_search", "ldaperror"}},
	{"XPath", "' or '1'='1", []string{"xpathexception", "org.jaxen", "system.xml.xpath", "xpath syntax"}},
	{"XPath", "x'] | //*['", []string{"xpathexception", "org.jaxen", "system.xml.xpath", "xpath syntax"}},
}

// checkLDAPXPath probes one insertion point with LDAP and XPath metacharacters
// and reports an error-based hit.
func (r *runner) checkLDAPXPath(ip insertionPoint) {
	baseline := strings.ToLower(r.baseBody)
	for _, p := range ldapXPathProbes {
		f := r.dispatch(ip.build(p.payload), false)
		if f == nil || f.Error != "" {
			continue
		}
		body := strings.ToLower(f.Response.DecodedBodyString())
		if hit := markerHit(body, baseline, p.markers); hit != "" {
			r.add(scanner.High,
				fmt.Sprintf("%s injection (error-based) via %s %q", p.name, ip.where, ip.label),
				fmt.Sprintf("Payload %q produced the %s error marker %q, which is absent from the baseline response - the value reaches a %s interpreter.", p.payload, p.name, hit, p.name))
			r.confirm(fmt.Sprintf("Error marker %q appeared only for the injected payload.", hit))
			return
		}
	}
}

var deserProbes = []errorProbe{
	{"Java deserialization", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==", []string{"java.io.invalidclassexception", "classnotfoundexception", "objectinputstream", "cannot deserialize", "java.io.streamcorruptedexception"}},
	{"PHP deserialization", `O:8:"stdClass":0:{}`, []string{"__php_incomplete_class", "unserialize()", "cannot deserialize", "unserialization"}},
	{"pickle deserialization", "gASVCgAAAAAAAAB9lCiMAWGYdS4=", []string{"unpicklingerror", "pickle.load", "cannot unpickle"}},
}

// checkDeserialization probes one insertion point with serialized objects and
// reports a deserializer error that is not present in the baseline.
func (r *runner) checkDeserialization(ip insertionPoint) {
	baseline := strings.ToLower(r.baseBody)
	for _, p := range deserProbes {
		f := r.dispatch(ip.build(p.payload), false)
		if f == nil || f.Error != "" {
			continue
		}
		body := strings.ToLower(f.Response.DecodedBodyString())
		if hit := markerHit(body, baseline, p.markers); hit != "" {
			r.add(scanner.High,
				fmt.Sprintf("%s error via %s %q", p.name, ip.where, ip.label),
				fmt.Sprintf("Payload %q produced %q, absent from the baseline - the value is passed to a deserializer.", p.payload, hit))
			r.confirm(fmt.Sprintf("Deserializer marker %q appeared only for the injected payload.", hit))
			return
		}
	}
}

// takeoverFingerprints are provider pages served when a hostname is no longer
// claimed by its owner - the classic dangling-DNS takeover signal.
var takeoverFingerprints = []struct {
	service string
	marker  string
}{
	{"GitHub Pages", "there isn't a github pages site here"},
	{"AWS S3", "nosuchbucket"},
	{"Heroku", "no such app"},
	{"Fastly", "fastly error: unknown domain"},
	{"Shopify", "sorry, this shop is currently unavailable"},
	{"Vercel", "the deployment could not be found"},
	{"Tumblr", "there's nothing here"},
	{"Azure", "this page is not available"},
}

// checkTakeover scans the baseline response for provider fingerprints that
// indicate the hostname is dangling. No extra traffic is sent.
func (r *runner) checkTakeover() {
	body := strings.ToLower(r.baseBody)
	for _, fp := range takeoverFingerprints {
		if strings.Contains(body, fp.marker) {
			r.addAt(scanner.Low,
				"Possible subdomain takeover: "+fp.service,
				fmt.Sprintf("The response matches the %s unclaimed-host page (%q). Confirm that the DNS record is dangling before reporting.", fp.service, fp.marker),
				r.baseURL)
			return
		}
	}
}
