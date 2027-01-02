package release

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// A setting that the guide documents and the Compose file does not hand over
// is ignored without a word. Every documented one is passed on or listed here
// with the reason.
func TestComposeFilesPassEveryDocumentedSetting(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile("../../../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// Named in the text of the guide, outside its tables.
	documented := map[string]bool{"HTTPS_PROXY": true, "HTTP_PROXY": true, "NO_PROXY": true}
	for _, m := range regexp.MustCompile(`(?m)^#? ?([A-Z][A-Z0-9_]+)=`).FindAllStringSubmatch(read(".env.example"), -1) {
		documented[m[1]] = true
	}
	name := regexp.MustCompile("`([A-Z][A-Z0-9]*_[A-Z0-9_]+)`")
	for _, line := range strings.Split(read("docs/deployment.md"), "\n") {
		if cells := strings.Split(line, "|"); len(cells) > 3 {
			for _, m := range name.FindAllStringSubmatch(cells[1], -1) {
				documented[m[1]] = true
			}
		}
	}
	if len(documented) < 60 || !documented["OIDC_CLIENT_ID"] || !documented["SIEM_WEBHOOK_URL"] {
		t.Fatalf("read only %d settings from the guide", len(documented))
	}
	elsewhere := map[string]string{
		"TEST_DATABASE_URL":          "tests only",
		"DINGODOCS_MIGRATE_ON_SERVE": "both files have a migrate service",
		"MIGRATION_DATABASE_URL":     "migrate service only",
		"DINGODOCS_DATABASE_URL":     "becomes DATABASE_URL in the container",
		"DINGODOCS_URL":              "command line and agents",
		"DINGODOCS_API_URL":          "command line and agents",
		"DINGODOCS_API_KEY":          "command line and agents",
	}
	bundledStorage := "this stack stores files in its own MinIO"
	for path, except := range map[string]map[string]string{
		"deploy/on-prem/docker-compose/compose.yaml": {
			"LOCAL_STORAGE_ROOT": bundledStorage, "AZURE_STORAGE_ACCOUNT": bundledStorage, "AZURE_STORAGE_CONTAINER": bundledStorage,
			"AZURE_CLIENT_ID": bundledStorage, "AZURE_STORAGE_ACCOUNT_KEY": bundledStorage, "AZURE_STORAGE_CONNECTION_STRING": bundledStorage,
			"AZURE_STORAGE_ENDPOINT": bundledStorage,
		},
		"docker-compose.yml": {
			"NODE_ENV":      "set by the image",
			"SSL_CERT_FILE": "needs a mounted file; the hardened stack has a folder for it",
		},
	} {
		_, app, _ := strings.Cut(read(path), "\n  app:\n")
		app = app[:regexp.MustCompile(`(?m)^  [a-z-]+:$`).FindStringIndex(app)[0]]
		passed := map[string]string{}
		for _, m := range regexp.MustCompile(`(?m)^      ([A-Z][A-Z0-9_]+): (.*)$`).FindAllStringSubmatch(app, -1) {
			passed[m[1]] = m[2]
		}
		for setting := range documented {
			if elsewhere[setting] == "" && except[setting] == "" && passed[setting] == "" {
				t.Errorf("%s ignores %s", path, setting)
			}
		}
		// An installation that has not separated its database roles keeps the
		// connection it has.
		if !strings.HasPrefix(passed["DATABASE_URL"], "${DINGODOCS_DATABASE_URL:-postgres://dingodocs:${POSTGRES_PASSWORD:") {
			t.Errorf("%s: DATABASE_URL is %q", path, passed["DATABASE_URL"])
		}
		// Storage and database traffic must never go to the proxy.
		if !strings.HasPrefix(passed["NO_PROXY"], "minio,postgres,") {
			t.Errorf("%s: NO_PROXY is %q", path, passed["NO_PROXY"])
		}
		if passed["SSL_CERT_FILE"] != "" && !strings.Contains(app, "\n      - ./certs:/certs:ro\n") {
			t.Errorf("%s does not mount the folder for SSL_CERT_FILE", path)
		}
		for setting, value := range passed {
			// The host's shell wins over .env. Names it often has set already
			// would put a host path or a host proxy into the container.
			want := "${" + setting + ":-}"
			if setting == "SSL_CERT_FILE" || strings.HasSuffix(setting, "_PROXY") {
				want = "${DINGODOCS_" + setting + ":-}"
			}
			if strings.HasSuffix(value, ":-}") && !strings.HasSuffix(value, want) {
				t.Errorf("%s: %s takes its value from %s", path, setting, value)
			}
		}
	}
}
