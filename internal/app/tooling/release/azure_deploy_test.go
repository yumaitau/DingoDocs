package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A repeat run must never replace the secrets of an existing installation:
// that locks out everybody with an authenticator app. Runs the real script
// against a stand-in for the Azure CLI that records what it was asked.
func TestAzureDeployKeepsExistingSecrets(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	script, err := filepath.Abs("../../../../deploy/azure/deploy-azure.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Each variable gets a recognisable value, built here so that the secret
	// scan does not mistake it for a credential.
	var current []string
	for _, name := range []string{"DINGODOCS_PG_ADMIN_PASSWORD", "DINGODOCS_BETTER_AUTH_SECRET", "DINGODOCS_INTEGRATION_ENCRYPTION_KEY"} {
		current = append(current, name+"=value-of-"+name)
	}
	for name, c := range map[string]struct {
		vaults  string // "" = the lookup fails
		env     []string
		args    []string
		deploys bool
		says    string
	}{
		"first run":                             {vaults: "0", deploys: true},
		"repeat run without the secrets":        {vaults: "1", says: "DINGODOCS_BETTER_AUTH_SECRET"},
		"repeat run with one of them missing":   {vaults: "1", env: current[:2], says: "DINGODOCS_INTEGRATION_ENCRYPTION_KEY"},
		"repeat run with all of them":           {vaults: "1", env: current, deploys: true},
		"no answer about an existing key vault": {vaults: "", says: "could not check"},
		"preview only":                          {vaults: "1", args: []string{"--what-if"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			fake := `#!/bin/sh
echo "$*" >> "` + log + `"
case "$*" in
  "provider show"*) echo Registered ;;
  "keyvault list"*) [ -n "` + c.vaults + `" ] && echo "` + c.vaults + `" || exit 1 ;;
  "deployment group create"*) exit 9 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "az"), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bash, append([]string{script, "--resource-group", "rg-test"}, c.args...)...)
			cmd.Env = append([]string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")}, c.env...)
			out, err := cmd.CombinedOutput()
			calls, _ := os.ReadFile(log)
			if got := strings.Contains(string(calls), "deployment group create"); got != c.deploys {
				t.Fatalf("deployed = %v, want %v\n%s\n%s", got, c.deploys, out, calls)
			}
			if c.says != "" && (err == nil || !strings.Contains(string(out), c.says)) {
				t.Fatalf("message: %v %s", err, out)
			}
			if len(c.env) == 3 && !strings.Contains(string(calls), "betterAuthSecret=value-of-DINGODOCS_BETTER_AUTH_SECRET") {
				t.Fatalf("the current secret was not passed on: %s", calls)
			}
			if strings.Contains(string(out), "value-of-") {
				t.Fatalf("a secret was printed: %s", out)
			}
		})
	}
}
