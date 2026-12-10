// Command marketplace-ldflags is the Docker build helper that replaced
// scripts/embed-marketplace-identity.mjs.
//
//	go run ./internal/app/tooling/cmd/marketplace-ldflags          # print -X flags, fail on a bad identity
//	go run ./internal/app/tooling/cmd/marketplace-ldflags verify B  # fail unless binary B carries the identity
//
// Both read DINGODOCS_DISTRIBUTION and AWS_MARKETPLACE_* from the
// environment (the Docker build arguments).
package main

import (
	"fmt"
	"os"

	"dingodocs/internal/app/tooling/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	id, err := release.FromEnv(os.LookupEnv)
	if err != nil {
		return err
	}
	switch {
	case len(args) == 0:
		fmt.Println(id.LDFlags())
		return nil
	case len(args) == 2 && args[0] == "verify":
		binary, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		if err := id.Verify(binary); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "distribution %s verified\n", id.Distribution)
		return nil
	}
	return fmt.Errorf("usage: marketplace-ldflags [verify <binary>]")
}
