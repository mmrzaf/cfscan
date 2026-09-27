// Command cfscan finds the fastest, cleanest Cloudflare IPv4 edge addresses
// from the network it runs on. Run 'cfscan help' for usage.
package main

import (
	"os"

	"cfscan/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
