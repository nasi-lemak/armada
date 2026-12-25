// Command brokenagent is a deliberately broken agent release for the
// platform test: it passes the self-update check (-version prints the
// expected version) but exits with an error whenever it is run as the agent.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-version" {
		fmt.Println("armada-agent", version)
		return
	}
	fmt.Fprintln(os.Stderr, "brokenagent: crashing on purpose")
	os.Exit(1)
}
