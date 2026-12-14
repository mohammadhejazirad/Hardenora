package main

import (
	"os"

	"hardenora/internal/app"
	"hardenora/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, cli.Options{Service: app.Default()}))
}
