package main

import (
	"context"
	"os"

	"github.com/Paymos-labs/bitrise-step-paymos/internal/paymos"
)

func main() {
	res := paymos.Execute(context.Background(), paymos.Runtime{
		LookupEnv: os.LookupEnv,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
	})
	os.Exit(res.ExitCode)
}
