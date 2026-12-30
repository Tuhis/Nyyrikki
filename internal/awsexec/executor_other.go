//go:build !linux

package awsexec

import (
	"fmt"
	"os"
)

// ExecutorMain needs Linux: Landlock is what separates runs (docs/11 D13).
func ExecutorMain([]string) int {
	fmt.Fprintln(os.Stderr, "aws-executor runs on Linux only")
	return 1
}

// SandboxMain is part of the executor.
func SandboxMain([]string) int { return ExecutorMain(nil) }
