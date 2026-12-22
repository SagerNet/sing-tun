//go:build (darwin && !ios) || windows

package tun

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func kernelDiagnosticCommand(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}
