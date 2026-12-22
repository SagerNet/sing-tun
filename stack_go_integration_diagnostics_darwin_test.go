//go:build darwin && !ios

package tun

import (
	"fmt"
	"strings"
)

func kernelCollectCounters(fixture *kernelStackFixture) []kernelCounterOutput {
	interfaceName := fixture.options.Name
	return []kernelCounterOutput{
		{name: "netstat -s", content: kernelDiagnosticCommand("/usr/sbin/netstat", "-s")},
		{name: "netstat -m", content: kernelDiagnosticCommand("/usr/sbin/netstat", "-m")},
		{name: "netstat -I " + interfaceName, content: kernelDiagnosticCommand("/usr/sbin/netstat", "-I", interfaceName, "-b", "-d", "-n")},
	}
}

func kernelSystemReport(fixture *kernelStackFixture) string {
	var builder strings.Builder
	builder.WriteString(kernelSystemHeader(fixture))
	builder.WriteString(kernelDiagnosticCommand("/usr/bin/sw_vers"))
	builder.WriteString(kernelDiagnosticCommand("/usr/bin/uname", "-a"))
	sysctl := kernelDiagnosticCommand("/usr/sbin/sysctl", "net.inet.ip", "net.inet6.ip6", "net.link.generic.system", "kern.ipc")
	fmt.Fprintf(&builder, "=== sysctl ===\n%s\n", sysctl)
	if fixture.options.Name != "" {
		interfaceInfo := kernelDiagnosticCommand("/sbin/ifconfig", fixture.options.Name)
		fmt.Fprintf(&builder, "=== ifconfig %s ===\n%s\n", fixture.options.Name, interfaceInfo)
	}
	return builder.String()
}
