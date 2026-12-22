//go:build linux && !android

package tun

import (
	"fmt"
	"os"
	"strings"
)

func kernelFormatProcPairs(raw string) string {
	var builder strings.Builder
	lines := strings.Split(raw, "\n")
	for index := 0; index+1 < len(lines); index++ {
		headerSection, headerFields, ok := strings.Cut(lines[index], ":")
		if !ok {
			continue
		}
		valueSection, valueFields, ok := strings.Cut(lines[index+1], ":")
		if !ok || headerSection != valueSection {
			continue
		}
		headers := strings.Fields(headerFields)
		values := strings.Fields(valueFields)
		for fieldIndex := range min(len(headers), len(values)) {
			fmt.Fprintf(&builder, "%s.%s = %s\n", headerSection, headers[fieldIndex], values[fieldIndex])
		}
		index++
	}
	return builder.String()
}

func kernelReadCounterFile(name string) string {
	raw, err := os.ReadFile(name)
	if err != nil {
		return err.Error()
	}
	return string(raw)
}

func kernelCollectCounters(fixture *kernelStackFixture) []kernelCounterOutput {
	return []kernelCounterOutput{
		{name: "/proc/net/snmp", content: kernelFormatProcPairs(kernelReadCounterFile("/proc/net/snmp"))},
		{name: "/proc/net/netstat", content: kernelFormatProcPairs(kernelReadCounterFile("/proc/net/netstat"))},
		{name: "/proc/net/snmp6", content: kernelReadCounterFile("/proc/net/snmp6")},
		{name: "/proc/net/dev", content: kernelReadCounterFile("/proc/net/dev")},
	}
}

func kernelSystemReport(fixture *kernelStackFixture) string {
	var builder strings.Builder
	builder.WriteString(kernelSystemHeader(fixture))
	if raw, err := os.ReadFile("/proc/version"); err == nil {
		fmt.Fprintf(&builder, "=== /proc/version ===\n%s\n", raw)
	}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		fmt.Fprintf(&builder, "=== /etc/os-release ===\n%s\n", raw)
	}
	return builder.String()
}
