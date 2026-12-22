//go:build windows

package tun

import (
	"fmt"
	"strings"

	"github.com/sagernet/sing-tun/internal/winipcfg"

	"golang.org/x/sys/windows"
)

func kernelCollectCounters(fixture *kernelStackFixture) []kernelCounterOutput {
	outputs := []kernelCounterOutput{
		{name: "netstat -s", content: kernelDiagnosticCommand("netstat", "-s")},
	}
	var builder strings.Builder
	if native, ok := fixture.tun.(*NativeTun); ok && native.adapter != nil {
		row, err := winipcfg.LUID(native.adapter.LUID()).Interface()
		if err != nil {
			fmt.Fprintf(&builder, "GetIfEntry2 error: %v\n", err)
		} else {
			fields := []struct {
				name  string
				value uint64
			}{
				{"InOctets", row.InOctets},
				{"InUcastPkts", row.InUcastPkts},
				{"InDiscards", row.InDiscards},
				{"InErrors", row.InErrors},
				{"InUnknownProtos", row.InUnknownProtos},
				{"OutOctets", row.OutOctets},
				{"OutUcastPkts", row.OutUcastPkts},
				{"OutDiscards", row.OutDiscards},
				{"OutErrors", row.OutErrors},
				{"OutQLen", row.OutQLen},
			}
			for _, field := range fields {
				fmt.Fprintf(&builder, "%s = %d\n", field.name, field.value)
			}
		}
	} else {
		builder.WriteString("interface is not NativeTun\n")
	}
	outputs = append(outputs, kernelCounterOutput{
		name:    "MIB_IF_ROW2 " + fixture.options.Name,
		content: builder.String(),
	})
	return outputs
}

func kernelSystemReport(fixture *kernelStackFixture) string {
	var builder strings.Builder
	builder.WriteString(kernelSystemHeader(fixture))
	major, minor, build := windows.RtlGetNtVersionNumbers()
	fmt.Fprintf(&builder, "windows_version=%d.%d.%d\n", major, minor, build&0xffff)
	version := windows.RtlGetVersion()
	fmt.Fprintf(&builder, "windows_build=%d service_pack=%q\n", version.BuildNumber, version.CsdVersion)
	return builder.String()
}
