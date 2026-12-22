//go:build (linux && !android) || (darwin && !ios) || windows

package tun

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

var diagnosticsDirectory = flag.String("diagnostics", "", "directory for failure diagnostics")

const (
	kernelDiagnosticPacketCapacity = 16384
	kernelDiagnosticPacketPrefix   = 128
	kernelDiagnosticLogCapacity    = 4096
	kernelDiagnosticLogMessageMax  = 4096
)

type kernelPacketRecord struct {
	seq            uint64
	at             time.Time
	direction      uint8
	originalLength int
	captured       int
	prefix         [kernelDiagnosticPacketPrefix]byte
	meta           ForwardFrameMeta
	segmentEnd     uint64
	duration       time.Duration
	err            string
}

const (
	kernelPacketRead uint8 = iota
	kernelPacketWrite
)

type kernelRingEntry[T any] struct {
	seq   uint64
	value T
}

type kernelRing[T any] struct {
	capacity int
	access   sync.Mutex
	entries  []kernelRingEntry[T]
	nextSeq  uint64
}

func newKernelRing[T any](capacity int) *kernelRing[T] {
	return &kernelRing[T]{capacity: capacity}
}

func (r *kernelRing[T]) add(value T) uint64 {
	r.access.Lock()
	if r.entries == nil {
		r.entries = make([]kernelRingEntry[T], r.capacity)
	}
	r.nextSeq++
	seq := r.nextSeq
	r.entries[int((seq-1)%uint64(r.capacity))] = kernelRingEntry[T]{seq: seq, value: value}
	r.access.Unlock()
	return seq
}

func (r *kernelRing[T]) update(seq uint64, change func(*T)) {
	r.access.Lock()
	entry := &r.entries[int((seq-1)%uint64(r.capacity))]
	if entry.seq == seq {
		change(&entry.value)
	}
	r.access.Unlock()
}

func (r *kernelRing[T]) snapshot() []kernelRingEntry[T] {
	r.access.Lock()
	defer r.access.Unlock()
	if r.nextSeq == 0 {
		return nil
	}
	count := int(min(r.nextSeq, uint64(r.capacity)))
	entries := make([]kernelRingEntry[T], 0, count)
	first := r.nextSeq - uint64(count) + 1
	for seq := first; seq <= r.nextSeq; seq++ {
		entry := &r.entries[int((seq-1)%uint64(r.capacity))]
		if entry.seq == seq {
			entries = append(entries, *entry)
		}
	}
	return entries
}

type kernelPacketRecorder struct {
	ring *kernelRing[kernelPacketRecord]
}

func newKernelPacketRecorder() *kernelPacketRecorder {
	return &kernelPacketRecorder{ring: newKernelRing[kernelPacketRecord](kernelDiagnosticPacketCapacity)}
}

func (r *kernelPacketRecorder) store(record kernelPacketRecord) uint64 {
	return r.ring.add(record)
}

func (r *kernelPacketRecorder) start(segments [][]byte, direction uint8, meta ForwardFrameMeta, segmentEnd uint64) (uint64, time.Time) {
	prefix, captured, total := kernelCopyFramePrefix(segments)
	started := time.Now()
	return r.store(kernelPacketRecord{
		at:             started,
		direction:      direction,
		originalLength: total,
		captured:       captured,
		prefix:         prefix,
		meta:           meta,
		segmentEnd:     segmentEnd,
	}), started
}

func (r *kernelPacketRecorder) add(direction uint8, segments [][]byte, meta ForwardFrameMeta, started time.Time, duration time.Duration, err error) {
	prefix, captured, total := kernelCopyFramePrefix(segments)
	record := kernelPacketRecord{
		at:             started,
		direction:      direction,
		originalLength: total,
		captured:       captured,
		prefix:         prefix,
		meta:           meta,
		duration:       duration,
	}
	if err != nil {
		record.err = err.Error()
	}
	r.store(record)
}

func (r *kernelPacketRecorder) finish(seq uint64, duration time.Duration, err error) {
	r.ring.update(seq, func(record *kernelPacketRecord) {
		record.duration = duration
		record.err = ""
		if err != nil {
			record.err = err.Error()
		}
	})
}

func (r *kernelPacketRecorder) snapshot() []kernelPacketRecord {
	items := r.ring.snapshot()
	records := make([]kernelPacketRecord, len(items))
	for index, item := range items {
		records[index] = item.value
		records[index].seq = item.seq
	}
	return records
}

type kernelRecordingIO struct {
	goPlatformIO
	diagnostics   *kernelDiagnostics
	datagramStack *Go
}

func (o *kernelRecordingIO) recorder() *kernelPacketRecorder {
	return o.diagnostics.recorder
}

func (o *kernelRecordingIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	started := time.Now()
	count, drained, err := o.goPlatformIO.readBurst(frames, options)
	elapsed := time.Since(started)
	for index := range count {
		o.recorder().add(kernelPacketRead, [][]byte{frames[index].buffer.Bytes()}, frames[index].meta, started, elapsed, err)
	}
	if count == 0 && err != nil {
		o.recorder().add(kernelPacketRead, [][]byte{nil}, ForwardFrameMeta{}, started, elapsed, err)
	}
	return count, drained, err
}

func kernelCopyFramePrefix(segments [][]byte) ([kernelDiagnosticPacketPrefix]byte, int, int) {
	var prefix [kernelDiagnosticPacketPrefix]byte
	captured := 0
	total := 0
	for _, segment := range segments {
		total += len(segment)
		if captured < kernelDiagnosticPacketPrefix {
			captured += copy(prefix[captured:], segment)
		}
	}
	return prefix, captured, total
}

func (o *kernelRecordingIO) writeFrame(frame [][]byte, meta ForwardFrameMeta) error {
	seq, started := o.recorder().start(frame, kernelPacketWrite, meta, 0)
	err := o.goPlatformIO.writeFrame(frame, meta)
	o.recorder().finish(seq, time.Since(started), err)
	return err
}

func (o *kernelRecordingIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	seq, started := o.recorder().start([][]byte{packet}, kernelPacketWrite, meta, 0)
	err := o.goPlatformIO.writePacket(packet, meta)
	o.recorder().finish(seq, time.Since(started), err)
	return err
}

func (o *kernelRecordingIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	if o.datagramStack != nil {
		return o.datagramStack.writeDeviceDatagram(o, packet, meta)
	}
	seq, started := o.recorder().start([][]byte{packet}, kernelPacketWrite, meta, 0)
	err := o.goPlatformIO.writeDatagram(packet, meta)
	o.recorder().finish(seq, time.Since(started), err)
	return err
}

func (o *kernelRecordingIO) writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error {
	seq, started := o.recorder().start(frame, kernelPacketWrite, meta, segmentEnd)
	err := o.goPlatformIO.writeData(frame, meta, owner, segmentEnd)
	o.recorder().finish(seq, time.Since(started), err)
	return err
}

func (o *kernelRecordingIO) writePacketBatch(frames []goUDPFrame) error {
	records := make([]uint64, 0, len(frames))
	for index := range frames {
		frame := &frames[index]
		seq, _ := o.recorder().start([][]byte{frame.header[:frame.length], frame.payload}, kernelPacketWrite, frame.meta, 0)
		records = append(records, seq)
	}
	started := time.Now()
	err := o.goPlatformIO.writePacketBatch(frames)
	elapsed := time.Since(started)
	for _, seq := range records {
		o.recorder().finish(seq, elapsed, err)
	}
	return err
}

type kernelLogEntry struct {
	at      time.Time
	level   string
	message string
}

type kernelTraceLog struct {
	ring *kernelRing[kernelLogEntry]
}

func newKernelTraceLog() *kernelTraceLog {
	return &kernelTraceLog{ring: newKernelRing[kernelLogEntry](kernelDiagnosticLogCapacity)}
}

func (l *kernelTraceLog) append(level string, args ...any) {
	message := fmt.Sprint(args...)
	if len(message) > kernelDiagnosticLogMessageMax {
		message = message[:kernelDiagnosticLogMessageMax] + "..."
	}
	l.ring.add(kernelLogEntry{at: time.Now(), level: level, message: message})
}

func (l *kernelTraceLog) snapshot() []kernelLogEntry {
	items := l.ring.snapshot()
	entries := make([]kernelLogEntry, len(items))
	for index, item := range items {
		entries[index] = item.value
	}
	return entries
}

func (l *kernelTraceLog) Trace(args ...any) { l.append("TRACE", args...) }
func (l *kernelTraceLog) Debug(args ...any) { l.append("DEBUG", args...) }
func (l *kernelTraceLog) Info(args ...any)  { l.append("INFO", args...) }
func (l *kernelTraceLog) Warn(args ...any)  { l.append("WARN", args...) }
func (l *kernelTraceLog) Error(args ...any) { l.append("ERROR", args...) }
func (l *kernelTraceLog) Fatal(args ...any) { l.append("FATAL", args...) }
func (l *kernelTraceLog) Panic(args ...any) { l.append("PANIC", args...) }

type kernelCounterOutput struct {
	name    string
	content string
}

type kernelCounterLine struct {
	key     string
	section string
	line    string
}

func kernelNormalizeCounterLine(line string) string {
	var builder strings.Builder
	previousDigit := false
	for index := 0; index < len(line); index++ {
		character := line[index]
		isDigit := character >= '0' && character <= '9'
		if isDigit {
			if !previousDigit {
				builder.WriteByte('#')
			}
			previousDigit = true
			continue
		}
		previousDigit = false
		builder.WriteByte(character)
	}
	return builder.String()
}

func kernelCounterHeading(line string, trimmed string) (string, bool) {
	if strings.Contains(trimmed, "Statistics") {
		return trimmed, true
	}
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		return "", false
	}
	if strings.HasPrefix(trimmed, "#") && !strings.ContainsAny(trimmed, " \t") {
		return strings.TrimPrefix(trimmed, "#"), true
	}
	if strings.HasSuffix(trimmed, ":") && !strings.ContainsAny(trimmed, " \t") {
		return strings.TrimSuffix(trimmed, ":"), true
	}
	return "", false
}

func kernelCounterLines(content string) []kernelCounterLine {
	var lines []kernelCounterLine
	var section string
	seen := make(map[string]int)
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if heading, ok := kernelCounterHeading(line, trimmed); ok {
			section = heading
			continue
		}
		normalized := kernelNormalizeCounterLine(trimmed)
		occurrence := seen[normalized]
		seen[normalized] = occurrence + 1
		lines = append(lines, kernelCounterLine{
			key:     normalized + "\x00" + strconv.Itoa(occurrence),
			section: section,
			line:    trimmed,
		})
	}
	return lines
}

func kernelCompareCounters(before []kernelCounterOutput, after []kernelCounterOutput) (string, string) {
	var changed strings.Builder
	writeChange := func(name string, section string, oldText string, newText string) {
		if section != "" {
			name += "/" + section
		}
		fmt.Fprintf(&changed, "%s | %s -> %s\n", name, oldText, newText)
	}
	for index, output := range after {
		oldLines := kernelCounterLines(before[index].content)
		oldByKey := make(map[string]kernelCounterLine, len(oldLines))
		for _, line := range oldLines {
			oldByKey[line.key] = line
		}
		currentLines := kernelCounterLines(output.content)
		seenKeys := make(map[string]bool, len(currentLines))
		for _, line := range currentLines {
			seenKeys[line.key] = true
			oldLine, ok := oldByKey[line.key]
			if !ok {
				writeChange(output.name, line.section, "<absent>", line.line)
				continue
			}
			if oldLine.line != line.line {
				writeChange(output.name, line.section, oldLine.line, line.line)
			}
		}
		for _, oldLine := range oldLines {
			if !seenKeys[oldLine.key] {
				writeChange(output.name, oldLine.section, oldLine.line, "<absent>")
			}
		}
	}
	var raw strings.Builder
	for _, output := range after {
		fmt.Fprintf(&raw, "=== %s ===\n%s", output.name, output.content)
		if !strings.HasSuffix(output.content, "\n") {
			raw.WriteByte('\n')
		}
	}
	return changed.String(), raw.String()
}

type kernelDiagnosticConnOwner struct {
	diagnostics *kernelDiagnostics
	test        *testing.T
}

var kernelDiagnosticConnRegistry sync.Map

func (d *kernelDiagnostics) registerConn(t *testing.T, connections ...any) {
	owner := &kernelDiagnosticConnOwner{diagnostics: d, test: t}
	for _, connection := range connections {
		kernelDiagnosticConnRegistry.Store(connection, owner)
		t.Cleanup(func() {
			kernelDiagnosticConnRegistry.Delete(connection)
		})
	}
}

func kernelDiagnosticOwnerOf(connection any) *kernelDiagnosticConnOwner {
	if owner, ok := kernelDiagnosticConnRegistry.Load(connection); ok {
		return owner.(*kernelDiagnosticConnOwner)
	}
	return nil
}

func kernelMismatchDetail(received []byte, expected []byte) string {
	first := 0
	for first < len(received) && first < len(expected) && received[first] == expected[first] {
		first++
	}
	last := max(len(received), len(expected)) - 1
	common := min(len(received), len(expected))
	for last > first && last < common && received[last] == expected[last] {
		last--
	}
	receivedHex := hex.EncodeToString(received[min(first, len(received)):min(first+96, len(received))])
	expectedHex := hex.EncodeToString(expected[min(first, len(expected)):min(first+96, len(expected))])
	return fmt.Sprintf("payload mismatch, bytes %d-%d, received %s, expected %s", first, last, receivedHex, expectedHex)
}

func kernelCheckPayload(conn any, received []byte, expected []byte) error {
	if bytes.Equal(received, expected) {
		return nil
	}
	detail := kernelMismatchDetail(received, expected)
	if owner := kernelDiagnosticOwnerOf(conn); owner != nil {
		owner.diagnostics.capture(owner.test, received, expected)
	}
	return E.New(detail)
}

type kernelConnRecord struct {
	conn      *GoConn
	local     string
	remote    string
	clientISN uint32
	sendISN   uint32
}

func (f *kernelStackFixture) registerGoConn(conn *GoConn) {
	record := kernelConnRecord{
		conn:      conn,
		local:     conn.local.String(),
		remote:    conn.peer.String(),
		clientISN: conn.clientISN,
		sendISN:   conn.sendISN,
	}
	f.connAccess.Lock()
	f.connRecords = append(f.connRecords, record)
	f.connAccess.Unlock()
}

func (f *kernelStackFixture) snapshotGoConnections() string {
	f.connAccess.Lock()
	records := append([]kernelConnRecord(nil), f.connRecords...)
	f.connAccess.Unlock()
	var builder strings.Builder
	for index, record := range records {
		conn := record.conn
		fmt.Fprintf(&builder,
			"conn[%d] local=%s remote=%s clientISN=0x%08x sendISN=0x%08x"+
				" sendUnacked=%d sendReleased=%d sentTail=%d transmittedTail=%d bufferedTail=%d"+
				" sendPermit=0x%x sendPacketPermit=%d packetCreditBase=%d dataSegmentsOut=%d"+
				" receiveNextAck=%d receiveAvailable=%d consumedTail=%d receiveEdge=%d windowUpdateAt=%d"+
				" dataSentEdge=%d departedTail=%d queuedBytes=%d peakFlight=%d pacingRate=%d"+
				" pacingStamp=%d firstSentStamp=%d appLimited=%d frameLimit=%d tsRecent=%d windowLimitedSince=%v\n",
			index, record.local, record.remote, record.clientISN, record.sendISN,
			conn.sendUnacked.Load(), conn.sendReleased.Load(), conn.sentTail.Load(), conn.transmittedTail.Load(), conn.bufferedTail.Load(),
			conn.sendPermit.Load(), conn.sendPacketPermit.Load(), conn.packetCreditBase.Load(), conn.dataSegmentsOut.Load(),
			conn.receiveNextAck.Load(), conn.receiveAvailable.Load(), conn.consumedTail.Load(), conn.receiveEdge.Load(), conn.windowUpdateAt.Load(),
			conn.dataSentEdge.Load(), conn.departedTail.Load(), conn.queuedBytes.Load(), conn.peakFlight.Load(), conn.pacingRate.Load(),
			conn.pacingStamp.Load(), conn.firstSentStamp.Load(), conn.appLimited.Load(), conn.frameLimit.Load(), conn.tsRecent.Load(), conn.windowLimitedSince.Load(),
		)
	}
	return builder.String()
}

type kernelDiagnostics struct {
	fixture          *kernelStackFixture
	log              *kernelTraceLog
	recorder         *kernelPacketRecorder
	countersBaseline []kernelCounterOutput
	captureOnce      sync.Once
}

func newKernelDiagnostics(fixture *kernelStackFixture) *kernelDiagnostics {
	return &kernelDiagnostics{
		fixture:          fixture,
		log:              fixture.log,
		recorder:         newKernelPacketRecorder(),
		countersBaseline: kernelCollectCounters(fixture),
	}
}

func (d *kernelDiagnostics) attachStack(stack *Go) {
	queues := stack.queueFactory
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		platforms, err := queues(current)
		if err != nil {
			return nil, err
		}
		for index, platform := range platforms {
			recording := &kernelRecordingIO{
				goPlatformIO: platform,
				diagnostics:  d,
			}
			if _, memory := platform.(*goMemoryIO); !memory && runtime.GOOS != "darwin" {
				recording.datagramStack = current
			}
			platforms[index] = recording
		}
		return platforms, nil
	}
}

func (d *kernelDiagnostics) captureOnFailure(t *testing.T) {
	if t.Failed() {
		d.capture(t, nil, nil)
	}
}

var kernelDiagnosticsRootDir = sync.OnceValues(func() (string, error) {
	path := *diagnosticsDirectory
	if path == "" {
		created, err := os.MkdirTemp("", "sing-tun-diagnostics-")
		if err != nil {
			return "", err
		}
		path = created
	} else if err := os.MkdirAll(path, 0o755); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0o755); err != nil {
		return "", err
	}
	return path, nil
})

func kernelCreateDiagnosticsDir(root string, testName string) (string, error) {
	dir, err := os.MkdirTemp(root, strings.ReplaceAll(testName, "/", "_")+"-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func kernelGoroutineStacks() []byte {
	size := 1 << 20
	for {
		buffer := make([]byte, size)
		length := runtime.Stack(buffer, true)
		if length < len(buffer) {
			return buffer[:length]
		}
		size *= 2
	}
}

func kernelSystemHeader(fixture *kernelStackFixture) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "goos=%s\n", runtime.GOOS)
	fmt.Fprintf(&builder, "goarch=%s\n", runtime.GOARCH)
	fmt.Fprintf(&builder, "go_version=%s\n", runtime.Version())
	fmt.Fprintf(&builder, "num_cpu=%d\n", runtime.NumCPU())
	fmt.Fprintf(&builder, "gomaxprocs=%d\n", runtime.GOMAXPROCS(0))
	fmt.Fprintf(&builder, "interface_name=%s\n", fixture.options.Name)
	fmt.Fprintf(&builder, "interface_mtu=%d\n", fixture.options.MTU)
	return builder.String()
}

func (d *kernelDiagnostics) capture(t *testing.T, received []byte, expected []byte) {
	d.captureOnce.Do(func() {
		packets := d.recorder.snapshot()
		logs := d.log.snapshot()
		connections := d.fixture.snapshotGoConnections()
		goroutines := kernelGoroutineStacks()
		currentCounters := kernelCollectCounters(d.fixture)
		changedCounters, rawCounters := kernelCompareCounters(d.countersBaseline, currentCounters)
		system := kernelSystemReport(d.fixture)

		root, err := kernelDiagnosticsRootDir()
		if err != nil {
			t.Logf("diagnostics directory: %v", err)
			return
		}
		dir, err := kernelCreateDiagnosticsDir(root, t.Name())
		if err != nil {
			t.Logf("diagnostics directory: %v", err)
			return
		}
		var stackLog strings.Builder
		for _, entry := range logs {
			fmt.Fprintf(&stackLog, "%s %s %s\n", entry.at.Format(time.RFC3339Nano), entry.level, entry.message)
		}
		var countersText strings.Builder
		countersText.WriteString("# changed counters\n")
		if changedCounters == "" {
			countersText.WriteString("(none)\n")
		} else {
			countersText.WriteString(changedCounters)
		}
		countersText.WriteString("\n# full counters at failure\n")
		countersText.WriteString(rawCounters)

		writeErrors := []error{
			os.WriteFile(filepath.Join(dir, "packets.pcap"), kernelBuildPacketPCAP(packets), 0o644),
			os.WriteFile(filepath.Join(dir, "packets.txt"), []byte(kernelFormatPackets(packets)), 0o644),
			os.WriteFile(filepath.Join(dir, "stack.log"), []byte(stackLog.String()), 0o644),
			os.WriteFile(filepath.Join(dir, "counters.txt"), []byte(countersText.String()), 0o644),
			os.WriteFile(filepath.Join(dir, "connections.txt"), []byte(connections), 0o644),
			os.WriteFile(filepath.Join(dir, "goroutines.txt"), goroutines, 0o644),
			os.WriteFile(filepath.Join(dir, "system.txt"), []byte(system), 0o644),
		}
		if received != nil || expected != nil {
			writeErrors = append(writeErrors,
				os.WriteFile(filepath.Join(dir, "received.bin"), received, 0o644),
				os.WriteFile(filepath.Join(dir, "expected.bin"), expected, 0o644),
			)
		}
		if err := errors.Join(writeErrors...); err != nil {
			t.Logf("diagnostics write: %v", err)
		}
		t.Logf("diagnostics written to %s", dir)
	})
}

func kernelBuildPacketPCAP(records []kernelPacketRecord) []byte {
	var buffer bytes.Buffer
	var fileHeader [24]byte
	binary.LittleEndian.PutUint32(fileHeader[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(fileHeader[4:6], 2)
	binary.LittleEndian.PutUint16(fileHeader[6:8], 4)
	binary.LittleEndian.PutUint32(fileHeader[8:12], 0)
	binary.LittleEndian.PutUint32(fileHeader[12:16], 0)
	binary.LittleEndian.PutUint32(fileHeader[16:20], kernelDiagnosticPacketPrefix)
	binary.LittleEndian.PutUint32(fileHeader[20:24], 101)
	buffer.Write(fileHeader[:])
	var recordHeader [16]byte
	for _, record := range records {
		timestamp := record.at
		binary.LittleEndian.PutUint32(recordHeader[0:4], uint32(timestamp.Unix()))
		binary.LittleEndian.PutUint32(recordHeader[4:8], uint32(timestamp.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(recordHeader[8:12], uint32(record.captured))
		binary.LittleEndian.PutUint32(recordHeader[12:16], uint32(record.originalLength))
		buffer.Write(recordHeader[:])
		buffer.Write(record.prefix[:record.captured])
	}
	return buffer.Bytes()
}

func kernelFormatForwardMeta(meta ForwardFrameMeta) string {
	var builder strings.Builder
	if meta.gsoType == 0 && !meta.needsChecksum && !meta.dataValid && !meta.forwarded {
		return ""
	}
	if meta.gsoType != 0 {
		switch meta.gsoType {
		case goGSOTypeIPv4:
			fmt.Fprintf(&builder, " gso=tcp4/%d", meta.gsoSize)
		case goGSOTypeIPv6:
			fmt.Fprintf(&builder, " gso=tcp6/%d", meta.gsoSize)
		case goUDPGSOType:
			fmt.Fprintf(&builder, " gso=udp/%d", meta.gsoSize)
		default:
			fmt.Fprintf(&builder, " gso=%d/%d", meta.gsoType, meta.gsoSize)
		}
	}
	if meta.needsChecksum {
		fmt.Fprintf(&builder, " needs_csum start=%d offset=%d", meta.checksumStart, meta.checksumOffset)
	}
	if meta.dataValid {
		builder.WriteString(" data_valid")
	}
	if meta.forwarded {
		builder.WriteString(" forwarded")
	}
	return builder.String()
}

func kernelFormatPackets(records []kernelPacketRecord) string {
	var builder strings.Builder
	for _, record := range records {
		direction := "read"
		if record.direction == kernelPacketWrite {
			direction = "write"
		}
		fmt.Fprintf(&builder, "seq=%d %s %s len=%d captured=%d",
			record.seq, record.at.Format(time.RFC3339Nano), direction, record.originalLength, record.captured)
		if record.duration > 0 {
			fmt.Fprintf(&builder, " dur=%s", record.duration)
		}
		if record.segmentEnd != 0 {
			fmt.Fprintf(&builder, " segment_end=%d", record.segmentEnd)
		}
		if meta := kernelFormatForwardMeta(record.meta); meta != "" {
			builder.WriteString(meta)
		}
		if record.err != "" {
			fmt.Fprintf(&builder, " err=%q", record.err)
		}
		builder.WriteByte('\n')
	}
	return builder.String()
}

func kernelUnwrapPlatformIO[T goPlatformIO](platform goPlatformIO) T {
	for {
		if unwrapped, ok := platform.(T); ok {
			return unwrapped
		}
		recorded, ok := platform.(*kernelRecordingIO)
		if !ok {
			panic(fmt.Sprintf("unexpected platform IO %T", platform))
		}
		platform = recorded.goPlatformIO
	}
}
