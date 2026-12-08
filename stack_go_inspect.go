package tun

import (
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
)

var (
	errGoInspectRejected = E.New("go: rejected by inspector")
	goInspectorRejected  Inspector
)

type goInspection struct {
	access    sync.Mutex
	inspector atomic.Pointer[Inspector]
}

func (i *goInspection) attach(verdict *FlowVerdict) {
	if verdict.NewInspector == nil {
		return
	}
	inspector := verdict.NewInspector()
	if inspector != nil {
		i.inspector.Store(&inspector)
	}
}

func (i *goInspection) active() bool {
	return i.inspector.Load() != nil
}

func (i *goInspection) inspect(data []byte, reverse bool) bool {
	if i.inspector.Load() == nil {
		return true
	}
	i.access.Lock()
	defer i.access.Unlock()
	inspector := i.inspector.Load()
	switch inspector {
	case nil:
		return true
	case &goInspectorRejected:
		return false
	}
	var action InspectAction
	if reverse {
		action = (*inspector).InspectReverse(data)
	} else {
		action = (*inspector).InspectForward(data)
	}
	switch action {
	case InspectContinue:
		return true
	case InspectAccept:
		i.inspector.Store(nil)
		return true
	default:
		i.inspector.Store(&goInspectorRejected)
		return false
	}
}

func (e *goEngine) inspectChain(conn *GoConn, chain *goSlabChain, offset uint64, length int, reverse bool) bool {
	e.spliceSegments = chain.appendRuns(e.spliceSegments[:0], offset, length)
	passed := true
	for _, run := range e.spliceSegments {
		if !conn.inspection.inspect(run, reverse) {
			passed = false
			break
		}
	}
	clear(e.spliceSegments)
	return passed
}
