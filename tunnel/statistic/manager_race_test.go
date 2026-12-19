package statistic

import (
	"sync"
	"testing"
)

func TestManagerMemorySnapshotRaceFree(t *testing.T) {
	m := &Manager{pid: DefaultManager.pid}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = m.Memory()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = m.Snapshot()
		}
	}()
	wg.Wait()
}
