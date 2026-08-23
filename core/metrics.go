package core

import (
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"
)

var (
	MetricsRequestsTotal    atomic.Int64
	MetricsEnginePanics     atomic.Int64
	MetricsActiveConnections atomic.Int64
)

type MetricsTracker struct {
	conns atomic.Int64
}

var GlobalMetricsTracker = &MetricsTracker{}

func (mt *MetricsTracker) Inc()  { mt.conns.Add(1); MetricsActiveConnections.Add(1) }
func (mt *MetricsTracker) Dec()  { mt.conns.Add(-1); MetricsActiveConnections.Add(-1) }

func handleMetrics(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	shutdownMu.Lock()
	engineCount := len(shutdownHooks)
	shutdownMu.Unlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	fmt.Fprintf(w, "# HELP alfannan_requests_total Total HTTP requests\n")
	fmt.Fprintf(w, "# TYPE alfannan_requests_total counter\n")
	fmt.Fprintf(w, "alfannan_requests_total %d\n", MetricsRequestsTotal.Load())

	fmt.Fprintf(w, "# HELP alfannan_engine_panics Total engine panics\n")
	fmt.Fprintf(w, "# TYPE alfannan_engine_panics counter\n")
	fmt.Fprintf(w, "alfannan_engine_panics %d\n", MetricsEnginePanics.Load())

	fmt.Fprintf(w, "# HELP alfannan_active_connections Active HTTP connections\n")
	fmt.Fprintf(w, "# TYPE alfannan_active_connections gauge\n")
	fmt.Fprintf(w, "alfannan_active_connections %d\n", MetricsActiveConnections.Load())

	fmt.Fprintf(w, "# HELP alfannan_engine_count Number of running engines\n")
	fmt.Fprintf(w, "# TYPE alfannan_engine_count gauge\n")
	fmt.Fprintf(w, "alfannan_engine_count %d\n", engineCount)

	fmt.Fprintf(w, "# HELP alfannan_uptime_seconds Uptime in seconds\n")
	fmt.Fprintf(w, "# TYPE alfannan_uptime_seconds gauge\n")
	fmt.Fprintf(w, "alfannan_uptime_seconds %d\n", int(time.Since(startTime).Seconds()))

	fmt.Fprintf(w, "# HELP alfannan_memory_alloc_bytes Memory allocation\n")
	fmt.Fprintf(w, "# TYPE alfannan_memory_alloc_bytes gauge\n")
	fmt.Fprintf(w, "alfannan_memory_alloc_bytes %d\n", mem.Alloc)

	fmt.Fprintf(w, "# HELP alfannan_memory_sys_bytes System memory\n")
	fmt.Fprintf(w, "# TYPE alfannan_memory_sys_bytes gauge\n")
	fmt.Fprintf(w, "alfannan_memory_sys_bytes %d\n", mem.Sys)

	fmt.Fprintf(w, "# HELP alfannan_goroutines Number of goroutines\n")
	fmt.Fprintf(w, "# TYPE alfannan_goroutines gauge\n")
	fmt.Fprintf(w, "alfannan_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintf(w, "# HELP alfannan_gc_count GC cycle count\n")
	fmt.Fprintf(w, "# TYPE alfannan_gc_count counter\n")
	fmt.Fprintf(w, "alfannan_gc_count %d\n", mem.NumGC)

	fmt.Fprintf(w, "# HELP alfannan_version Build version\n")
	fmt.Fprintf(w, "# TYPE alfannan_version gauge\n")
	fmt.Fprintf(w, `alfannan_version{version="%s"} 1`+"\n", Version)
}
