//go:build cgo

package scanner

/*
#cgo LDFLAGS: -L${SRCDIR}/../cmodules -lsynscan
#cgo CFLAGS: -I${SRCDIR}/../cmodules
#include "synscan.h"
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"
)

type CScanResult struct {
	Port int
	Open bool
}

func SynScanC(host string, ports []int, timeoutMs int) []CScanResult {
	if len(ports) == 0 {
		return nil
	}

	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))

	cPorts := (*C.int)(C.malloc(C.size_t(len(ports)) * C.size_t(unsafe.Sizeof(C.int(0)))))
	defer C.free(unsafe.Pointer(cPorts))

	portSlice := unsafe.Slice((*C.int)(cPorts), len(ports))
	for i, p := range ports {
		portSlice[i] = C.int(p)
	}

	var resultCount C.int
	cResults := C.syn_scan(cHost, (*C.int)(cPorts), C.int(len(ports)), C.int(timeoutMs), &resultCount)
	if cResults == nil {
		return nil
	}
	defer C.free_results(cResults)

	count := int(resultCount)
	results := make([]CScanResult, count)
	cResultsSlice := unsafe.Slice(cResults, count)

	for i, r := range cResultsSlice {
		results[i] = CScanResult{
			Port: int(r.port),
			Open: r.open != 0,
		}
	}

	return results
}
