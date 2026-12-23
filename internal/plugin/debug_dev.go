//go:build debug

package plugin

import "log"

func debugTrace(format string, args ...any) {
	log.Printf("[volcengine-ark-plan] "+format, args...)
}
