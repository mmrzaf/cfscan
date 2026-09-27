package sysx

import (
	"runtime"
	"testing"
)

func TestFileLimit(t *testing.T) {
	n := FileLimit()
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && n == 0 {
		t.Fatal("file limit unknown on a Unix system")
	}
}
