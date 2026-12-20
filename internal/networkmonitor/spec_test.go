package networkmonitor

import "testing"

func TestWatchCapacitySizesTable(t *testing.T) {
	def, err := loadSpec(options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := def.Maps[NetMonMapWatchExeInodes].MaxEntries; got != 64 {
		t.Fatalf("default watch table %d, want the object's 64", got)
	}
	var o options
	WithWatchCapacity(4096)(&o)
	big, err := loadSpec(o)
	if err != nil {
		t.Fatal(err)
	}
	if got := big.Maps[NetMonMapWatchExeInodes].MaxEntries; got != 4096 {
		t.Fatalf("watch table %d, want 4096", got)
	}
}
