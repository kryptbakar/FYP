package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fakeSys builds a minimal sysfs: one USB device with the given interface classes, linked from
// /sys/bus/usb/devices like the kernel does, and (for a keyboard) an input node under it.
func addUSB(t *testing.T, sys, id, vendor, product, name string, ifaces [][2]string, inputEvent string) {
	t.Helper()
	real := filepath.Join(sys, "devices", "pci0000:00", "usb1", id)
	must(t, os.MkdirAll(real, 0o755))
	for f, v := range map[string]string{"idVendor": vendor, "idProduct": product, "product": name,
		"manufacturer": "Test Co", "serial": "SN-" + id} {
		must(t, os.WriteFile(filepath.Join(real, f), []byte(v+"\n"), 0o644))
	}
	bus := filepath.Join(sys, "bus", "usb", "devices")
	must(t, os.MkdirAll(bus, 0o755))
	must(t, os.Symlink(real, filepath.Join(bus, id)))
	for i, ic := range ifaces {
		in := id + ":1." + string(rune('0'+i))
		ip := filepath.Join(real, in)
		must(t, os.MkdirAll(ip, 0o755))
		must(t, os.WriteFile(filepath.Join(ip, "bInterfaceClass"), []byte(ic[0]+"\n"), 0o644))
		must(t, os.WriteFile(filepath.Join(ip, "bInterfaceProtocol"), []byte(ic[1]+"\n"), 0o644))
		must(t, os.Symlink(ip, filepath.Join(bus, in)))
		if inputEvent != "" && ic[0] == "03" && ic[1] == "01" {
			ev := filepath.Join(ip, "input", "input7", inputEvent)
			must(t, os.MkdirAll(ev, 0o755))
			cls := filepath.Join(sys, "class", "input")
			must(t, os.MkdirAll(cls, 0o755))
			must(t, os.Symlink(ev, filepath.Join(cls, inputEvent)))
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// evdev builds a stream of input_event structs: one key press (+ release) at each offset.
func evdev(offsets ...time.Duration) []byte {
	var b bytes.Buffer
	put := func(at time.Duration, typ, code uint16, val int32) {
		rec := make([]byte, inputEventSize)
		binary.LittleEndian.PutUint64(rec[0:8], uint64(at/time.Second))
		binary.LittleEndian.PutUint64(rec[8:16], uint64((at%time.Second)/time.Microsecond))
		binary.LittleEndian.PutUint16(rec[16:18], typ)
		binary.LittleEndian.PutUint16(rec[18:20], code)
		binary.LittleEndian.PutUint32(rec[20:24], uint32(val))
		b.Write(rec)
	}
	base := 1000 * time.Second
	for i, o := range offsets {
		put(base+o, 4, 4, 0x70004)                                // EV_MSC scan code: ignored
		put(base+o, evKey, uint16(30+i%20), keyPress)             // press
		put(base+o, 0, 0, 0)                                      // EV_SYN: ignored
		put(base+o+3*time.Millisecond, evKey, uint16(30+i%20), 0) // release: ignored
	}
	return b.Bytes()
}

func every(n int, gap time.Duration) []time.Duration {
	out := make([]time.Duration, n)
	for i := range out {
		out[i] = time.Duration(i) * gap
	}
	return out
}

func TestKeystrokeVerdictSeparatesInjectionFromPeople(t *testing.T) {
	inj := keystrokeVerdict(readKeyPresses(bytes.NewReader(evdev(every(60, 4*time.Millisecond)...))))
	if inj["keys"] != 60 || inj["injection_suspected"] != true || inj["median_gap_ms"].(float64) != 4 {
		t.Fatalf("injection not flagged: %v", inj)
	}
	// a fast human: 70-180 ms gaps
	var human []time.Duration
	at := time.Duration(0)
	for i := 0; i < 80; i++ {
		at += time.Duration(70+(i*37)%110) * time.Millisecond
		human = append(human, at)
	}
	h := keystrokeVerdict(readKeyPresses(bytes.NewReader(evdev(human...))))
	if h["injection_suspected"] != false || h["keys"] != 80 {
		t.Fatalf("human typing flagged: %v", h)
	}
	// a short fast burst (a shortcut chord) is too few keys to call
	if v := keystrokeVerdict(every(5, 2*time.Millisecond)); v["injection_suspected"] != false {
		t.Fatalf("5 keys flagged: %v", v)
	}
}

func TestScanUSBClassifiesInterfaces(t *testing.T) {
	sys := t.TempDir()
	addUSB(t, sys, "1-1", "0781", "5581", "Ultra", [][2]string{{"08", "50"}}, "")
	addUSB(t, sys, "1-2", "1b1c", "1b3d", "Keyboard", [][2]string{{"03", "01"}, {"03", "02"}}, "event7")
	addUSB(t, sys, "1-3", "05ac", "0256", "Composite", [][2]string{{"08", "50"}, {"03", "01"}}, "")
	got := map[string]usbDevice{}
	for _, d := range scanUSB(filepath.Join(sys, "bus", "usb", "devices")) {
		got[d.ID] = d
	}
	if len(got) != 3 {
		t.Fatalf("want 3 devices (interfaces are not devices), got %v", got)
	}
	if c := got["1-1"].Classes; len(c) != 1 || c[0] != "mass_storage" {
		t.Fatalf("storage: %v", c)
	}
	if c := got["1-2"].Classes; len(c) != 2 || c[0] != "hid" || c[1] != "hid_keyboard" {
		t.Fatalf("keyboard: %v", c)
	}
	if !got["1-3"].has("mass_storage") || !got["1-3"].has("hid_keyboard") {
		t.Fatalf("composite: %v", got["1-3"].Classes)
	}
	if n := inputNodes(sys, got["1-2"].path); len(n) != 1 || n[0] != "/dev/input/event7" {
		t.Fatalf("input nodes: %v", n)
	}
	if n := inputNodes(sys, got["1-1"].path); len(n) != 0 {
		t.Fatalf("storage has no input node: %v", n)
	}
}

func TestDeviceCollectorAttachTimingDetach(t *testing.T) {
	sys := t.TempDir()
	c := newDeviceCollector(time.Second)
	c.sysRoot, c.window = sys, 50*time.Millisecond
	var opened string
	c.open = func(p string) (io.ReadCloser, error) {
		opened = p
		return io.NopCloser(bytes.NewReader(evdev(every(40, 3*time.Millisecond)...))), nil
	}
	ctx := context.Background()
	if s, _ := c.Collect(ctx); len(s) != 0 {
		t.Fatalf("baseline must be silent: %v", s)
	}
	addUSB(t, sys, "2-1", "05ac", "0256", "Totally A Keyboard", [][2]string{{"08", "50"}, {"03", "01"}}, "event9")
	s, _ := c.Collect(ctx)
	if len(s) != 1 || s[0].Kind != "device_event" || s[0].Payload["action"] != "attached" {
		t.Fatalf("attach: %v", s)
	}
	if cl := s[0].Payload["classes"].([]string); len(cl) != 2 {
		t.Fatalf("classes: %v", cl)
	}
	time.Sleep(150 * time.Millisecond)
	s, _ = c.Collect(ctx)
	if len(s) != 1 || s[0].Payload["action"] != "keystroke_timing" || s[0].Payload["injection_suspected"] != true {
		t.Fatalf("timing: %v", s)
	}
	if opened != "/dev/input/event9" || s[0].Payload["input_node"] != "event9" {
		t.Fatalf("read the wrong node: %q %v", opened, s[0].Payload["input_node"])
	}
	for k := range s[0].Payload {
		if k == "code" || k == "codes" || k == "text" {
			t.Fatalf("key content must never leave the collector: %v", s[0].Payload)
		}
	}
	must(t, os.Remove(filepath.Join(sys, "bus", "usb", "devices", "2-1")))
	s, _ = c.Collect(ctx)
	if len(s) != 1 || s[0].Payload["action"] != "detached" {
		t.Fatalf("detach: %v", s)
	}
}

func TestDeviceCollectorIsANoOpWithoutSysfs(t *testing.T) {
	c := newDeviceCollector(time.Second)
	c.sysRoot = filepath.Join(t.TempDir(), "absent")
	for i := 0; i < 2; i++ {
		if s, err := c.Collect(context.Background()); err != nil || len(s) != 0 {
			t.Fatalf("%v %v", s, err)
		}
	}
}
