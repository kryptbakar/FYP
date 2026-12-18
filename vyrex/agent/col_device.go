package main

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DeviceCollector (FR-DET-02) watches what is plugged into the host: removable storage and
// keyboards, and whether a newly attached keyboard types faster than a person can.
//
// How (Linux; a clean no-op where /sys/bus/usb is absent):
//   - USB devices are read from sysfs (/sys/bus/usb/devices) and diffed between polls, like
//     procmon diffs /proc. Each interface's class says what the device is: 08 mass storage,
//     03 + protocol 01 a keyboard. A composite device (storage AND keyboard, the classic
//     "BadUSB") reports both.
//   - When a keyboard appears, its evdev node (/dev/input/eventN) is read for a short window
//     (default 30 s). Only the TIMING of key presses is kept: count, median and minimum gap.
//     Key codes are read from the kernel struct and discarded at once; no key content ever
//     leaves this function, and none is stored. Humans rarely sustain gaps under ~60 ms; a
//     keystroke-injection tool types a whole payload with gaps of a few ms.
//
// Scope, stated plainly: polling can miss a device plugged in and out between polls, and the
// timing window starts at the poll that sees the keyboard, so a payload typed in the first
// seconds after insertion can finish before the window opens. A udev/netlink listener closes
// both gaps; the Collector contract stays the same when it lands.
type DeviceCollector struct {
	every    time.Duration
	sysRoot  string        // "/sys"
	window   time.Duration // how long a new keyboard's key timing is observed
	baseline map[string]usbDevice
	primed   bool

	mu      sync.Mutex
	pending []Sample
	open    func(path string) (io.ReadCloser, error)
}

func newDeviceCollector(every time.Duration) *DeviceCollector {
	return &DeviceCollector{every: every, sysRoot: "/sys", window: 30 * time.Second,
		open: func(p string) (io.ReadCloser, error) { return os.Open(p) }}
}

func (c *DeviceCollector) Name() string            { return "device" }
func (c *DeviceCollector) Interval() time.Duration { return c.every }

type usbDevice struct {
	ID           string // sysfs name, e.g. "1-1.2"
	Vendor       string
	Product      string
	Manufacturer string
	Name         string
	Serial       string
	Classes      []string // per interface: mass_storage, hid_keyboard, hid, hub, other
	path         string   // resolved sysfs path, to find its input nodes
}

func (d usbDevice) has(class string) bool {
	for _, c := range d.Classes {
		if c == class {
			return true
		}
	}
	return false
}

func (d usbDevice) key() string { return d.ID + "|" + d.Vendor + ":" + d.Product + "|" + d.Serial }

func (c *DeviceCollector) Collect(ctx context.Context) ([]Sample, error) {
	cur := scanUSB(filepath.Join(c.sysRoot, "bus", "usb", "devices"))
	if !c.primed {
		c.baseline, c.primed = cur, true
		return nil, nil // the first pass is a silent baseline: what was there at boot is not news
	}
	var out []Sample
	for k, d := range cur {
		if _, ok := c.baseline[k]; ok {
			continue
		}
		out = append(out, deviceSample("attached", d))
		if d.has("hid_keyboard") {
			for _, node := range inputNodes(c.sysRoot, d.path) {
				go c.watchKeys(ctx, d, node)
			}
		}
	}
	for k, d := range c.baseline {
		if _, ok := cur[k]; !ok {
			out = append(out, deviceSample("detached", d))
		}
	}
	c.baseline = cur
	c.mu.Lock()
	out = append(out, c.pending...)
	c.pending = nil
	c.mu.Unlock()
	return out, nil
}

func deviceSample(action string, d usbDevice) Sample {
	return Sample{Kind: "device_event", Payload: map[string]any{
		"action": action, "bus": "usb", "device_id": d.ID,
		"vendor_id": d.Vendor, "product_id": d.Product,
		"manufacturer": d.Manufacturer, "product": d.Name, "serial": d.Serial,
		"classes": d.Classes,
	}}
}

// watchKeys reads one keyboard's evdev node for the window and queues a timing verdict.
func (c *DeviceCollector) watchKeys(ctx context.Context, d usbDevice, node string) {
	f, err := c.open(node)
	if err != nil {
		return // not permitted (unit without DeviceAllow=char-input) or gone already
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-time.After(c.window):
		case <-ctx.Done():
		}
		f.Close() // unblocks the read below
		close(done)
	}()
	presses := readKeyPresses(f)
	<-done
	v := keystrokeVerdict(presses)
	s := deviceSample("keystroke_timing", d)
	for k, val := range v {
		s.Payload[k] = val
	}
	s.Payload["input_node"] = filepath.Base(node)
	s.Payload["window_s"] = int(c.window / time.Second)
	c.mu.Lock()
	c.pending = append(c.pending, s)
	c.mu.Unlock()
}

// ----------------------------------------------------------------- sysfs ---

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// scanUSB lists USB devices (not interfaces) under dir with the class of each interface.
func scanUSB(dir string) map[string]usbDevice {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return map[string]usbDevice{}
	}
	devs := map[string]*usbDevice{}
	var ifaces []string
	for _, e := range ents {
		name := e.Name()
		if strings.Contains(name, ":") {
			ifaces = append(ifaces, name)
			continue
		}
		p := filepath.Join(dir, name)
		v := readTrim(filepath.Join(p, "idVendor"))
		if v == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			real = p
		}
		devs[name] = &usbDevice{ID: name, Vendor: v, Product: readTrim(filepath.Join(p, "idProduct")),
			Manufacturer: readTrim(filepath.Join(p, "manufacturer")), Name: readTrim(filepath.Join(p, "product")),
			Serial: readTrim(filepath.Join(p, "serial")), path: real}
	}
	sort.Strings(ifaces)
	for _, name := range ifaces {
		d := devs[strings.SplitN(name, ":", 2)[0]]
		if d == nil {
			continue
		}
		p := filepath.Join(dir, name)
		cl := interfaceClass(readTrim(filepath.Join(p, "bInterfaceClass")), readTrim(filepath.Join(p, "bInterfaceProtocol")))
		if !d.has(cl) {
			d.Classes = append(d.Classes, cl)
		}
	}
	out := make(map[string]usbDevice, len(devs))
	for _, d := range devs {
		sort.Strings(d.Classes)
		out[d.key()] = *d
	}
	return out
}

func interfaceClass(class, protocol string) string {
	switch strings.ToLower(class) {
	case "08":
		return "mass_storage"
	case "03":
		if protocol == "01" {
			return "hid_keyboard"
		}
		return "hid"
	case "09":
		return "hub"
	default:
		return "other"
	}
}

// inputNodes finds the /dev/input/eventN nodes that belong to a USB device: those whose
// sysfs path lies under the device's own path.
func inputNodes(sysRoot, devPath string) []string {
	if devPath == "" {
		return nil
	}
	ents, err := os.ReadDir(filepath.Join(sysRoot, "class", "input"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "event") {
			continue
		}
		real, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "input", e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(real, devPath+string(os.PathSeparator)) {
			out = append(out, "/dev/input/"+e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// ----------------------------------------------------------------- evdev ---

const (
	inputEventSize = 24 // struct input_event on 64-bit Linux: timeval(16) type(2) code(2) value(4)
	evKey          = 1
	keyPress       = 1 // 0 = release, 2 = autorepeat (not a separate keystroke)
)

// readKeyPresses returns the kernel timestamps of key PRESSES until the reader ends.
// The key code is never kept.
func readKeyPresses(r io.Reader) []time.Duration {
	var out []time.Duration
	buf := make([]byte, inputEventSize)
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			return out
		}
		typ := binary.LittleEndian.Uint16(buf[16:18])
		val := int32(binary.LittleEndian.Uint32(buf[20:24]))
		if typ != evKey || val != keyPress {
			continue
		}
		sec := int64(binary.LittleEndian.Uint64(buf[0:8]))
		usec := int64(binary.LittleEndian.Uint64(buf[8:16]))
		out = append(out, time.Duration(sec)*time.Second+time.Duration(usec)*time.Microsecond)
	}
}

// Thresholds: a person's median gap between key presses is ~100-250 ms and rarely under
// 60 ms even for a fast typist; injection tools sit at a few ms.
const (
	injMinKeys     = 15
	injMedianGapMs = 25.0
)

// keystrokeVerdict summarises press timing; injection_suspected when at least injMinKeys
// presses came with a median gap under injMedianGapMs.
func keystrokeVerdict(presses []time.Duration) map[string]any {
	v := map[string]any{"keys": len(presses), "injection_suspected": false}
	if len(presses) < 2 {
		return v
	}
	gaps := make([]float64, 0, len(presses)-1)
	for i := 1; i < len(presses); i++ {
		gaps = append(gaps, float64(presses[i]-presses[i-1])/float64(time.Millisecond))
	}
	sort.Float64s(gaps)
	med := gaps[len(gaps)/2]
	if len(gaps)%2 == 0 {
		med = (gaps[len(gaps)/2-1] + gaps[len(gaps)/2]) / 2
	}
	span := float64(presses[len(presses)-1]-presses[0]) / float64(time.Second)
	v["median_gap_ms"] = round2(med)
	v["min_gap_ms"] = round2(gaps[0])
	if span > 0 {
		v["keys_per_s"] = round2(float64(len(presses)-1) / span)
	}
	v["injection_suspected"] = len(presses) >= injMinKeys && med < injMedianGapMs
	return v
}
