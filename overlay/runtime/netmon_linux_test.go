//go:build linux && !android

package runtime

import (
	"encoding/binary"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestNetlinkMessageRelevantIgnoresManagedInterfaceRoutes(t *testing.T) {
	const managedIndex = 42
	ownRoute := buildNetlinkRouteMessage(unix.RTM_NEWROUTE, managedIndex)
	if netlinkMessageRelevant(ownRoute, managedIndex) {
		t.Fatal("route events on the managed overlay interface must be ignored")
	}
	if !routeMessageBelongsToInterface(ownRoute, managedIndex) {
		t.Fatal("expected route to belong to the managed interface")
	}

	foreignRoute := buildNetlinkRouteMessage(unix.RTM_DELROUTE, 7)
	if !netlinkMessageRelevant(foreignRoute, managedIndex) {
		t.Fatal("route events on other interfaces must remain relevant")
	}
	if routeMessageBelongsToInterface(foreignRoute, managedIndex) {
		t.Fatal("foreign route must not be attributed to the managed interface")
	}
}

func TestNetlinkMessageRelevantIgnoresManagedLinkAndAddr(t *testing.T) {
	const managedIndex = 26
	link := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_DELLINK}}
	var info unix.IfInfomsg
	info.Index = int32(managedIndex)
	link.Data = unsafeRaw(&info, int(unsafe.Sizeof(info)))
	if netlinkMessageRelevant(link, managedIndex) {
		t.Fatal("DELLINK for the managed interface must be ignored")
	}
	if !netlinkMessageRelevant(link, managedIndex+1) {
		t.Fatal("DELLINK for another interface must stay relevant")
	}

	addr := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWADDR}}
	addr.Data = make([]byte, 8)
	binary.NativeEndian.PutUint32(addr.Data[4:], uint32(managedIndex))
	if netlinkMessageRelevant(addr, managedIndex) {
		t.Fatal("NEWADDR for the managed interface must be ignored")
	}
}

func TestIgnoredInterfaceIndexCachesLastKnownValue(t *testing.T) {
	m := NewNetworkMonitor("xconnect-missing-iface-for-test")
	m.cachedIgnoredIndex = 99
	if got := m.ignoredInterfaceIndex(); got != 99 {
		t.Fatalf("expected cached index 99 when iface is absent, got %d", got)
	}
}

func buildNetlinkRouteMessage(msgType uint16, oif int) syscall.NetlinkMessage {
	var rt unix.RtMsg
	rtBytes := unsafeRaw(&rt, unix.SizeofRtMsg)
	attr := make([]byte, 8)
	binary.NativeEndian.PutUint16(attr[0:2], 8) // rta_len
	binary.NativeEndian.PutUint16(attr[2:4], unix.RTA_OIF)
	binary.NativeEndian.PutUint32(attr[4:8], uint32(oif))
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: msgType}}
	msg.Data = append(rtBytes, attr...)
	return msg
}

func unsafeRaw(ptr any, size int) []byte {
	switch v := ptr.(type) {
	case *unix.IfInfomsg:
		out := make([]byte, size)
		copy(out, unsafe.Slice((*byte)(unsafe.Pointer(v)), size))
		return out
	case *unix.RtMsg:
		out := make([]byte, size)
		copy(out, unsafe.Slice((*byte)(unsafe.Pointer(v)), size))
		return out
	default:
		panic("unsupported type")
	}
}
