package render

import (
	"strings"
	"testing"

	"github.com/HongyuHe/twinet/internal/model"
)

// switchVLANFixture returns a switch with one platform-owned access port, one
// student-owned access port and one student-owned trunk.
func switchVLANFixture() (*model.Topology, *model.Device) {
	sw := &model.Device{ID: "as9/DCS_S2", Name: "DCS_S2", Kind: model.KindSwitch, ASN: 9, VLANs: []int{10, 20}}
	link := &model.Link{}
	sw.Ifaces = []*model.Iface{
		{Device: sw, Name: "port_staff", Role: model.RoleL2Access, VLAN: 10, Owner: model.OwnerPlatform, Link: link},
		{Device: sw, Name: "port_student", Role: model.RoleL2Access, VLAN: 20, Owner: model.OwnerStudent, Link: link},
		{Device: sw, Name: "trunk_student", Role: model.RoleL2Trunk, Trunk: true, Owner: model.OwnerStudent, Link: link},
	}
	top := &model.Topology{
		Devices: map[string]*model.Device{sw.ID: sw},
		ASes:    map[int]*model.AS{9: {ASN: 9, Role: model.RoleStudent, Devices: []*model.Device{sw}}},
	}
	return top, sw
}

func renderSwitch(t *testing.T, top *model.Topology, sw *model.Device, mode Mode) string {
	t.Helper()
	commands, err := New(top, mode).Commands(sw)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range commands {
		b.WriteString(strings.Join(c.Args, " "))
		b.WriteByte('\n')
	}
	return b.String()
}

func TestPlatformModeTagsOnlyPlatformOwnedSwitchPorts(t *testing.T) {
	top, sw := switchVLANFixture()
	body := renderSwitch(t, top, sw, ModePlatform)
	if !strings.Contains(body, "ovs-vsctl set port port_staff tag=10") {
		t.Fatalf("platform-owned port is not tagged in platform mode:\n%s", body)
	}
	for _, leaked := range []string{"port_student tag=", "trunk_student vlan_mode="} {
		if strings.Contains(body, leaked) {
			t.Fatalf("platform mode configures student-owned port (%s):\n%s", leaked, body)
		}
	}
}

func TestSolveModeTagsEverySwitchPort(t *testing.T) {
	top, sw := switchVLANFixture()
	body := renderSwitch(t, top, sw, ModeSolve)
	for _, want := range []string{
		"ovs-vsctl set port port_staff tag=10",
		"ovs-vsctl set port port_student tag=20",
		"ovs-vsctl set port trunk_student vlan_mode=trunk trunks=10,20",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("solve mode is missing %q:\n%s", want, body)
		}
	}
}
