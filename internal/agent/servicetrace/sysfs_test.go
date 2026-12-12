package servicetrace

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUverbsDevices(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "class/infiniband_verbs/uverbs0/dev"), "231:192\n")
	writeFile(t, filepath.Join(root, "class/infiniband_verbs/uverbs0/ibdev"), "mlx5_0\n")
	writeFile(t, filepath.Join(root, "class/infiniband_verbs/uverbs1/dev"), "231:193\n")
	writeFile(t, filepath.Join(root, "class/infiniband_verbs/uverbs1/ibdev"), "mlx5_1\n")
	// An abi_version entry is a file, not a node: it has no dev attribute.
	writeFile(t, filepath.Join(root, "class/infiniband_verbs/abi_version"), "6\n")

	devs, err := UverbsDevices(root)
	if err != nil {
		t.Fatalf("UverbsDevices: %v", err)
	}
	want := map[uint32]string{MakeDev(231, 192): "mlx5_0", MakeDev(231, 193): "mlx5_1"}
	if len(devs) != len(want) {
		t.Fatalf("got %v, want %v", devs, want)
	}
	for dev, name := range want {
		if devs[dev] != name {
			t.Errorf("dev %#x = %q, want %q", dev, devs[dev], name)
		}
	}
	if MakeDev(231, 192) != 0xe7000c0 {
		t.Errorf("MakeDev(231,192) = %#x, want 0xe7000c0", MakeDev(231, 192))
	}
}

func TestUverbsDevicesMissingClass(t *testing.T) {
	if _, err := UverbsDevices(t.TempDir()); err == nil {
		t.Fatal("expected an error without the infiniband_verbs class")
	}
}

func TestPortGID(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/3"), "0000:0000:0000:0000:0000:ffff:c0a8:0116\n")
	gid, err := PortGID(root, "mlx5_0", 1, 3)
	if err != nil {
		t.Fatalf("PortGID: %v", err)
	}
	want := [16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 168, 14: 1, 15: 22}
	if gid != want {
		t.Fatalf("PortGID = %x, want %x", gid, want)
	}
	if _, err := PortGID(root, "mlx5_0", 1, 4); err == nil {
		t.Fatal("expected an error for a missing GID index")
	}
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/5"), "not-a-gid\n")
	if _, err := PortGID(root, "mlx5_0", 1, 5); err == nil {
		t.Fatal("expected a parse error")
	}
}

// TestLocalGIDs verifies that the GIDs of every device, port and index are
// collected, and that empty slots and unparseable entries are not.
func TestLocalGIDs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/0"), "fe80:0000:0000:0000:0202:c9ff:fe00:0001\n")
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/3"), "0000:0000:0000:0000:0000:ffff:0a00:0001\n")
	// The RoCE v1 and v2 entries of one address hold the same GID.
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/2"), "0000:0000:0000:0000:0000:ffff:0a00:0001\n")
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/4"), "0000:0000:0000:0000:0000:0000:0000:0000\n")
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids/5"), "not a gid\n")
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_0/ports/2/gids/0"), "0000:0000:0000:0000:0000:ffff:0a00:0101\n")
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_1/ports/1/gids/3"), "0000:0000:0000:0000:0000:ffff:0a00:0201\n")
	// A device without a ports directory is skipped.
	writeFile(t, filepath.Join(root, "class/infiniband/mlx5_2/node_type"), "1: CA\n")

	gids, err := LocalGIDs(root)
	if err != nil {
		t.Fatalf("LocalGIDs: %v", err)
	}
	want := map[[16]byte]struct{}{
		{0: 0xfe, 1: 0x80, 8: 0x02, 9: 0x02, 10: 0xc9, 11: 0xff, 12: 0xfe, 15: 0x01}: {},
		{10: 0xff, 11: 0xff, 12: 10, 15: 1}:                                          {},
		{10: 0xff, 11: 0xff, 12: 10, 14: 1, 15: 1}:                                   {},
		{10: 0xff, 11: 0xff, 12: 10, 14: 2, 15: 1}:                                   {},
	}
	if len(gids) != len(want) {
		t.Fatalf("got %d GIDs, want %d: %v", len(gids), len(want), gids)
	}
	for gid := range want {
		if _, ok := gids[gid]; !ok {
			t.Errorf("missing GID %x", gid)
		}
	}
}

func TestLocalGIDsMissingClass(t *testing.T) {
	if _, err := LocalGIDs(t.TempDir()); err == nil {
		t.Fatal("expected an error without the infiniband class")
	}
}

func TestLocalGIDsPartialScan(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "class/infiniband/mlx5_0/ports/1/gids")
	// Reading slot 0 as a file fails. Slot 1 must still be available at startup.
	if err := os.MkdirAll(filepath.Join(dir, "0"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "1"), "fe80::1\n")
	gids, err := LocalGIDs(root)
	if err == nil {
		t.Fatal("expected an error for an incomplete scan")
	}
	if _, ok := gids[[16]byte{0xfe, 0x80, 15: 1}]; !ok {
		t.Fatal("missing readable GID after a read error")
	}
}
