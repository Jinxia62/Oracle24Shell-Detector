package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hand-built ELF64 fixtures contain no executable Oracle code.
func binaryFixture(version string, symbol bool, patched bool, gadgets bool) []byte {
	data := make([]byte, 0x1900)
	copy(data, []byte{'\x7f', 'E', 'L', 'F', 2, 1, 1})
	put16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(data[off:], v) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(data[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(data[off:], v) }
	put16(16, 2)
	put16(18, 62)
	put32(20, 1)
	put64(32, 64)
	put64(40, 0x400)
	put16(52, 64)
	put16(54, 56)
	put16(56, 1)
	put16(58, 64)
	put16(60, 5)
	put16(62, 1)
	put32(64, 1)
	put32(68, 5)
	put64(72, 0x800)
	put64(80, 0x1000000)
	put64(96, 0x1000)
	put64(104, 0x1000)
	names := "\x00.shstrtab\x00.strtab\x00.symtab\x00.text\x00"
	copy(data[0x600:], names)
	section := func(i int, name, typ uint32, flags, addr, off, size uint64, link uint32, ent uint64) {
		base := 0x400 + i*64
		put32(base, name)
		put32(base+4, typ)
		put64(base+8, flags)
		put64(base+16, addr)
		put64(base+24, off)
		put64(base+32, size)
		put32(base+40, link)
		put64(base+56, ent)
	}
	section(1, 1, 3, 0, 0, 0x600, uint64(len(names)), 0, 0)
	section(2, 11, 3, 0, 0, 0x680, 14, 0, 0)
	section(3, 19, 2, 0, 0, 0x700, 48, 2, 24)
	section(4, 27, 1, 6, 0x1000000, 0x800, 0x1000, 0, 0)
	copy(data[0x680:], "\x00qmhParseAuth\x00")
	if symbol {
		put32(0x718, 1)
		data[0x71c] = 0x12 // STB_GLOBAL | STT_FUNC
		put16(0x71e, 4)
		put64(0x720, 0x1000000)
		put64(0x728, 0x1000)
	}
	for i := 0x800; i < 0x1800; i++ {
		data[i] = 0x90
	}
	if patched {
		copy(data[0x810:], []byte{0x48, 0x3d, 0xff, 0xff, 0x00, 0x00, 0x0f, 0x87})
	}
	if version != "" {
		copy(data[0x1800:], "RDBMS_"+version+"\x00")
	}
	if gadgets {
		patterns := []struct {
			va    uint64
			bytes []byte
		}{
			{0x0127dfe2, []byte{0x5f, 0xc3}}, {0x0114387e, []byte{0x5e, 0xc3}},
			{0x010012b2, []byte{0x5a, 0xc3}}, {0x01281b07, []byte{0x59, 0xc3}},
			{0x011eb374, []byte{0x58, 0xc3}}, {0x08d5fbab, []byte{0x48, 0x89, 0x0f, 0xc3}},
			{0x01005137, []byte{0x0f, 0x05}}, {0x17b6c138, []byte{0x50, 0x5c, 0xc3}},
			{0x0734c92a, []byte{0x48, 0x81, 0xc4, 0x80, 0, 0, 0, 0x5d, 0xc3}},
		}
		put16(56, 10)
		for i, p := range patterns {
			o := uint64(len(data))
			data = append(data, p.bytes...)
			base := 64 + (i+1)*56
			put32(base, 1)
			put32(base+4, 5)
			put64(base+8, o)
			put64(base+16, p.va)
			put64(base+32, uint64(len(p.bytes)))
			put64(base+40, uint64(len(p.bytes)))
		}
	}
	return data
}

func checkFixture(t *testing.T, data []byte) BinaryCheckResult {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.elf")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return checkOracleBinary(path)
}

func TestBinaryEvidenceGate(t *testing.T) {
	cases := []struct {
		name, version            string
		symbol, patched, gadgets bool
		want                     string
	}{
		{"non Oracle ELF", "", false, false, false, "INCONCLUSIVE"},
		{"missing symbol", "23.26.3.0.0", false, false, true, "INCONCLUSIVE"},
		{"unknown version", "", true, false, true, "INCONCLUSIVE"},
		{"unsupported version", "99.1.0.0.0", true, false, true, "INCONCLUSIVE"},
		{"profile mismatch", "23.26.3.0.0", true, false, false, "INCONCLUSIVE"},
		{"supported complete evidence", "23.26.3.0.0", true, false, true, "VULNERABLE"},
		{"local patch evidence", "23.26.4.0.0", true, true, false, "FIXED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := checkFixture(t, binaryFixture(tc.version, tc.symbol, tc.patched, tc.gadgets))
			if res.Verdict != tc.want {
				t.Fatalf("verdict=%s, want %s: %s", res.Verdict, tc.want, res.VerdictText)
			}
			if tc.want == "INCONCLUSIVE" && strings.Contains(res.VerdictText, "利用链匹配") {
				t.Fatal("invented profile match")
			}
			if tc.want == "FIXED" && !strings.Contains(res.VerdictText, "本地二进制") {
				t.Fatal("patch evidence must be explicitly local")
			}
		})
	}
}

func TestBinaryRejectsInvalidAuthSymbol(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"zero address", func(d []byte) { binary.LittleEndian.PutUint64(d[0x720:], 0) }},
		{"unreadable address", func(d []byte) { binary.LittleEndian.PutUint64(d[0x720:], 0x70000000) }},
		{"undefined symbol", func(d []byte) { binary.LittleEndian.PutUint16(d[0x71e:], 0) }},
		{"not a function", func(d []byte) { d[0x71c] = 0x11 }},
		{"non executable", func(d []byte) { binary.LittleEndian.PutUint32(d[68:], 4) }},
		{"unknown function extent", func(d []byte) { binary.LittleEndian.PutUint64(d[0x728:], 0) }},
		{"tiny function extent", func(d []byte) { binary.LittleEndian.PutUint64(d[0x728:], 1) }},
		{"invalid symbol entry size", func(d []byte) { binary.LittleEndian.PutUint64(d[0x4f8:], 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := binaryFixture("23.26.3.0.0", true, false, true)
			tc.change(d)
			if res := checkFixture(t, d); res.Verdict != "INCONCLUSIVE" {
				t.Fatalf("invalid symbol verdict=%s", res.Verdict)
			}
		})
	}
}

func TestBinaryPartialProfileCannotClaimMatch(t *testing.T) {
	d := binaryFixture("23.26.3.0.0", true, false, true)
	d[len(d)-1] = 0x90 // Corrupt one known-address gadget, leaving the other eight intact.
	res := checkFixture(t, d)
	if res.Verdict != "INCONCLUSIVE" || res.GadgetMatch || res.MatchCount != 8 {
		t.Fatalf("partial profile treated as complete: %+v", res)
	}
}

func TestBinaryNonELFIsInconclusive(t *testing.T) {
	if res := checkFixture(t, []byte("not Oracle or ELF")); res.Verdict != "INCONCLUSIVE" {
		t.Fatalf("non ELF verdict=%s", res.Verdict)
	}
}

func TestBinarySmallBSSDoesNotUnderflow(t *testing.T) {
	d := binaryFixture("23.26.3.0.0", true, false, false)
	binary.LittleEndian.PutUint16(d[60:], 6)
	copy(d[0x621:], ".bss\x00")
	binary.LittleEndian.PutUint64(d[0x460:], 38)
	binary.LittleEndian.PutUint32(d[0x540:], 33)
	binary.LittleEndian.PutUint32(d[0x544:], 8)
	binary.LittleEndian.PutUint64(d[0x550:], 1)
	binary.LittleEndian.PutUint64(d[0x560:], 1)
	if res := checkFixture(t, d); res.BSS != 0 {
		t.Fatalf("small BSS underflow: %#x", res.BSS)
	}
}

func TestELFMalformedOffsets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"negative section index", func(d []byte) { binary.LittleEndian.PutUint64(d[40:], ^uint64(0)-63) }},
		{"overflow shstrtab", func(d []byte) {
			binary.LittleEndian.PutUint64(d[0x458:], ^uint64(0)-7)
			binary.LittleEndian.PutUint64(d[0x460:], 16)
		}},
		{"negative program index", func(d []byte) { binary.LittleEndian.PutUint64(d[32:], ^uint64(0)-55) }},
		{"overflow load extent", func(d []byte) {
			binary.LittleEndian.PutUint64(d[72:], ^uint64(0)-7)
			binary.LittleEndian.PutUint64(d[96:], 16)
		}},
		{"short section entry", func(d []byte) { binary.LittleEndian.PutUint16(d[58:], 1) }},
		{"short program entry", func(d []byte) { binary.LittleEndian.PutUint16(d[54:], 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("malformed ELF panicked: %v", p)
				}
			}()
			d := binaryFixture("", false, false, false)
			tc.change(d)
			if _, _, err := parseELF(d); err == nil {
				t.Fatal("malformed ELF accepted")
			}
		})
	}
}

func TestELFHelperBounds(t *testing.T) {
	d := make([]byte, 64)
	loads := []elfLoad{{flags: 5, off: ^uint64(0) - 7, va: 0x1000, filesz: 16}}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("offset helper panicked: %v", p)
		}
	}()
	if got := readAtVA(d, loads, 0x1000, 16); got != nil {
		t.Fatal("accepted overflowing file extent")
	}
	if _, ok := findPattern(d, loads, []byte{0}); ok {
		t.Fatal("accepted malformed segment")
	}
	loads = []elfLoad{{flags: 5, off: 0, va: ^uint64(0) - 7, filesz: 16}}
	if got := readAtVA(d, loads, ^uint64(0)-7, 16); got != nil {
		t.Fatal("accepted overflowing VA extent")
	}
	secs := []elfSection{{typ: 2, off: ^uint64(0) - 7, size: 32, link: 1, entsize: 24}, {off: 0, size: 64}}
	if got := findSymbols(d, secs, []string{"qmhParseAuth"}); len(got) != 0 {
		t.Fatal("accepted malformed symbol table")
	}
}
