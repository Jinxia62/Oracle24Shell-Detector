package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var gadgetPatterns = map[string][]byte{
	"pop_rdi":         {0x5f, 0xc3},
	"pop_rsi":         {0x5e, 0xc3},
	"pop_rdx":         {0x5a, 0xc3},
	"pop_rcx":         {0x59, 0xc3},
	"pop_rax":         {0x58, 0xc3},
	"mov_ptr_rdi_rcx": {0x48, 0x89, 0x0f, 0xc3},
	"syscall":         {0x0f, 0x05},
	"pivot":           {0x50, 0x5c, 0xc3},
	"stack_skip":      {0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00, 0x5d, 0xc3},
}

var builtinGadgets23263 = map[string]uint64{
	"pop_rdi":         0x0127dfe2,
	"pop_rsi":         0x0114387e,
	"pop_rdx":         0x010012b2,
	"pop_rcx":         0x01281b07,
	"pop_rax":         0x011eb374,
	"mov_ptr_rdi_rcx": 0x08d5fbab,
	"syscall":         0x01005137,
	"pivot":           0x17b6c138,
	"stack_skip":      0x0734c92a,
}

var patchSignature = []byte{0x48, 0x3d, 0xff, 0xff, 0x00, 0x00, 0x0f, 0x87}

type BinaryCheckResult struct {
	Path        string            `json:"path"`
	Source      string            `json:"source"`
	Exists      bool              `json:"exists"`
	Size        int64             `json:"size,omitempty"`
	SHA256      string            `json:"sha256,omitempty"`
	ELF         bool              `json:"elf"`
	Version     string            `json:"version,omitempty"`
	Patched     bool              `json:"patched"`
	Symbols     map[string]uint64 `json:"symbols,omitempty"`
	Gadgets     map[string]uint64 `json:"gadgets,omitempty"`
	BSS         uint64            `json:"bss,omitempty"`
	GadgetMatch bool              `json:"gadget_match"`
	MatchCount  int               `json:"match_count"`
	MatchTotal  int               `json:"match_total"`
	Verdict     string            `json:"verdict"`
	VerdictText string            `json:"verdict_text"`
	Notes       []string          `json:"notes"`
	Error       string            `json:"error,omitempty"`
}

type elfSection struct {
	name    string
	typ     uint32
	flags   uint64
	addr    uint64
	off     uint64
	size    uint64
	link    uint32
	entsize uint64
}

type elfLoad struct {
	flags  uint32
	off    uint64
	va     uint64
	filesz uint64
	memsz  uint64
}

func runDockerCat(container, path string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var args []string
	var name string
	if runtime.GOOS == "windows" {
		name = "wsl"
		args = []string{"-e", "docker", "exec", container, "cat", path}
	} else {
		name = "docker"
		args = []string{"exec", container, "cat", path}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	var errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return out.Bytes(), nil
}

func loadBinaryInput(input string) (data []byte, source string, err error) {
	path := strings.TrimSpace(strings.Trim(input, `"'`))
	if path == "" {
		return nil, "", fmt.Errorf("路径为空")
	}
	if strings.HasPrefix(path, "docker:") {
		rest := strings.TrimPrefix(path, "docker:")
		pos := strings.Index(rest, ":")
		if pos <= 0 || pos == len(rest)-1 {
			return nil, "", fmt.Errorf("docker 路径格式应为 docker:<容器名>:<容器内绝对路径>")
		}
		container := rest[:pos]
		filePath := rest[pos+1:]
		data, err = runDockerCat(container, filePath, 90*time.Second)
		if err != nil {
			return nil, "", fmt.Errorf("读取容器内二进制失败: %v", err)
		}
		return data, "docker:" + container, nil
	}
	if runtime.GOOS == "windows" && strings.HasPrefix(path, "/") {
		// 允许本机 WSL 路径（可选）：wsl -e cat <path>
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "wsl", "-e", "cat", path)
		var out bytes.Buffer
		var errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb
		if e := cmd.Run(); e == nil && out.Len() > 0 {
			return out.Bytes(), "wsl", nil
		}
	}
	data, err = os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return data, "local", nil
}

// Validate unsigned ranges before addition, int conversion or slicing.
func binaryRange(data []byte, off, size uint64) bool {
	n := uint64(len(data))
	return off <= n && size <= n-off
}

func parseELF(data []byte) (secs []elfSection, loads []elfLoad, err error) {
	if len(data) < 64 || string(data[:4]) != "\x7fELF" {
		return nil, nil, fmt.Errorf("不是 ELF 文件")
	}
	if data[4] != 2 || data[5] != 1 {
		return nil, nil, fmt.Errorf("需要 64 位小端 ELF")
	}
	ePhoff := binary.LittleEndian.Uint64(data[0x20:])
	eShoff := binary.LittleEndian.Uint64(data[0x28:])
	ePhentsize := uint64(binary.LittleEndian.Uint16(data[0x36:]))
	ePhnum := uint64(binary.LittleEndian.Uint16(data[0x38:]))
	eShentsize := uint64(binary.LittleEndian.Uint16(data[0x3a:]))
	eShnum := uint64(binary.LittleEndian.Uint16(data[0x3c:]))
	eShstrndx := uint64(binary.LittleEndian.Uint16(data[0x3e:]))
	if eShnum == 0 || eShentsize < 64 || eShstrndx >= eShnum || !binaryRange(data, eShoff, eShnum*eShentsize) {
		return nil, nil, fmt.Errorf("ELF section 表越界或格式不支持")
	}
	for i := uint64(0); i < eShnum; i++ {
		o := eShoff + i*eShentsize
		sh := elfSection{
			typ: binary.LittleEndian.Uint32(data[o+4:]), flags: binary.LittleEndian.Uint64(data[o+8:]),
			addr: binary.LittleEndian.Uint64(data[o+16:]), off: binary.LittleEndian.Uint64(data[o+24:]),
			size: binary.LittleEndian.Uint64(data[o+32:]), link: binary.LittleEndian.Uint32(data[o+40:]),
			entsize: binary.LittleEndian.Uint64(data[o+56:]),
		}
		if sh.size > ^uint64(0)-sh.addr || (sh.typ != 8 && !binaryRange(data, sh.off, sh.size)) {
			return nil, nil, fmt.Errorf("ELF section %d 越界", i)
		}
		// Preserve section indices: symbol sh_link/st_shndx refer to this table.
		secs = append(secs, sh)
	}
	shstr := secs[eShstrndx]
	if shstr.typ != 3 || !binaryRange(data, shstr.off, shstr.size) {
		return nil, nil, fmt.Errorf("ELF shstrtab 越界或类型异常")
	}
	strtab := data[shstr.off : shstr.off+shstr.size]
	for i := range secs {
		o := eShoff + uint64(i)*eShentsize
		nameOff := uint64(binary.LittleEndian.Uint32(data[o:]))
		if nameOff < uint64(len(strtab)) {
			end := bytes.IndexByte(strtab[nameOff:], 0)
			if end < 0 {
				return nil, nil, fmt.Errorf("ELF section 名称未终止")
			}
			secs[i].name = string(strtab[nameOff : nameOff+uint64(end)])
		}
	}
	if ePhnum > 0 {
		if ePhentsize < 56 || !binaryRange(data, ePhoff, ePhnum*ePhentsize) {
			return nil, nil, fmt.Errorf("ELF program 表越界")
		}
		for i := uint64(0); i < ePhnum; i++ {
			o := ePhoff + i*ePhentsize
			if binary.LittleEndian.Uint32(data[o:]) != 1 {
				continue
			}
			l := elfLoad{
				flags: binary.LittleEndian.Uint32(data[o+4:]), off: binary.LittleEndian.Uint64(data[o+8:]),
				va: binary.LittleEndian.Uint64(data[o+16:]), filesz: binary.LittleEndian.Uint64(data[o+32:]),
				memsz: binary.LittleEndian.Uint64(data[o+40:]),
			}
			if !binaryRange(data, l.off, l.filesz) || l.filesz > l.memsz || l.memsz > ^uint64(0)-l.va {
				return nil, nil, fmt.Errorf("ELF PT_LOAD %d 越界", i)
			}
			loads = append(loads, l)
		}
	}
	return secs, loads, nil
}

// Visit only complete symbol entries in a validated table and string table.
func visitSymbols(data []byte, secs []elfSection, visit func(string, []byte)) {
	for _, sym := range secs {
		if sym.typ != 2 || uint64(sym.link) >= uint64(len(secs)) || !binaryRange(data, sym.off, sym.size) {
			continue
		}
		strSec := secs[sym.link]
		if strSec.typ != 3 || !binaryRange(data, strSec.off, strSec.size) {
			continue
		}
		strBlob := data[strSec.off : strSec.off+strSec.size]
		ent := sym.entsize
		if ent < 24 || sym.size%ent != 0 {
			continue
		}
		for i := uint64(0); i < sym.size/ent; i++ {
			o := sym.off + i*ent
			entry := data[o : o+24]
			nameOff := uint64(binary.LittleEndian.Uint32(entry))
			if nameOff == 0 || nameOff >= uint64(len(strBlob)) {
				continue
			}
			end := bytes.IndexByte(strBlob[nameOff:], 0)
			if end < 0 {
				continue
			}
			visit(string(strBlob[nameOff:nameOff+uint64(end)]), entry)
		}
	}
}

func findSymbols(data []byte, secs []elfSection, names []string) map[string]uint64 {
	out := map[string]uint64{}
	want := map[string]bool{}
	for _, name := range names {
		want[name] = true
	}
	visitSymbols(data, secs, func(name string, entry []byte) {
		section := uint64(binary.LittleEndian.Uint16(entry[6:]))
		value := binary.LittleEndian.Uint64(entry[8:])
		if want[name] && section > 0 && section < uint64(len(secs)) && value != 0 {
			out[name] = value
		}
	})
	return out
}

func readFunctionSymbol(data []byte, secs []elfSection, loads []elfLoad, name string, addr uint64) []byte {
	var code []byte
	visitSymbols(data, secs, func(symbol string, entry []byte) {
		section := uint64(binary.LittleEndian.Uint16(entry[6:]))
		if symbol != name || entry[4]&0xf != 2 || addr == 0 || binary.LittleEndian.Uint64(entry[8:]) != addr || section == 0 || section >= uint64(len(secs)) {
			return
		}
		size := binary.LittleEndian.Uint64(entry[16:])
		sh := secs[section]
		if size < uint64(len(patchSignature)) || sh.flags&4 == 0 || addr < sh.addr || addr-sh.addr > sh.size || size > sh.size-(addr-sh.addr) {
			return
		}
		code = readAtVA(data, loads, addr, size)
	})
	return code
}

func findPattern(data []byte, loads []elfLoad, pat []byte) (uint64, bool) {
	if len(pat) == 0 {
		return 0, false
	}
	for _, l := range loads {
		if l.flags&5 != 5 || !binaryRange(data, l.off, l.filesz) || l.filesz > ^uint64(0)-l.va {
			continue
		}
		seg := data[l.off : l.off+l.filesz]
		if i := bytes.Index(seg, pat); i >= 0 {
			return l.va + uint64(i), true
		}
	}
	return 0, false
}

func readAtVA(data []byte, loads []elfLoad, va, size uint64) []byte {
	if size == 0 || size > ^uint64(0)-va {
		return nil
	}
	for _, l := range loads {
		if l.flags&5 != 5 || !binaryRange(data, l.off, l.filesz) || l.filesz > ^uint64(0)-l.va || va < l.va {
			continue
		}
		delta := va - l.va
		if delta <= l.filesz && size <= l.filesz-delta {
			off := l.off + delta
			return data[off : off+size]
		}
	}
	return nil
}

var rdbmsVersionRe = regexp.MustCompile(`RDBMS_(\d+(?:\.\d+){4})`)

func checkOracleBinary(inputPath string) BinaryCheckResult {
	res := BinaryCheckResult{Path: strings.TrimSpace(inputPath), Notes: []string{}}
	start := time.Now()
	data, source, err := loadBinaryInput(inputPath)
	if err != nil {
		res.Error = err.Error()
		res.Verdict = "ERROR"
		res.VerdictText = "读取或解析失败"
		res.Notes = append(res.Notes, err.Error())
		return res
	}
	res.Source = source
	res.Exists = true
	res.Size = int64(len(data))
	sum := sha256.Sum256(data)
	res.SHA256 = hex.EncodeToString(sum[:])

	secs, loads, err := parseELF(data)
	if err != nil {
		res.Error = err.Error()
		res.Verdict = "INCONCLUSIVE"
		res.VerdictText = "无法判定：不是可分析的 ELF64 二进制"
		res.Notes = append(res.Notes, err.Error())
		return res
	}
	res.ELF = true

	for off := 0; off < len(data); {
		rel := bytes.Index(data[off:], []byte("RDBMS_"))
		if rel < 0 {
			break
		}
		idx := off + rel
		end := idx + 64
		if end > len(data) {
			end = len(data)
		}
		chunk := data[idx:end]
		if n := bytes.IndexByte(chunk, 0); n >= 0 {
			chunk = chunk[:n]
		}
		if m := rdbmsVersionRe.FindSubmatch(chunk); m != nil {
			res.Version = string(m[1])
			break
		}
		off = idx + 6
	}

	syms := findSymbols(data, secs, []string{"qmhParseAuth", "qmh_error", "qmhProcessRequestData", "qmemNextBuf"})
	res.Symbols = syms
	funcData := readFunctionSymbol(data, secs, loads, "qmhParseAuth", syms["qmhParseAuth"])
	if funcData == nil {
		res.Notes = append(res.Notes, "未取得有效、已定义且完整可读的 qmhParseAuth 函数；可能被 strip、符号无效或不是 Oracle XDB 二进制")
	} else {
		res.Patched = bytes.Contains(funcData, patchSignature)
	}

	res.Gadgets = map[string]uint64{}
	for name, pat := range gadgetPatterns {
		expected, known := builtinGadgets23263[name]
		if known && bytes.Equal(readAtVA(data, loads, expected, uint64(len(pat))), pat) {
			res.Gadgets[name] = expected
			res.MatchCount++
		} else if addr, ok := findPattern(data, loads, pat); ok {
			res.Gadgets[name] = addr
		} else {
			res.Notes = append(res.Notes, "未找到 gadget: "+name)
		}
	}
	res.MatchTotal = len(builtinGadgets23263)
	res.GadgetMatch = res.MatchTotal > 0 && res.MatchCount == res.MatchTotal
	for _, s := range secs {
		if s.name == ".bss" {
			if s.size >= 0x1000 && s.size <= ^uint64(0)-s.addr {
				res.BSS = (s.addr + s.size - 0x1000) & ^uint64(0xff)
			}
			break
		}
	}
	// Existing profile is only for a non-PIE Linux x86-64 23.26.3 build.
	architectureOK := binary.LittleEndian.Uint16(data[16:]) == 2 && binary.LittleEndian.Uint16(data[18:]) == 62
	knownVersion := res.Version != "" && assessVersion(res.Version).Status != "UNKNOWN"
	profileOK := architectureOK && res.Version == "23.26.3.0.0" && res.GadgetMatch
	res.Verdict = "INCONCLUSIVE"
	res.VerdictText = "无法判定：本地二进制证据不足或构建不受支持"
	switch {
	case !architectureOK:
		res.Notes = append(res.Notes, "二进制不是当前支持的 x86-64 非 PIE 构建")
	case !knownVersion:
		res.Notes = append(res.Notes, "缺少已支持的 Oracle RDBMS 版本证据")
	case funcData == nil:
		// A missing/unreadable function is not evidence of an absent fix.
	case res.Patched:
		res.Verdict = "FIXED"
		res.VerdictText = "本地二进制包含修复特征（qmhParseAuth 边界检查）"
		res.Notes = append(res.Notes, fmt.Sprintf("在本地二进制 qmhParseAuth (%#x) 中发现 cmp rax,0xffff; ja；不代表远端运行实例已修复", syms["qmhParseAuth"]))
	case profileOK:
		res.Verdict = "VULNERABLE"
		res.VerdictText = "本地二进制未发现修复特征，23.26.3 已知 gadget profile 地址全部匹配"
		res.Notes = append(res.Notes, "判断仅基于本地二进制的版本、完整目标函数与已知 profile，不代表远端入口可达或利用成功")
	default:
		res.Notes = append(res.Notes, "未发现修复特征，但版本或 gadget 地址不满足现有 profile；不能据此判断为未修复构建")
	}
	if res.Version == "" {
		res.Version = "未知"
	}
	if res.GadgetMatch {
		res.Notes = append(res.Notes, fmt.Sprintf("%d/%d 个 gadget 在 23.26.3 已知地址处匹配；该项不单独证明构建或修复状态", res.MatchCount, res.MatchTotal))
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf("已知 gadget 地址匹配 %d/%d", res.MatchCount, res.MatchTotal))
	}
	res.Notes = append(res.Notes, fmt.Sprintf("耗时 %s", time.Since(start).Round(time.Millisecond)))
	return res
}
