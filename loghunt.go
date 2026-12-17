package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type LogHit struct {
	Time        string `json:"time"`
	Source      string `json:"source"`
	File        string `json:"file"`
	LineNo      int    `json:"line_no"`
	Level       string `json:"level"`
	Rule        string `json:"rule"`
	Snippet     string `json:"snippet"`
	Description string `json:"description"`
}

type LogScanResult struct {
	Hits   []LogHit       `json:"hits"`
	Stats  map[string]int `json:"stats"`
	Errors []string       `json:"errors,omitempty"`
}

type logPattern struct {
	re    *regexp.Regexp
	rule  string
	level string
	desc  string
}

var logPatterns = []logPattern{
	{
		re:    regexp.MustCompile(`(?i)authorization\s*:\s*aws\s+"\s*:`),
		rule:  "aws 空引号触发头",
		level: "high",
		desc:  "匹配 CVE-2026-127507 的 aws 空用户名下溢触发形态（Authorization: aws \":...）",
	},
	{
		re:    regexp.MustCompile(`(?i)\baws\s+"\s*:`),
		rule:  "aws 空用户名凭据",
		level: "high",
		desc:  "疑似 qmhParseAuth aws 空用户名下溢触发请求；结合来源 IP 与时间线溯源",
	},
	{
		re:    regexp.MustCompile(`(?i)(qmhparseauth|qmhprocessrequestdata)`),
		rule:  "qmhParseAuth 相关记录",
		level: "med",
		desc:  "出现 XDB 认证解析函数名或相关调试/审计记录，需核对上下文",
	},
	{
		re:    regexp.MustCompile(`(?i)(/dev/tcp/|--data-binary\s+@-|/tmp/[^\s]*(pwned|oracle24|o24_)|Oracle24Shell)`),
		rule:  "后利用/OOB 行为特征",
		level: "high",
		desc:  "匹配回连 / HTTP POST 回传 / 临时落地文件等 Oracle24Shell 常见验证特征",
	},
	{
		re:    regexp.MustCompile(`(?i)(oracle[^\n]{0,40}(/bin/sh|bash\s+-c|curl\s|wget\s|nc\s|python[0-9]?\s+-c))`),
		rule:  "Oracle 进程异常子命令",
		level: "med",
		desc:  "日志中出现 oracle 账户触发 shell/下载器/解释器的可疑记录（需结合进程审计确认）",
	},
	{
		re:    regexp.MustCompile(`(?i)(not a recovery appliance servlet|digest realm="xdb"|oracle xml db)`),
		rule:  "XDB 认证交互特征",
		level: "low",
		desc:  "Oracle XML DB HTTP 认证交互上下文，可用于定位访问来源",
	},
}

var logTimeRe = regexp.MustCompile(`\b(20\d\d[-/]\d\d[-/]\d\d[ T]\d\d:\d\d(?::\d\d)?)`)
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func parseLogText(content, source string) []LogHit {
	out := []LogHit{}
	lineNo := 0
	curFile := source
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			curFile = strings.Trim(trimmed, "=")
			lineNo = 0
			continue
		}
		lineNo++
		for _, p := range logPatterns {
			if !p.re.MatchString(line) {
				continue
			}
			snippet := strings.TrimSpace(line)
			if len(snippet) > 360 {
				snippet = snippet[:360] + "…"
			}
			hit := LogHit{
				File: curFile, LineNo: lineNo, Level: p.level, Rule: p.rule,
				Description: p.desc, Snippet: snippet, Time: "-", Source: "-",
			}
			if m := logTimeRe.FindStringSubmatch(line); len(m) > 1 {
				hit.Time = m[1]
			}
			if m := ipv4Re.FindString(line); m != "" {
				hit.Source = m
			}
			out = append(out, hit)
			break
		}
	}
	return out
}

func allowedLogExt(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".log", ".txt", ".trc", ".out", ".err", ".json", ".jsonl", ".csv", ".audit", ".evt":
		return true
	}
	return false
}

func isSampleLog(path string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	return strings.Contains(p, "/samples/") || strings.HasPrefix(strings.ToLower(filepath.Base(path)), "sample-")
}

func scanLogs(dirs []string) LogScanResult {
	res := LogScanResult{Stats: map[string]int{"files": 0, "lines": 0, "hits": 0, "high": 0, "sample_files": 0, "sample_hits": 0}}
	fileLimitReached := false
	seenDirs := map[string]bool{}
	var files []string
	seenFiles := map[string]bool{}
	addFile := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if seenFiles[abs] {
			return
		}
		seenFiles[abs] = true
		files = append(files, p)
	}
	for _, d := range dirs {
		d = strings.TrimSpace(strings.Trim(d, `"'`))
		if d == "" || seenDirs[d] {
			continue
		}
		seenDirs[d] = true
		st, err := os.Stat(d)
		if err != nil {
			res.Errors = append(res.Errors, fmtErr("路径不可访问: "+d+" ("+err.Error()+")"))
			continue
		}
		if st.IsDir() {
			_ = filepath.WalkDir(d, func(path string, de fs.DirEntry, err error) error {
				if err != nil {
					res.Errors = append(res.Errors, "目录读取不完整: "+path+" ("+err.Error()+")")
					return nil
				}
				if de.IsDir() {
					name := de.Name()
					if name == ".git" || name == "node_modules" {
						return filepath.SkipDir
					}
					return nil
				}
				if allowedLogExt(path) {
					if len(files) < 256 {
						addFile(path)
					} else {
						fileLimitReached = true
					}
				}
				return nil
			})
		} else if st.Mode().IsRegular() {
			if len(files) < 256 {
				addFile(d)
			} else {
				fileLimitReached = true
			}
		}
	}
	if fileLimitReached {
		res.Errors = append(res.Errors, "结果不完整：最多扫描 256 个文件，其余文件已跳过")
	}
	if len(files) == 0 {
		if len(res.Errors) == 0 {
			res.Errors = append(res.Errors, "没有找到可扫描的日志文件（支持 .log/.txt/.trc/.out/.err/.json/.jsonl/.csv）")
		}
		return res
	}
	sort.Strings(files)
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil || st.IsDir() {
			continue
		}
		if st.Size() > 64*1024*1024 {
			res.Errors = append(res.Errors, "文件过大已跳过: "+f)
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			res.Errors = append(res.Errors, "打开失败: "+f+" ("+err.Error()+")")
			continue
		}
		res.Stats["files"]++
		sample := isSampleLog(f)
		if sample {
			res.Stats["sample_files"]++
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if res.Stats["lines"] >= 2000000 {
				res.Errors = append(res.Errors, "结果不完整：达到 200 万行扫描上限")
				break
			}
			res.Stats["lines"]++
			for _, p := range logPatterns {
				if !p.re.MatchString(line) {
					continue
				}
				if len(res.Hits) >= 1000 {
					break
				}
				hit := LogHit{
					File:        f,
					LineNo:      lineNo,
					Level:       p.level,
					Rule:        p.rule,
					Description: p.desc,
					Snippet:     strings.TrimSpace(line),
					Time:        "-",
					Source:      "-",
				}
				if len(hit.Snippet) > 360 {
					hit.Snippet = hit.Snippet[:360] + "…"
				}
				if m := logTimeRe.FindStringSubmatch(line); len(m) > 1 {
					hit.Time = m[1]
				}
				if m := ipv4Re.FindString(line); m != "" {
					hit.Source = m
				}
				res.Hits = append(res.Hits, hit)
				res.Stats["hits"]++
				if sample {
					res.Stats["sample_hits"]++
				}
				if p.level == "high" {
					res.Stats["high"]++
				}
				break // 一行只归为第一条命中的规则，避免重复计数
			}
		}
		if err := sc.Err(); err != nil {
			res.Errors = append(res.Errors, "日志读取不完整: "+f+" ("+err.Error()+")")
		}
		_ = fh.Close()
		if res.Stats["hits"] >= 1000 {
			res.Errors = append(res.Errors, "结果不完整：达到 1000 条命中上限")
			break
		}
		if res.Stats["lines"] >= 2000000 {
			break
		}
	}
	return res
}

func fmtErr(s string) string { return s }
