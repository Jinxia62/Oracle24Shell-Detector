package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const consentNoticeVersion = "2026-12-v3"

// consentNoticeDigestText 是用户须知核心条款的规范化摘要文本，用于确认记录的完整性校验。
const consentNoticeDigestText = "Oracle24Shell检测验证台用户须知|仅限合法授权资产与隔离靶场|安全探测不触发漏洞|高风险验证每次独立确认目标与风险|须知记录不替代目标授权|RCE与命令执行可能中断目标服务|远程回显监听按需启用并接收目标回传|禁止未授权测试与持久化C2控制|报告仅存本地"

type ConsentRecord struct {
	NoticeVersion  string `json:"notice_version"`
	Acknowledged   bool   `json:"acknowledged"`
	AcknowledgedAt string `json:"acknowledged_at"`
	Signature      string `json:"signature"`
}

var consentStore = struct {
	sync.Mutex
	rec  *ConsentRecord
	path string
}{}

func consentFilePath() string {
	return filepath.Join(baseDir, "consent.json")
}

func consentSignature(version, acknowledgedAt string) string {
	sum := sha256.Sum256([]byte(version + "|" + acknowledgedAt + "|" + consentNoticeDigestText))
	return hex.EncodeToString(sum[:])
}

// consentInit 在服务启动时读取本机 consent.json；确认记录有效则后续使用无需重复确认。
func consentInit() {
	consentStore.Lock()
	defer consentStore.Unlock()
	consentStore.path = consentFilePath()
	consentStore.rec = nil
	b, err := os.ReadFile(consentStore.path)
	if err != nil {
		return
	}
	var rec ConsentRecord
	if json.Unmarshal(b, &rec) != nil {
		return
	}
	if rec.NoticeVersion != consentNoticeVersion || !rec.Acknowledged || rec.AcknowledgedAt == "" {
		return
	}
	if rec.Signature != consentSignature(rec.NoticeVersion, rec.AcknowledgedAt) {
		return
	}
	consentStore.rec = &rec
}

func consentSigned() bool {
	consentStore.Lock()
	defer consentStore.Unlock()
	return consentStore.rec != nil
}

func consentSnapshot() map[string]interface{} {
	consentStore.Lock()
	defer consentStore.Unlock()
	out := map[string]interface{}{
		"signed":         consentStore.rec != nil,
		"notice_version": consentNoticeVersion,
		"notice_title":   "Oracle24Shell 检测验证台 用户须知",
	}
	if consentStore.rec != nil {
		out["record"] = consentStore.rec
		out["acknowledged"] = true
		out["acknowledged_at"] = consentStore.rec.AcknowledgedAt
	}
	return out
}

func ackConsent() (ConsentRecord, error) {
	consentStore.Lock()
	defer consentStore.Unlock()
	if consentStore.rec != nil {
		return *consentStore.rec, nil
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	rec := ConsentRecord{
		NoticeVersion:  consentNoticeVersion,
		Acknowledged:   true,
		AcknowledgedAt: now,
		Signature:      consentSignature(consentNoticeVersion, now),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ConsentRecord{}, fmt.Errorf("序列化确认记录失败: %v", err)
	}
	if consentStore.path == "" {
		consentStore.path = consentFilePath()
	}
	if err := os.WriteFile(consentStore.path, data, 0644); err != nil {
		return ConsentRecord{}, fmt.Errorf("保存确认记录失败: %v", err)
	}
	consentStore.rec = &rec
	return rec, nil
}

func handleConsent(w http.ResponseWriter, r *http.Request) {
	if !authOK(r) {
		jsonResponse(w, 403, map[string]interface{}{"ok": false, "error": "token invalid"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		jsonResponse(w, 200, map[string]interface{}{"ok": true, "consent": consentSnapshot()})
	case http.MethodPost:
		var req struct {
			Agree         bool   `json:"agree"`
			NoticeVersion string `json:"notice_version"`
		}
		if err := decodeBody(r, &req); err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "请求解析失败"})
			return
		}
		if !req.Agree {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "请点击「我已阅读完毕，知晓全部行为」后再继续"})
			return
		}
		if strings.TrimSpace(req.NoticeVersion) != "" && strings.TrimSpace(req.NoticeVersion) != consentNoticeVersion {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": "用户须知版本已更新，请刷新页面后重新确认"})
			return
		}
		rec, err := ackConsent()
		if err != nil {
			jsonResponse(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		jsonResponse(w, 200, map[string]interface{}{
			"ok": true, "consent": consentSnapshot(), "record": rec,
			"message": "须知阅读已记录，不替代目标授权；每次高风险验证仍须单独确认",
		})
	default:
		jsonResponse(w, 405, map[string]interface{}{"ok": false, "error": "method not allowed"})
	}
}
