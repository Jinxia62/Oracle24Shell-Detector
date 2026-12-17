// Oracle24Shell 检测验证台 — 单文件 exe 入口。
// UI 资源通过 //go:embed 打包进二进制，零第三方依赖。
package main

import (
	"embed"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

//go:embed ui/*
var uiFiles embed.FS

func readUIFile(name string) ([]byte, bool) {
	data, err := uiFiles.ReadFile("ui/" + name)
	if err != nil {
		return nil, false
	}
	return data, true
}

func findEdge() string {
	cands := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		os.Getenv("LOCALAPPDATA") + `\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func pickPort(base, tries int) int {
	for i := 0; i < tries; i++ {
		p := base + i
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln.Close()
			return p
		}
	}
	return base
}

func openBrowserURL(url string) {
	edge := findEdge()
	if edge != "" {
		profile := filepath.Join(os.TempDir(), "oracle24shell_ui_profile")
		_ = exec.Command(edge,
			"--app="+url,
			"--window-size=1400,900",
			"--user-data-dir="+profile,
			"--no-first-run", "--no-default-browser-check",
			"--disable-features=Translate,msEdgeSplitScreen",
		).Start()
		return
	}
	if runtime.GOOS == "windows" {
		_ = exec.Command("cmd", "/c", "start", "", url).Start()
	} else {
		_ = exec.Command("xdg-open", url).Start()
	}
}

func main() {
	port := flag.Int("port", 0, "指定端口，0 为自动选择")
	noBrowser := flag.Bool("no-browser", false, "只起服务，不开窗口")
	flag.Parse()

	p := *port
	if p == 0 {
		p = pickPort(18766, 40)
	}

	handler := serveHandler()
	srv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", p),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", p, token)

	fmt.Println("==================================================================")
	fmt.Printf(" %s v%s\n", appName, appVer)
	fmt.Printf(" 界面地址  %s\n", url)
	fmt.Printf(" API Token %s\n", token)
	fmt.Println(" 界面仅绑定 127.0.0.1；远程回显监听仅在明确确认高风险操作后按需开启")
	fmt.Println(" 关闭此窗口即退出工具")
	fmt.Println("==================================================================")

	if *noBrowser {
		fmt.Println("（--no-browser：仅提供接口与页面，不打开窗口）")
	} else {
		openBrowserURL(url)
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "服务启动失败: %v\n", err)
			os.Exit(1)
		}
	}()

	for {
		time.Sleep(time.Hour)
	}
}
