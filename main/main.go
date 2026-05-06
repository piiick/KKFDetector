package main

import (
	"bufio"
	"flag"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ================== 参数 ==================

var (
	urlFlag  = flag.String("u", "", "单个URL")
	fileFlag = flag.String("t", "", "批量URL文件")
	outFlag  = flag.String("o", "result.txt", "输出文件路径")
)

// ================== 漏洞结构（范围） ==================

type Vuln struct {
	Name  string
	Start string
	End   string
}

// 漏洞库
var vulnDB = []Vuln{
	{
		Name:  "任意文件上传漏洞",
		Start: "4.2.0",
		End:   "4.4.0-beta",
	},
	{
		Name:  "CVE-2025-4538",
		Start: "4.4.0",
		End:   "4.4.0",
	},
}

// ================== HTTP ==================

func httpGet(url string) (string, error) {
	client := &http.Client{Timeout: 6 * time.Second}

	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := ioutil.ReadAll(resp.Body)
	return string(body), nil
}

// ================== 指纹识别 ==================

func isKKFileView(baseURL string) bool {

	body, err := httpGet(baseURL)
	if err == nil {
		if strings.Contains(strings.ToLower(body), "kkfileview") {
			return true
		}
	}

	paths := []string{"/record", "/kkfileview/record"}

	for _, p := range paths {
		url := strings.TrimRight(baseURL, "/") + p
		body, err := httpGet(url)
		if err != nil {
			continue
		}
		if strings.Contains(body, "版本") {
			return true
		}
	}

	return false
}

// ================== 版本提取 ==================

func extractVersion(baseURL string) string {

	paths := []string{"/record", "/kkfileview/record"}

	re := regexp.MustCompile(`v\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+)?`)

	for _, p := range paths {
		url := strings.TrimRight(baseURL, "/") + p

		body, err := httpGet(url)
		if err != nil {
			continue
		}

		match := re.FindString(body)
		if match != "" {
			return strings.TrimPrefix(match, "v")
		}
	}

	return "unknown"
}

// ================== 版本比较 ==================

func normalizeVersion(v string) (string, string) {
	if strings.Contains(v, "-") {
		parts := strings.Split(v, "-")
		return parts[0], parts[1]
	}
	return v, ""
}

func compareVersion(v1, v2 string) int {
	p1 := strings.Split(v1, ".")
	p2 := strings.Split(v2, ".")

	for i := 0; i < 3; i++ {
		n1, _ := strconv.Atoi(p1[i])
		n2, _ := strconv.Atoi(p2[i])

		if n1 > n2 {
			return 1
		}
		if n1 < n2 {
			return -1
		}
	}
	return 0
}

func compareFullVersion(v1, v2 string) int {

	base1, suffix1 := normalizeVersion(v1)
	base2, suffix2 := normalizeVersion(v2)

	cmp := compareVersion(base1, base2)
	if cmp != 0 {
		return cmp
	}

	// 正式版 > beta/snapshot
	if suffix1 == "" && suffix2 != "" {
		return 1
	}
	if suffix1 != "" && suffix2 == "" {
		return -1
	}

	return 0
}

// ================== 范围判断 ==================

func inRange(version, start, end string) bool {

	if compareFullVersion(version, start) < 0 {
		return false
	}
	if compareFullVersion(version, end) > 0 {
		return false
	}
	return true
}

// ================== 漏洞匹配 ==================

func checkVuln(version string) []string {

	var results []string

	for _, v := range vulnDB {
		if inRange(version, v.Start, v.End) {
			results = append(results, v.Name)
		}
	}

	return results
}

// ================== 核心检测 ==================

func detect(url string) string {

	if !strings.HasPrefix(url, "http") {
		url = "http://" + url
	}

	if !isKKFileView(url) {
		return fmt.Sprintf("%s -> 未识别\n", url)
	}

	version := extractVersion(url)

	result := fmt.Sprintf("%s -> kkFileView [%s]\n", url, version)

	// beta提示
	if strings.Contains(strings.ToLower(version), "beta") ||
		strings.Contains(strings.ToLower(version), "snapshot") {
		result += "  [!] 警告：测试版本，可能存在未修复漏洞\n"
	}

	vulns := checkVuln(version)

	if len(vulns) > 0 {
		result += "  可能存在的漏洞(需手动验证)：\n"
		for _, v := range vulns {
			result += "    - " + v + "\n"
		}
	}

	return result
}

// ================== 批量 ==================

func loadTargets(file string) []string {
	var targets []string

	f, err := os.Open(file)
	if err != nil {
		fmt.Println("文件打开失败:", err)
		return targets
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			targets = append(targets, line)
		}
	}

	return targets
}

// ================== 主函数 ==================

func main() {
	flag.Parse()

	var targets []string

	if *urlFlag != "" {
		targets = append(targets, *urlFlag)
	}

	if *fileFlag != "" {
		targets = append(targets, loadTargets(*fileFlag)...)
	}

	if len(targets) == 0 {
		fmt.Println("用法:")
		fmt.Println("  -u http://target.com")
		fmt.Println("  -t urls.txt")
		return
	}

	outFile, err := os.Create(*outFlag)
	if err != nil {
		fmt.Println("输出文件创建失败:", err)
		return
	}
	defer outFile.Close()

	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, target := range targets {
		wg.Add(1)

		go func(t string) {
			defer wg.Done()

			res := detect(t)

			mu.Lock()
			fmt.Print(res)
			outFile.WriteString(res)
			mu.Unlock()
		}(target)
	}

	wg.Wait()

	fmt.Println("\n扫描完成，结果已保存到:", *outFlag)
}
