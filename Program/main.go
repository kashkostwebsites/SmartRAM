package main

import (
	"bufio"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	ps "github.com/mitchellh/go-ps"
)

type ProcessRow struct {
	PID      int
	Name     string
	Safe     bool
	Inactive bool
	RAMMB    uint64
	Allowed  bool
}

func foldersExist() bool {
	_, err := os.Stat("./data")
	return !os.IsNotExist(err)
}

func ensureAllowlistExists() {
	_, err := os.Stat("./data/allowlist.txt")
	if os.IsNotExist(err) {
		fmt.Println("Allowlist not found. Creating allowlist.txt...")

		file, err := os.Create("./data/allowlist.txt")
		if err == nil {
			file.WriteString("# Add processes you NEVER want SmartRAM to target\n")
			file.WriteString("# One process name per line, e.g:\n")
			file.WriteString("# Discord.exe\n")
			file.WriteString("# Spotify.exe\n")
			file.WriteString("# obs64.exe\n")
			file.Close()
		}

		fmt.Println("Opening allowlist.txt in Notepad...")
		syscall.StartProcess("notepad.exe", []string{"notepad.exe", "./data/allowlist.txt"}, &syscall.ProcAttr{
			Files: []uintptr{0, 1, 2},
		})

		fmt.Println("Please edit the allowlist, save, and close Notepad.")
		time.Sleep(10 * time.Second)
	}
}

func loadAllowlist() map[string]bool {
	file, err := os.Open("./data/allowlist.txt")
	if err != nil {
		return map[string]bool{}
	}
	defer file.Close()

	allow := make(map[string]bool)
	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		line := scanner.Text()
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		allow[line] = true
	}

	return allow
}

func isSafeProcess(name string, pid int) bool {
	unsafeNames := []string{
		"System", "Registry", "Memory Compression",
		"csrss.exe", "winlogon.exe", "services.exe",
		"svchost.exe", "lsass.exe", "smss.exe",
		"fontdrvhost.exe", "dwm.exe", "wininit.exe",
	}

	if pid < 500 {
		return false
	}

	for _, n := range unsafeNames {
		if name == n {
			return false
		}
	}
	return true
}

func getForegroundPID() int {
	user32 := syscall.NewLazyDLL("user32.dll")
	getForegroundWindow := user32.NewProc("GetForegroundWindow")
	getWindowThreadProcessId := user32.NewProc("GetWindowThreadProcessId")

	hwnd, _, _ := getForegroundWindow.Call()
	if hwnd == 0 {
		return -1
	}

	var pid uint32
	getWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return int(pid)
}

func getRAMUsageMB(pid int) uint64 {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	openProcess := kernel32.NewProc("OpenProcess")
	getProcessMemoryInfo := kernel32.NewProc("K32GetProcessMemoryInfo")

	h, _, _ := openProcess.Call(0x410, 0, uintptr(pid))
	if h == 0 {
		return 0
	}

	type PROCESS_MEMORY_COUNTERS struct {
		cb                         uint32
		PageFaultCount             uint32
		PeakWorkingSetSize         uintptr
		WorkingSetSize             uintptr
		QuotaPeakPagedPoolUsage    uintptr
		QuotaPagedPoolUsage        uintptr
		QuotaPeakNonPagedPoolUsage uintptr
		QuotaNonPagedPoolUsage     uintptr
		PagefileUsage              uintptr
		PeakPagefileUsage          uintptr
	}

	var pmc PROCESS_MEMORY_COUNTERS
	pmc.cb = uint32(unsafe.Sizeof(pmc))

	getProcessMemoryInfo.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))

	return uint64(pmc.WorkingSetSize / 1024 / 1024)
}

func scanProcesses(allow map[string]bool) []ProcessRow {
	procs, _ := ps.Processes()
	var table []ProcessRow

	fgPID := getForegroundPID()

	for _, p := range procs {
		name := p.Executable()
		pid := p.Pid()

		table = append(table, ProcessRow{
			PID:      pid,
			Name:     name,
			Safe:     isSafeProcess(name, pid),
			Inactive: pid != fgPID,
			RAMMB:    getRAMUsageMB(pid),
			Allowed:  allow[name],
		})
	}

	return table
}

func closeProcess(pid int) {
	user32 := syscall.NewLazyDLL("user32.dll")
	enumWindows := user32.NewProc("EnumWindows")
	getWindowThreadProcessId := user32.NewProc("GetWindowThreadProcessId")
	postMessage := user32.NewProc("PostMessageW")

	type handle struct {
		pid int
	}

	h := &handle{pid: pid}

	cb := syscall.NewCallback(func(hwnd uintptr, lparam uintptr) uintptr {
		var windowPID uint32
		getWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&windowPID)))

		if int(windowPID) == h.pid {
			const WM_CLOSE = 0x0010
			postMessage.Call(hwnd, WM_CLOSE, 0, 0)
		}
		return 1
	})

	enumWindows.Call(cb, uintptr(unsafe.Pointer(h)))
}

func main() {
	if !foldersExist() {
		os.Mkdir("./data", 0775)
	}

	ensureAllowlistExists()
	allow := loadAllowlist()

	logFile, _ := os.OpenFile("./data/smartram.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	defer logFile.Close()

	for {
		table := scanProcesses(allow)

		for _, row := range table {
			if row.Safe && row.Inactive && row.RAMMB > 750 && !row.Allowed {
				fmt.Fprintf(logFile, "TARGET: %s (PID %d) — %d MB\n", row.Name, row.PID, row.RAMMB)
				closeProcess(row.PID)
			}
		}

		time.Sleep(5 * time.Second)
	}
}
