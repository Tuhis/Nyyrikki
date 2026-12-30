package awsexec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sandboxCommand is the subcommand under which the executor re-executes
// itself: the child that confines itself and becomes the CLI (docs/11 D13).
const sandboxCommand = "aws-sandbox"

// statusFD is where the child says how far it got: confined once it is, and
// then or instead why the CLI wasn't started. It closes when the CLI starts.
const (
	statusFD = 3
	confined = "confined\n"
)

// maxOpenFiles is how many files a process of a run can have open.
const maxOpenFiles = 1024

type sandboxSpec struct {
	Program string `json:"program"`
	// Dir is the run's own directory, the only one it can write to.
	Dir string `json:"dir"`
	// CLI is the directory the CLI is in.
	CLI string `json:"cli"`
	// Libraries are more directories to read and execute from, for tests
	// on systems that don't have them in the usual places.
	Libraries []string `json:"libraries,omitempty"`
	// MaxABI stops at an older Landlock version, for tests. Below zero is
	// a kernel without Landlock.
	MaxABI int `json:"max_abi,omitempty"`
}

// SandboxMain is the child: it reads its spec from its first argument,
// confines itself and executes the CLI with the others. They aren't in the
// spec, because Linux limits each argument to 128 KiB. It returns only if
// that failed.
func SandboxMain(args []string) int {
	status := os.NewFile(statusFD, "status")
	if status == nil {
		return 1
	}
	if err := sandbox(args, status); err != nil {
		fmt.Fprint(status, err) //nolint:errcheck // without the marker it's a failure too
	}
	return 1
}

func sandbox(args []string, status io.Writer) error {
	unix.CloseOnExec(statusFD)
	if len(args) == 0 {
		return errors.New("no spec")
	}
	var s sandboxSpec
	if err := json.Unmarshal([]byte(args[0]), &s); err != nil {
		return errors.New("bad spec")
	}
	// A core dump would have the session in it. 1 is too small for a file,
	// and is the only limit that also stops the kernel from piping the dump
	// to a program on the node: it ignores 0 there (fs/coredump.c in Linux).
	// Nothing stops a node that sends dumps to a socket (Linux 6.16). A
	// container that starts with 0 keeps it: only a privileged user can
	// raise it.
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil {
		return fmt.Errorf("rlimit: %w", err)
	}
	core.Max = min(core.Max, 1)
	core.Cur = core.Max
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &core); err != nil {
		return fmt.Errorf("rlimit: %w", err)
	}
	// Container runtimes may allow a billion open files. The programs the
	// CLI starts first close every possible one, which takes minutes then.
	var files unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &files); err != nil {
		return fmt.Errorf("rlimit: %w", err)
	}
	files.Max = min(files.Max, maxOpenFiles)
	files.Cur = files.Max
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &files); err != nil {
		return fmt.Errorf("rlimit: %w", err)
	}
	// Landlock confines the thread that asks for it, and execve keeps the
	// calling thread's restrictions and ends every other thread.
	runtime.LockOSThread()
	if err := confine(s); err != nil {
		return err
	}
	if _, err := io.WriteString(status, confined); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	if err := syscall.Exec(s.Program, append([]string{s.Program}, args[1:]...), os.Environ()); err != nil { //nolint:gosec // the executor's own spec
		return fmt.Errorf("exec: %w", err)
	}
	return nil
}

const (
	accessRead  = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	accessExec  = accessRead | unix.LANDLOCK_ACCESS_FS_EXECUTE
	accessWrite = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	// accessABI1 is every file right of the first version: the lowest 13
	// bits.
	accessABI1 = 1<<13 - 1
	// accessFile is what can be allowed on a file that isn't a directory.
	accessFile = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | accessWrite |
		unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
)

// restrictions is every restriction of a Landlock version that the CLI can
// live with. Connecting over TCP is left out: that is what the CLI does.
func restrictions(abi int) unix.LandlockRulesetAttr {
	a := unix.LandlockRulesetAttr{Handled_access_fs: accessABI1}
	if abi >= 2 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 4 {
		a.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP
	}
	if abi >= 5 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 6 {
		a.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	if abi >= 9 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	}
	return a
}

type rule struct {
	path     string
	access   uint64
	optional bool // may be missing
}

// confine restricts the calling thread to what docs/11 D13 lists.
func confine(s sandboxSpec) error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return fmt.Errorf("landlock: %w", errno)
	}
	if s.MaxABI != 0 && int(abi) > s.MaxABI {
		abi = uintptr(max(s.MaxABI, 0))
	}
	if abi < 1 {
		return errors.New("landlock: not supported")
	}
	attr := restrictions(int(abi))
	ruleset, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0) //nolint:gosec // the kernel's interface
	if errno != 0 {
		return fmt.Errorf("landlock ruleset: %w", errno)
	}
	defer unix.Close(int(ruleset)) //nolint:errcheck // the process is about to be replaced

	rules := []rule{
		{path: s.CLI, access: accessExec},
		{path: s.Dir, access: ^uint64(0)},
		{path: "/dev/null", access: accessRead | accessWrite},
		{path: "/dev/urandom", access: accessRead},
		{path: "/lib", access: accessExec, optional: true},
		{path: "/lib64", access: accessExec, optional: true},
		{path: "/usr/lib", access: accessExec, optional: true},
		{path: "/etc/ld.so.cache", access: accessRead, optional: true},
		{path: "/etc/resolv.conf", access: accessRead, optional: true},
		{path: "/etc/hosts", access: accessRead, optional: true},
		{path: "/etc/nsswitch.conf", access: accessRead, optional: true},
	}
	for _, l := range s.Libraries {
		rules = append(rules, rule{path: l, access: accessExec})
	}
	for _, r := range rules {
		if err := allow(int(ruleset), attr.Handled_access_fs, r); err != nil && (!r.optional || !errors.Is(err, fs.ErrNotExist)) {
			return fmt.Errorf("landlock rule: %w", err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict: %w", errno)
	}
	return nil
}

func allow(ruleset int, handled uint64, r rule) error {
	fd, err := unix.Open(r.path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // opened for its path only
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	access := r.access & handled
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= accessFile
	}
	attr := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)}                                                                                    //nolint:gosec // a file descriptor
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0); errno != 0 { //nolint:gosec // as above
		return errno
	}
	return nil
}
