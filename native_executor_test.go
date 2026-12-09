package fips

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNativeThreadCount(t *testing.T) {
	cases := []struct {
		env  string
		want int
	}{
		{"", defaultNativeThreads},
		{"1", 1},
		{"2", 2},
		{"8", 8},
		{"9", defaultNativeThreads},
		{"64", defaultNativeThreads},
		{"0", defaultNativeThreads},
		{"-3", defaultNativeThreads},
		{"four", defaultNativeThreads},
	}
	for _, c := range cases {
		t.Run(c.env, func(t *testing.T) {
			t.Setenv(nativeThreadsEnv, c.env)
			require.Equal(t, c.want, nativeThreadCount())
		})
	}
}

// A single-thread pool never runs two calls at once.
func TestSingleThreadPoolSerializesCallers(t *testing.T) {
	require.Equal(t, int32(1), maxConcurrent(t, startNativeThreads(1), 64, 50))
}

// The package pool never runs more calls at once than its configured size.
func TestPackagePoolBoundsConcurrency(t *testing.T) {
	got := maxConcurrent(t, nativeJobs(), 64, 50)
	require.LessOrEqual(t, got, int32(nativeThreadCount()))
	require.GreaterOrEqual(t, got, int32(1))
}

// maxConcurrent runs callers*calls short jobs on jobs and returns the most that
// were ever in flight at once.
func maxConcurrent(t *testing.T, jobs chan nativeJob, callers, calls int) int32 {
	t.Helper()
	var inFlight, maxInFlight atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < calls; j++ {
				done := make(chan any, 1)
				jobs <- nativeJob{fn: func() {
					n := inFlight.Add(1)
					for {
						m := maxInFlight.Load()
						if n <= m || maxInFlight.CompareAndSwap(m, n) {
							break
						}
					}
					time.Sleep(10 * time.Microsecond)
					inFlight.Add(-1)
				}, done: done}
				<-done
			}
		}()
	}
	wg.Wait()
	return maxInFlight.Load()
}

// A pool with more threads still allows parallel calls, up to its size.
func TestRunNativePoolAllowsParallelism(t *testing.T) {
	const n = 4
	jobs := startNativeThreads(n)
	var inFlight, maxInFlight atomic.Int32
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan any, 1)
			jobs <- nativeJob{fn: func() {
				c := inFlight.Add(1)
				for {
					m := maxInFlight.Load()
					if c <= m || maxInFlight.CompareAndSwap(m, c) {
						break
					}
				}
				started.Done()
				<-release
				inFlight.Add(-1)
			}, done: done}
			<-done
		}()
	}
	started.Wait()
	close(release)
	wg.Wait()
	require.Equal(t, int32(n), maxInFlight.Load())
}

func TestRunNativeRepanicsInCaller(t *testing.T) {
	type marker struct{ s string }
	defer func() {
		r := recover()
		require.Equal(t, marker{"boom"}, r, "the original panic value reaches the caller")
	}()
	runNative(func() { panic(marker{"boom"}) })
	t.Fatal("runNative returned instead of panicking")
}

// After a panic the native thread keeps serving calls.
func TestRunNativeSurvivesPanic(t *testing.T) {
	func() {
		defer func() { _ = recover() }()
		runNative(func() { panic("boom") })
	}()
	ran := false
	runNative(func() { ran = true })
	require.True(t, ran)
}

// Every exported function must go through runNative, and only the wrappers in
// native_calls.go may be exported: a new exported function that calls C directly
// would bypass the executor.
func TestEveryExportedFunctionUsesRunNative(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)
	for _, pkg := range pkgs {
		for fname, f := range pkg.Files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !fn.Name.IsExported() {
					continue
				}
				require.Equal(t, "native_calls.go", fname, "exported %s must be a wrapper in native_calls.go", fn.Name.Name)
				calls := false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "runNative" {
							calls = true
						}
					}
					return true
				})
				require.True(t, calls, "exported %s must call runNative", fn.Name.Name)
			}
		}
	}
}

// Many goroutines signing and verifying through the executor finish, with correct results.
func TestConcurrentHybridSignVerify(t *testing.T) {
	sk25519, pk25519, err := GenerateEcKey(Curve25519, SignatureUsage)
	require.NoError(t, err)
	sk256, pk256, err := GenerateEcKey(NistP256, SignatureUsage)
	require.NoError(t, err)
	msg := []byte("DA-9799 concurrent signing")

	done := make(chan struct{})
	var failures atomic.Int32
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i := 0; i < 256; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 5; j++ {
					sig, err := HybridSign(sk25519, sk256, msg)
					if err != nil {
						failures.Add(1)
						return
					}
					ok, err := HybridVerify(pk25519, pk256, sig, msg)
					if err != nil || !ok {
						failures.Add(1)
						return
					}
				}
			}()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("concurrent HybridSign/HybridVerify did not finish in 60 s (native crypto wedged?)")
	}
	require.Zero(t, failures.Load())
}

func TestHybridSignRejectsWrongKeyLength(t *testing.T) {
	good := make([]byte, ecPrivateKeyLength)
	for _, c := range []struct {
		name         string
		x25519, p256 []byte
	}{
		{"short x25519", make([]byte, ecPrivateKeyLength-1), good},
		{"short p256", good, make([]byte, 8)},
		{"long p256", good, make([]byte, ecPrivateKeyLength+1)},
		{"nil keys", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Before the check, C read ecPrivateKeyLength bytes from each key regardless
			// of its real length.
			_, err := HybridSign(c.x25519, c.p256, []byte("x"))
			require.Error(t, err)
		})
	}
}

const poolEnvChildEnv = "FIPS_GOLANG_POOL_ENV_CHILD"

// The pool size comes from FIPS_GOLANG_NATIVE_THREADS as it is at the first
// libfips call, so a program can set it during startup (after package
// initialization). Checked in a fresh process: earlier tests in this one have
// already started the pool.
func TestPoolUsesEnvSetBeforeFirstCall(t *testing.T) {
	if os.Getenv(poolEnvChildEnv) == "1" {
		// Set after package initialization, before the first call.
		require.NoError(t, os.Setenv(nativeThreadsEnv, "1"))
		require.Equal(t, int32(1), maxConcurrent(t, nativeJobs(), 64, 50))
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPoolUsesEnvSetBeforeFirstCall$", "-test.count=1")
	cmd.Env = append(os.Environ(), poolEnvChildEnv+"=1", nativeThreadsEnv+"=")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "child process failed:\n%s", out)
}
