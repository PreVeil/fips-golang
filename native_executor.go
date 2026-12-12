package fips

import (
	"os"
	"runtime"
	"strconv"
	"sync"
)

// Go treats every cgo call like a blocking system call: a goroutine inside C
// keeps its OS thread, and the runtime starts new threads for other goroutines
// without limit. Under concurrency that means far more CPU-bound threads in
// libfips-crypto than there are CPUs. That's bad for performance, and with
// libfips's OpenSSL 3.1.2 FIPS provider it also wedged the process permanently
// on the DRBG write lock (DA-9799; see the PR for the stress results).
//
// Every libfips call therefore runs on a small fixed set of dedicated OS
// threads (default 4, at most 8 via FIPS_GOLANG_NATIVE_THREADS), so the
// number of threads inside C is bounded and doesn't grow with load.
// The pool starts on the first libfips call, not at package initialization, so
// FIPS_GOLANG_NATIVE_THREADS can be set by the importing program before then,
// and programs that never call libfips start no threads. It's read once;
// values outside 1-8 fall back to the default.

const (
	nativeThreadsEnv     = "FIPS_GOLANG_NATIVE_THREADS"
	defaultNativeThreads = 4
	maxNativeThreads     = 8
)

type nativeJob struct {
	fn   func()
	done chan any // receives the recovered panic value, or nil
}

// nativeJobs returns the shared pool, starting it on first use.
var nativeJobs = sync.OnceValue(func() chan nativeJob {
	return startNativeThreads(nativeThreadCount())
})

func nativeThreadCount() int {
	n := defaultNativeThreads
	if v := os.Getenv(nativeThreadsEnv); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed >= 1 && parsed <= maxNativeThreads {
			n = parsed
		}
	}
	return n
}

func startNativeThreads(n int) chan nativeJob {
	jobs := make(chan nativeJob)
	for i := 0; i < n; i++ {
		go nativeThread(jobs)
	}
	return jobs
}

// nativeThread owns one OS thread for its whole life; it never unlocks it, so the
// thread is never reused for other goroutines and never exits.
func nativeThread(jobs <-chan nativeJob) {
	runtime.LockOSThread()
	for job := range jobs {
		job.done <- runNativeJob(job.fn)
	}
}

func runNativeJob(fn func()) (recovered any) {
	defer func() { recovered = recover() }()
	fn()
	return nil
}

// runNative runs fn on a native thread and waits for it. A panic in fn is
// re-raised in the caller.
func runNative(fn func()) {
	done := make(chan any, 1)
	nativeJobs() <- nativeJob{fn: fn, done: done}
	if p := <-done; p != nil {
		panic(p)
	}
}
