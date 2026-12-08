package fips

import (
	"os"
	"runtime"
	"strconv"
)

// DA-9799: OpenSSL 3.1.2's FIPS DRBG can wedge permanently (every caller stuck in
// CRYPTO_THREAD_write_lock under ossl_prov_drbg_generate / get_parent_reseed_count)
// when libfips-crypto is called from many OS threads at once; 64 concurrent signers
// were enough to wedge it. cgo runs each call on whichever OS thread the goroutine
// happens to be on, so a busy process calls libfips from hundreds of threads, and
// each of those threads also gets its own OpenSSL per-thread DRBG.
//
// Every libfips call therefore runs on a small fixed set of dedicated OS threads
// (default 4). That bounds concurrent use of the DRBG locks and keeps the number
// of threads that ever touch OpenSSL constant. In stress tests against the
// shipped libfips, 1, 2, 4 and 8 threads never wedged (unbounded callers wedged
// 10 of 10 runs, at as few as 64 concurrent signers). 4 threads gave about 6.3k
// HybridSign/s, roughly 160x the busiest 5 seconds observed in the field.
//
// FIPS_GOLANG_NATIVE_THREADS overrides the number of threads (1-8, the range that
// was tested). Other values fall back to the default. It's read once, at first use.

const (
	nativeThreadsEnv     = "FIPS_GOLANG_NATIVE_THREADS"
	defaultNativeThreads = 4
	maxNativeThreads     = 8
)

type nativeJob struct {
	fn   func()
	done chan any // receives the recovered panic value, or nil
}

var nativeJobs = startNativeThreads(nativeThreadCount())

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
	nativeJobs <- nativeJob{fn: fn, done: done}
	if p := <-done; p != nil {
		panic(p)
	}
}
