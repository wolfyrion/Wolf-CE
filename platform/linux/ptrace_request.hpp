#pragma once
/// The type of ptrace's first argument: glibc names it enum __ptrace_request,
/// musl (Alpine) takes a plain int. Code that names the type, wraps ptrace
/// or casts a request number uses this so it builds with both.
#include <sys/ptrace.h>

#if defined(__GLIBC__)
using ce_ptrace_request = enum __ptrace_request;
#else
using ce_ptrace_request = int;
#endif
