#pragma once
/// Reads a game's writable data memory (committed, readable, writable, not
/// code, not device memory) in pieces on several low-priority threads, for
/// searches that check every word themselves (GameMaker numbers, JavaScript
/// small integers, references to objects).

#include "platform/process_api.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>

namespace ce {

/// The most workers walkWritableMemory uses on this machine.
size_t writableWalkWorkers();

/// Calls `visit(worker, address, bytes, size)` for each piece (at most
/// `pieceBytes`, plus `overlap` bytes of the next piece so a value across
/// the cut is seen whole; pieces start 8-byte aligned). `worker` is below
/// writableWalkWorkers(): each worker's calls come one at a time, so state
/// kept per worker needs no lock. `visit` returns false to stop the walk.
void walkWritableMemory(ProcessHandle& proc, size_t pieceBytes, size_t overlap,
                        const std::function<bool(size_t worker, uintptr_t at, const uint8_t* bytes, size_t size)>& visit);

} // namespace ce
