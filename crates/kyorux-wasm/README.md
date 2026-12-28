# WebAssembly component validation

The loader uses the pinned Wasmtime 48 LTS release with `component-model`
for the WIT ABI, `cranelift` for compiling binary components and `runtime`
for instantiation and execution. Wasmtime's `async` feature lets an ordinary
WIT import suspend the guest while the host awaits I/O, keeping the guest ABI
synchronous. Wasmtime's host bindgen compiles with the workspace
`unsafe_code = "forbid"` lint.

An instance linked with an async host import requires async Wasmtime calls
for every export. To keep filters synchronous, use a separate store and
instance linked to a synchronous HTTP-denial stub. Both stores can share
the compiled component. The component test suspends access while the
synchronous filter runs. See the [Wasmtime async API documentation][async]
and the [component instantiation source][instance].

Cranelift inlining stays off to limit compiler memory. Compilation runs on a
temporary thread and the SHA-256 cache shares compiled code while a module
is live. Each load validates again with its own limits. The epoch clock checks
guest execution in 10 ms increments. The memory budget covers linear memories
and table entries in the validation store.

`cargo test --locked --workspace` invokes Cargo for the Rust SDK guests
using the host's target directory setting. The tests read the core modules
from Cargo's JSON artifact paths and encode them as components in memory.
`wit-component` is a test dependency for that encoding.

[async]: https://github.com/bytecodealliance/wasmtime/blob/v48.0.12/crates/wasmtime/src/lib.rs#L183
[instance]: https://github.com/bytecodealliance/wasmtime/blob/v48.0.12/crates/wasmtime/src/runtime/component/instance.rs#L1142

## Phase execution

A configured plugin configures its first store when the revision is built
and creates more on demand. A phase returns its store immediately after
validating its output. The host restores request fields on success, error
and unwind. A failed store is discarded. Guest globals can survive across
requests, so plugin authors must keep request data out of globals. A request
can use different stores in different phases.

Access waits at most 10 ms for a slot. If a checked-out slot needs a new store,
access instantiates and configures it on the blocking pool. Synchronous filters
create stores in place and can use up to twice the configured instance limit.
When that limit is reached, the response is aborted. A looping guest holds one
worker for up to the configured CPU limit, with epoch checks ticking every
10 ms.

Log work runs on the blocking pool with its own store limit of one quarter
of the configured instance limit, rounded down, with a minimum of one.
Log work leaves request and response filter capacity available. When all log
slots are busy, the skipped invocation increments
`kyorux_wasm_log_skipped_total`. A log-only plugin can read request bytes
already buffered by another plugin.

Epoch checks bound guest execution. Transfer limits bound host work, including
a 4 MiB Wasmtime canonical ABI limit per lift for guest data that can alias
the same linear-memory bytes.

The gateway owns message framing and routing authority. Plugins cannot set,
append or clear hop-by-hop headers, `Content-Length`, `Expect`, `Host`,
`HTTP2-Settings`, or proxy authentication headers, including underscore
aliases. Request body replacement computes its length, and response chunk
filtering selects framing in the proxy. The same rules apply to static changes,
dynamic changes and exit response headers. Exit response headers also count
against a 64 KiB text limit. Compare the body and header handling in
`kong/pdk/service/request.lua` and `kong/pdk/response.lua` from the 1.0.2
reference, tag `v1.0.2` at `add22e447`.
