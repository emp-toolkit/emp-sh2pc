# emp-sh2pc
![build](https://github.com/emp-toolkit/emp-sh2pc/workflows/build/badge.svg)
[![CodeQL](https://github.com/emp-toolkit/emp-sh2pc/actions/workflows/codeql.yml/badge.svg)](https://github.com/emp-toolkit/emp-sh2pc/actions/workflows/codeql.yml)

<img src="https://raw.githubusercontent.com/emp-toolkit/emp-readme/master/art/logo-full.jpg" width=300px/>

emp-sh2pc implements semi-honest two-party computation: two parties compute a
function of their private inputs and learn only what it reveals, as long as
both follow the protocol. The function runs as a garbled circuit
(half-gates), with OT extension for the evaluator's inputs, over values
written with emp-tool's circuit types. The library is header-only.

## Usage

The public handle is one session, `SH2PCSession`: it owns the IO channel and all
protocol state, and `sess.ctx()` is the gate context your values are built over.

```cpp
#include <emp-sh2pc/emp-sh2pc.h>
using namespace emp;

int party = parse_party(argv);   // argv[1]; port/IP come from $EMP_PORT / $EMP_PEER_IP
auto io = (party == ALICE) ? NetIO::listen(peer_port())
                           : NetIO::connect(peer_ip(), peer_port());
SH2PCSession sess(io.get(), party);

using Ctx = SH2PCSession::ctx_t;        // the gate context values are built over
using UInt32 = UInt_T<Ctx, 32>;
auto a = sess.input<UInt32>(ALICE, av);   // each party owns its input
auto b = sess.input<UInt32>(BOB,   bv);
auto c = a + b;                            // eager half-gate over sess.ctx()
uint32_t out = sess.reveal(c, PUBLIC).value();  // open the result to both parties
```

- `reveal` returns `std::optional<clear_t>`: the value on a party that learns
  it, and `std::nullopt` on a party that does not. Every party learns a `PUBLIC` reveal,
  only the named party a `reveal(v, ALICE)` or `reveal(v, BOB)`, and each party
  its own secret share for `reveal(v, XOR)`.
- Circuit values are emp-tool's context-bound types (`UInt_T<Ctx,N>`,
  `Int_T<Ctx,N>`, `Float_T<Ctx,W>`, `BitVec_T<Ctx,N>`, `Bit_T<Ctx>`), and
  `input` / `reveal` take any `WireValue`. Public constants use
  `UInt32::constant(sess.ctx(), 1)`.
- A reusable circuit is compiled once with emp-tool's frontend and replayed
  over the session's context with `frontend::run(sess.ctx(), circuit, args...)`.
- There is no global backend: the session is explicit.

### Choosing the OT extension

`SH2PCSession` is `SH2PCSessionT<IKNP>`. `SH2PCSessionT<OTExt>` takes any emp-ot OT
extension for the correlated OTs behind BOB's private input bits, the only inputs
that use OT; both parties must choose the same one:

```cpp
SH2PCSessionT<SoftSpoken<4>> sess(io.get(), party);   // or SH2PCSessionT<Ferret>
```

`SoftSpoken<k>` sends fewer bytes per OT than IKNP, fewer as `k` grows, for more AES
work per OT. `Ferret` sends the fewest bytes per OT but has a larger fixed setup and
more computation per OT, so it pays off when BOB's inputs are large and bandwidth is
the bottleneck. Values are built over the same `ctx_t` whichever extension the
session uses.

## Requirements

- CMake ≥ 3.21 (emp-tool needs ≥ 3.25)
- A C++20 compiler (Clang ≥ 14, GCC ≥ 10, AppleClang 14+)
- OpenSSL ≥ 3.0
- [emp-tool](https://github.com/emp-toolkit/emp-tool) ≥ 1.0
- [emp-ot](https://github.com/emp-toolkit/emp-ot) ≥ 1.0
- pthreads

emp-sh2pc is header-only; the build produces test executables only.

## Build and install

emp-sh2pc consumes emp-tool and emp-ot through their installed CMake
packages. Install both first, then build emp-sh2pc the same way:

```bash
# emp-tool
git clone https://github.com/emp-toolkit/emp-tool.git
cmake -S emp-tool -B emp-tool/build -DCMAKE_BUILD_TYPE=Release
cmake --build emp-tool/build -j
cmake --install emp-tool/build       # respects CMAKE_INSTALL_PREFIX

# emp-ot
git clone https://github.com/emp-toolkit/emp-ot.git
cmake -S emp-ot -B emp-ot/build -DCMAKE_BUILD_TYPE=Release
cmake --build emp-ot/build -j
cmake --install emp-ot/build

# emp-sh2pc
git clone https://github.com/emp-toolkit/emp-sh2pc.git
cmake -S emp-sh2pc -B emp-sh2pc/build -DCMAKE_BUILD_TYPE=Release
cmake --build emp-sh2pc/build -j
cmake --install emp-sh2pc/build
```

If you don't want to install the dependencies, point emp-sh2pc directly
at sibling build trees:

```bash
cmake -S emp-sh2pc -B emp-sh2pc/build \
      -DCMAKE_BUILD_TYPE=Release \
      -Demp-tool_DIR=$PWD/emp-tool/build \
      -Demp-ot_DIR=$PWD/emp-ot/build
cmake --build emp-sh2pc/build -j
```

## Test

Tests live under `test/` and ship as executables in `build/`. Both
parties run on `localhost` for local testing, joined by the `./run`
wrapper script.

* Local machine, both parties on `localhost`:

  `./run ./build/[binary]`

  e.g. `./run ./build/test_bit` or `./run ./build/test_example`.
  `run` passes the same extra arguments to both parties, so a per-party
  integer (as `test_example` takes) needs the direct invocation shown
  below. It fails if either party fails, and stops both after
  `EMP_RUN_TIMEOUT` seconds (default 120).

* Two machines: the shared port is `$EMP_PORT` (default 12345) and party 2
  dials `$EMP_PEER_IP`; only the party id is a positional arg:

  `./build/[binary] 1 [more opts]` on one machine and
  `EMP_PEER_IP=<party-1-ip> ./build/[binary] 2 [more opts]` on the other.

* `test_example` takes a per-party integer; the two parties must use
  different numbers:

  `./build/test_example 1 123 & EMP_PEER_IP=<party-1-ip> ./build/test_example 2 124`

`ctest --test-dir build --output-on-failure` runs the entire suite.

## Library use

Downstream CMake projects link against the `emp-sh2pc::emp-sh2pc`
INTERFACE target, which transitively brings in
`emp-ot::emp-ot` and `emp-tool::emp-tool`:

```cmake
find_package(emp-sh2pc 1.0 REQUIRED)
target_link_libraries(my-app PRIVATE emp-sh2pc::emp-sh2pc)
```

## Security

emp-sh2pc is secure against semi-honest parties only: a party that deviates
from the protocol can break privacy or correctness, so do not use it where
either party may cheat. It is research software, with no independent security
audit and no systematic constant-time guarantee.

## Question
Please send email to wangxiao@cs.northwestern.edu

## Acknowledgement
This work was supported in part by the National Science Foundation under Awards #1111599 and #1563722.

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).
