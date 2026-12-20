# Bounded Authority HTTP admission and offline CI evidence

This change is stacked on the inspectable Authority baseline
`4c733f028d9a6cc9fe10eb6891c946c44a1fdf2f`, not on the unavailable local
Stage 1 implementation. The frozen D1 branch and all existing branches are
unchanged. No delegation module, state schema, signature algorithm, approval
policy, trusted time rule or execution flag is changed.

## HTTP behavior

The old size check called `await request.body()` before comparing its size
with 16,384 bytes. The new ASGI boundary counts incoming bytes before
accumulating them. A request crossing the cap receives HTTP 413 without
being forwarded to FastAPI, AssessmentStore, the evaluator or the meter.
It does not drain the remaining stream or trust Content-Length. Accepted
payloads preserve their exact bytes and proceed through normal authentication.
Exactly 16,384 bytes remains permitted. Partial disconnected requests do not
reach assessment. Empty chunks are not retained as a list.

The limit is on application-retained payload, not kernel, proxy or ASGI-server
buffer allocation. One incoming ASGI chunk may already exceed the cap.
This is not a slow-client timeout, connection-rate limit or production-readiness
claim. Responses, including early 413, carry no-store and pilot headers.

The offline regression tests exercise cap boundaries, oversized single/chunked
streams, absent and incorrect Content-Length, disconnect, split UTF-8,
malformed input, authentication and non-execution. Existing deep-JSON,
signature, idempotency and metering tests remain in the full suite.

## CI evidence

The same Python 3.11/3.12 matrix and full offline test suite remain. CI adds
JUnit and duration output, version/platform metadata and a seven-day scoped
artifact on success or failure. The artifact action is commit-pinned. Only
JUnit, metadata and dependency-version files are uploaded; generated demo
receipts, raw request files and environment dumps are excluded.

Metadata records the reviewed PR head separately from the actual tested
checkout (which may be GitHub's synthetic merge commit). Test-step outcome
is separate from parsed JUnit counts: missing/empty results are not PASS,
and observed case outcomes are not a workflow conclusion. Real private-package
tests remain explicitly opted out. Their skips are counted separately from
offline passing cases. This does not satisfy issue #3's real-integration gate.

## Remaining limits

GitHub lookup did not locate accepted local commit `baabb6b8`, and the source
artifact search located references and hashes rather than its source or patch.
No applicability claim or regression coverage is made for that implementation.
The delegation-verifier memory candidate and usage aggregation proposal remain
unimplemented pending source reconciliation and their own review.

## Local validation

All 72 source-file Git blob hashes and the complete source tree matched the
upstream Authority baseline (tree `84cb772e07ceec6c8743848d1f2d9665559afa38`).
The unmodified baseline on Python 3.12 passed 171 tests with six private-package
integration skips. The initial PR tree passed 220 tests with those same six skips
on Python 3.11.17 and Python 3.12.14. A JUnit comparison found zero missing
baseline cases and zero changed baseline outcomes, with 49 new passing cases
on each interpreter. The existing httpx raw-body deprecation warning remains.

The local results use fresh isolated virtual environments and explicitly
offline evaluator/meter fixtures. Hosted CI, artifact retention and the
real private-package integration gate are separate from this local validation.

`execution_authorized=false` remains in force. This draft does not authorize
merge, deployment, enforcement, an external pilot, financial changes or live
execution.

## Follow-up adversarial self-review

The implementer performed a follow-up review of PR #16 at
`b34fc37279ca181ebf5d67cdc19d3423750385af`. This is not independent review or
operator approval. Three additional regression cases verify concurrent request
isolation, byte-based limits for multibyte UTF-8, and reuse of the same boundary
after both an oversized request and a disconnected partial request. These
checks required no production-code change. The focused HTTP boundary file
passed all 48 cases on Python 3.12. The follow-up full suite passed 223 tests
with the same six private-integration skips on both Python 3.11 and 3.12.
All 226 prior cases kept identical outcomes, with three additional passing
cases on each interpreter. No new production-code change was needed.

The GitHub review-submission list was empty at this review's observation time.
The accepted Stage 1 commit `baabb6b8` still returned "No commit found" through
the GitHub API. Neither observation constitutes a waiver or a claim that no
review or accepted source exists elsewhere.

### Usage-reporting measurement and disposition

Usage aggregation was measured separately with synthetic local SQLite records,
not real usage or adoption data. The current `stats()` implementation was
compared against a scratch-only candidate that iterates the same SELECT under
the store's RLock, parses each JSON decision, and increments total/counts without
`fetchall()`. No schema change, JSON SQL extension, evaluator or metering call
was used. Each case used five timing runs and a separate tracemalloc run.
Median total time and time inside a wrapped RLock are reported below.

| Rows | Current total ms | Streaming total ms | Current lock ms | Streaming lock ms | Current traced MiB | Streaming traced MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 3.035 | 2.889 | 0.712 | 2.887 | 1.073 | 0.004 |
| 10,000 | 37.922 | 32.048 | 14.862 | 32.040 | 11.072 | 0.004 |
| 50,000 | 177.899 | 156.949 | 63.706 | 156.936 | 55.732 | 0.004 |

Environment: CPython 3.12.14, local SQLite, approximately 1,070 bytes per
unsigned synthetic JSON fixture, equal counts across four valid decisions.
The complete returned summaries matched for each size. Allocation peaks cover
Python allocations during the measured call, not native SQLite allocation or
process RSS. Lock measurements are not a concurrent latency experiment. The
measurements do not establish behavior for corrupted data, production traffic,
other storage/hosts or arbitrary scheduling.

Disposition: DEFER the usage implementation. The candidate reduces Python
allocation but holds the shared lock about 2.46 times longer at 50,000 rows.
A latency/retention requirement and concurrency-equivalence plan should precede
choosing a streaming, aggregate, or separate read-snapshot design. The current
usage code remains unchanged. No optimization of missing Stage 1 source was
attempted, and no independent sign-off has been issued.
