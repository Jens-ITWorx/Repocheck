# Python HTTP upload challenge v1

This is a curated Agent Lab input fixture, not a deployed service. The starter
is deliberately incomplete. The task and source are the only intended coding
context; hidden evaluator code and observations are a separate execution input.

`registration.json` is a bounded challenge-registration request. Source bytes,
file hashes, tree identity, suite contract digests and the retained manifest are
verified by the API. The suite digests identify versioned contracts, not a
completed test run or an executor qualification. Re-registering identical bytes
is idempotent; changing a version's contents is rejected.

No provider calls, native execution, sandbox qualification or benchmark result
is included. The initial challenge remains `LAB_EXECUTOR_UNQUALIFIED` until the
separate execution boundary and authentic qualification are implemented.
