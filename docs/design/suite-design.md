# gatehouse — design rationale

## Shape: one wheel with namespaced components (chosen)
Alternatives: (a) uv workspace of 4 published packages + umbrella — keeps standalone use, but the
end user installs 4 distributions and versions can skew; (b) one wheel shipping top-level
`frisk`/`tollbooth`/`dlpguard` packages — no import rewrite, but collides with standalone installs.
Chosen: one wheel, `gatehouse.<component>` subpackages. Import rewrite is mechanical and the
existing test suites prove it.

## poison-garden stays outside the wheel
Its value is independence from the scanner it measures (N1/N2 honesty commitments). Bundling it as
an import or sharing its decoy/sandbox code with frisk would let the scanner pass by recognising the
harness, and shipping 64 malicious specimens to end users invites AV/EDR flags and accidental runs.
It is a uv workspace member under `bench/` with its own pyproject.

## One hook entry point
Both tollbooth and dlpguard registered PreToolUse hooks. Two writers to settings.json and two
processes per call is the root of several findings (binary-name detection, unquoted plugin path,
no shared self-protection). The suite owns settings.json and registers one `gatehouse hook pre|post`.

## Read guard answers `ask`, not block-then-allow
dlpguard's block-then-override let the model's own retry through. Claude Code's PreToolUse
`permissionDecision: "ask"` puts the decision in front of the human — the consent the original
design wanted.

## mcp pin `>=1.27.2,<1.28`
tollbooth's OAuth relies on SDK internals tested on 1.27.x; frisk has a shim for both sides of the
1.28 rename. Intersection resolves; loosening needs the OAuth canary re-run.

## Two DLP engines kept
tollbooth redacts spans in transit; dlpguard classifies whole documents into tiers. One engine with
two modes is the right end state but a large rewrite; M2 hardens both pattern sets instead.
