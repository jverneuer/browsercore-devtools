# @browsercore/devtools — Implementation Plan

Developer tooling for protocol observability. Implement in this order; each step
is independently useful.

## Step 1 — Packet capture/inspection data model (DONE)

`createInspectorSession`, `InspectionSession`, `PacketFrame`, and frame
filtering are implemented and tested. This is the foundation every visualizer
builds on.

## Step 2 — TLS record decoder/visualizer (DONE)

Implement `decodeTlsRecord` (content type, version) and
`visualizeTlsHandshake` (ASCII trace: ClientHello → ServerHello → … → Finished).

## Step 3 — HTTP/2 frame decoder/visualizer (DONE)

Implement `decodeHttp2Frame` (9-octet header + payload bytes)
and `visualizeHttp2Stream` (ASCII trace of SETTINGS/HEADERS/DATA/WINDOW_UPDATE).

## Step 4 — HTTP/1.1 message viewer (DONE)

Add an HTTP/1.1 message decoder that splits requests/responses into status line,
headers, and body, and renders them as readable text.

## Step 5 — Profile diff tool (DONE)

Implement `diffProfiles` to walk two profile objects field-by-field and report
every path where values differ (cipher suites, extensions, pseudo-headers, …).

## Step 6 — Certificate inspector (parse + display X.509) (DONE)

Implement `inspectCertificate`: parse DER or PEM, extract subject, issuer, SANs,
validity period, and SHA-256 fingerprint.

## Step 7 — Benchmark CLI (DONE — suite vendored from @browsercore/testing, not imported)

Wire `network-devtools bench` to the benchmark suite so a developer can run
`network-devtools bench --tls --iterations 100`. The benchmark code is vendored
into `src/bench/` rather than imported from `@browsercore/testing`; the `bin`
entry point in `package.json` still needs its top-level dispatch hook in
`src/cli.ts` to work from a terminal.

## Step 8 — Export (JSON/HTML reports) (DONE)

Add exporters so an inspection session or profile diff can be written to JSON
or rendered as a self-contained HTML report for sharing.

## Definition of done

- [x] TLS decoder decodes content type + version.
- [x] HTTP/2 decoder decodes all nine frame types.
- [x] TLS + HTTP/2 visualizers render readable ASCII traces.
- [x] HTTP/1.1 viewer renders request/response messages.
- [x] Profile diff reports every differing path.
- [x] Certificate inspector extracts subject/issuer/SANs/fingerprint.
- [ ] `network-devtools bench` runs from the terminal (dispatch is implemented and tested; the `bin` entry point lacks its top-level dispatch hook).
- [x] Sessions export to JSON and HTML.
- [x] Every test in `tests/` passes; `npm run typecheck` is clean.
