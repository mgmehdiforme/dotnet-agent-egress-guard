# Changelog

## 1.0.0 - 2026-12-09

First release.

- `EgressGuardHandler`: allow-list, HTTPS only, method list, DNS answers vetted, redirects re-checked, size and time limits, audit log, metrics.
- `EgressTransport`: resolves once, vets every address and connects to the vetted address (DNS rebinding); no auto-redirect, cookies or proxy.
- `SafeFetchTool`, `EgressInspector`, `AddEgressGuard` for named `HttpClient`s.
- Offline attack demo and a sample against Microsoft Agent Framework 1.29.0.

Fixed before release. The review was done by an independent AI reviewer (a separate Claude agent that was given only the repository and asked for bugs, security issues and README claims the code does not support). It found no way to reach a blocked address with the default setup, and these:

- Hosts marked internal could reach cloud metadata endpoints outside link-local space (`fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`); `168.63.129.16` was classified public. They now have their own kind and are never reachable.
- Redirects to another origin forwarded every header except three; now only `Accept`, `Accept-Language` and `User-Agent`.
- Resolver errors, over-long host names, truncated bodies and unknown charsets could escape `SafeFetchTool` as unhandled exceptions.
- Audit-only mode did not report oversized bodies and had no buffer cap.
- The transport looked a name up in DNS before checking the allow-list.
- HTTP/3 requests are downgraded so the pinned connect step always applies.
- The host lists are frozen on first use; invalid policies fail at host start.
- The first README draft said cloud metadata was unreachable for hosts marked internal. The review showed that was false for the three addresses above; the sentence and the code were both corrected.
- My first fix matched the end of `fd20:ce::254` as decimal 254. In an IPv6 address it is hex (0x0254). The new test row for that address failed on its first run and caught it.
- Two tests were flaky when the suite ran in parallel, because every test listened to the same global meter name. Each test (and the demo) now uses its own meter scope; the suite was then run 30 times in a row without a failure.
