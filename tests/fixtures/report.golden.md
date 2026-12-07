# Synthetic investigation · cap-demo

Renderer fixture-markdown 1.0, profile fixture-basic 1.0. Capture complete. The static host observation identifies the OS as fixture-linux (rs, s[0,17)).

## Finding f1 · medium

Process ep executed from /tmp/demo-agent and held a listening TCP socket bound to 127.0.0.1:4444. Evaluation ev1 matched temp-listener 1.0. Relationship e1 links the process and socket by network namespace 77 and stable socket cookie 6001 in the frozen fixture epoch. Evidence p[0,31) and n[0,34) directly supports this observation.

The executable origin and expected service binding warrant review. Intent is unknown. A legitimate local test service can produce this observation.

For f1, verify the executable’s origin and the service owner's expected listener before considering a manual response. Sources p[0,31) and n[0,34).

## Coverage gap

Authentication coverage was unavailable for aa/selected (permission_denied). Evaluation ev2 of auth-failures 1.0 returned not_evaluated (insufficient_coverage). The investigation produced one finding.
