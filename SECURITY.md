# Security policy

QuantumGate exposes cameras to the internet, so security reports get top priority.

## Reporting a vulnerability

**Please don't open a public issue.** Use GitHub's
[private vulnerability reporting](https://github.com/SrihariR2004/QuantumGate/security/advisories/new) instead.

Include:
* the QuantumGate version (`quantumgate --version`) and OS
* steps to reproduce, or a proof of concept
* the impact you expect

You'll get an answer within 7 days. Fixes are released as soon as possible and credited unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: the RTSP/RTSPS server, authentication, TLS configuration, the control panel and its API,
UPnP handling, and handling of camera credentials.

Out of scope: vulnerabilities in the cameras themselves, and setups that deliberately turn off protections
(for example enabling plain RTSP, or exposing the control panel through a reverse proxy).
