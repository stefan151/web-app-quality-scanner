# Security

Run this tool only against public sites you own or have permission to audit. The scanner is read-only and does not test exploit payloads, credentials or hidden paths.

Do not open a public issue with client URLs, cookies, credentials, unredacted reports or screenshots. Report security concerns privately to hello@lexbench.net. Include the scanner version, affected module, and a minimal reproduction against a local fixture.

This project is a command-line engine. Before offering it as a hosted service, enforce domain authorization, job isolation, network egress controls and report access controls outside the scanner. See [deployment notes](README.md#hosting).
