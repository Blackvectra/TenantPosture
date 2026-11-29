# 0001: The baseline is called "Security Baseline", with no company name

## Status

Accepted, 2026-11-24.

## Context

The desired-state standard that tenants are judged against was named "NRG Security Baseline". That name appears 61 times across 21 code and configuration files and shows up in client deliverables. The tool is used both at an MSP and by an independent consultancy, and deliverables go to clients of either. A company name inside the baseline's name ties the judgment standard to one employer's brand and leaks into every report, whoever runs it.

## Decision

Every deliverable calls it the **Security Baseline**. Company names a client can see come only from the branding profile, and the default profile carries none. Internal keys, function names and file names may keep their existing spelling until they are touched for other reasons; renaming them is not a goal of this decision.

## Consequences

- Client-visible strings, report headings and configuration text change from "NRG Security Baseline" to "Security Baseline"; tests that pin the old wording change with them.
- Results files written before the change still carry the old label; readers treat the two as the same baseline.
- Reintroducing a company name into the baseline's name would reverse this record and needs a new one.
