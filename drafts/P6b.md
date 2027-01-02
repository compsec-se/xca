# Check for duplicate certificates again after token login

## Problem

A PKCS#11 provider may expose an existing certificate only after login. A search before authorization can miss it and allow XCA to request a second copy.

## Change

Keep the initial lookup to avoid prompting when a duplicate is already visible. After successful authorization, repeat the lookup before `C_CreateObject`. Use the certificate class, X.509 type and complete DER value for both lookups. A different certificate with the same ID is outside this duplicate check.

Build the search and creation templates independently from the same DER. Stop on a search error and skip the second lookup on cancellation. Both token selection paths keep their existing ID and authorization rules. A concurrent change can still occur between the final lookup and creation.

## Verification

Five mock cases exercise a duplicate visible before login, a duplicate revealed by login, a new certificate, cancelled login and a failed second lookup. They check the query values, login, creation and session cleanup. Only the new certificate triggers a creation request.

The Windows topic build passed 8/8 CTest entries and 92/92 token test outcomes. The integration build passed 16/16 CTest entries and 144/144 token outcomes. Physical storage and renewal remain untested.

## Review notes

Keep commits `5a899805` and `11daf90d` together when extracting this change after [P6a](P6a.md). The duplicate tests exercise provider discovery through a loadable mock. Retain that coverage alongside the in-process fixtures introduced by [#759](https://github.com/chris2511/xca/pull/759).
