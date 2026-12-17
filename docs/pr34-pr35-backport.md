# PR #34 and #35 backport onto the deployed Academy release

**Status:** Prepared for review; not deployed.

This branch starts at the deployed source revision
`fac3efcce096b9c5e21c2573352fd9eacdff7a1b`. It applies the source diff
from `6869c65ef27c0bf5188ac053f0fb08989b6ccef5` (after PR #33) through
`e6310c21ad795ed7090fc14601b5ecc019fa709d` (after PR #35). That range
contains PRs #34 and #35. PR #32's security function change and PR #33's
advanced applications filters are excluded.

The live release already supports name, status and applied-date filters on the
applications page. The backport preserves those controls and adds PR #34's
shared search, field filters, sorting, column choices, SQL pagination and CSV
exports. It omits the email, phone, program, assessment, score and profile
shortcut controls introduced by PR #33; those fields remain available through
PR #34's shared table controls.

PR #35's upstream migration `a0013_prerequisite_requests` names PR #32's
`a0012_activation_definer_pgtemp` as its parent. This backport instead uses
`bp0035_prerequisite_requests` with parent `a0011_oidc_login_states`. Its DDL
is the PR #35 DDL. The distinct revision ID keeps the migration record honest:
claiming upstream `a0013` without applying `a0012` would cause a later upgrade
to skip PR #32's security fix.

**Future main-line convergence is required before a later full-main deployment.**
The upstream `a0013` migration creates the same tables and is not idempotent.
The later release must carry this backport revision as a parallel branch, run
the upstream `a0012` security fix, make `a0013` recognize the already-created
tables only after checking their columns, constraints, indexes, grants and RLS,
and add an Alembic merge revision. Test both a fresh main-line database and a
database upgraded through this backport. Do not stamp either upstream revision
as applied without executing or proving its effects. The legacy database is
not a rollback target.

No production database or service change is part of preparing this branch.
