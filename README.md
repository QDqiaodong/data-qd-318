# Hard-linked build roots with publish quotas

Roots.register creates an immutable named input. Roots.publish prepares a flat build root with real hard links, accounting for the logical byte size of distinct inodes referenced across active roots. A new root only becomes visible after its full link set is assembled. Roots.retire removes a root from the published set. Bytes stop counting when no active root references the inode. The budget excludes the backing object registry, transient staging and open reader handles. Treat the directory as owned by this library and published files as read-only. Use a local POSIX filesystem supporting hard links and flock.

## Reclaiming room for a new root

`plan_reclaim(objects, costs, keep=())` inspects the library. `objects` is the
new root's object list; `costs` maps retirable root names to integer cold-start
costs (0..1,000,000, booleans rejected) and only roots listed there may be
retired. `keep` holds up to eight groups of up to eight existing roots each;
after delivery at least one still-active root from every group must remain, and
the new root does not count toward a group. Feasibility uses the real
`(st_dev, st_ino)` byte union of the post-delivery active roots, so an inode
shared with an unretired root or the new root is not freed. The selected plan
minimises total cost, then root count, then the name-sorted retire tuple.
It returns `{'retire': tuple, 'cost': int, 'usage': int}` and never changes
the registry, roots or links. It raises `OverBudget` when no plan fits,
`FileNotFoundError` for missing referenced roots or objects and
`QuarantinedObject` for quarantined new members.

`publish_reclaimed(name, objects, expected, keep=(), *,
after_first_retire=None)` executes an already approved scope. `expected` maps
each approved root to its full object member list at approval time (order is
ignored); roots absent from it are never touched. On entry the current
members, keep groups and inode budget are rechecked independently, so other
unrelated changes are tolerated. A missing or changed approved root, or a
keep group that would lose every active member, raises `ReclaimConflict`;
`FileExistsError`, `FileNotFoundError`, `QuarantinedObject` and `OverBudget`
are raised for their usual causes. Any of these failures leaves every root
intact and creates nothing. Once the first approved root has been moved out of
the active tree, `after_first_retire` is called exactly once while the new root
is not yet visible; a synchronous exception aborts and rolls the whole move
back, while `os._exit` leaves a recoverable journal. A later `Roots` instance
completes or rolls back that journal on construction, so callers observe
either the entire old state or the entire successful state. Recovery preserves
file contents and the inodes shared with registered objects; directory inode
identity need not survive. Installs must be POSIX and single-writer for a
reclaim request.

## Run locally

Python 3.9+ and the standard library. The demo creates synthetic build bytes in a temporary directory.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output

```text
shared_bytes=4 quota=rejected last_reference_retired=true new_bytes=5
```
