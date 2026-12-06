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

## Cross-library delivery

`Sender(library)` wraps a library as the read-only source of a transfer. Its
filesystem is never shared with the receiver; bytes move only through the
callable streams the caller provides.

- `offer(root)` returns `{member: (length, whole-object-sha256-hex)}` for the
  active root, computed from the real files and their current seals. A missing
  root raises `FileNotFoundError`; a member that is unsealed, quarantined or no
  longer matches its seal raises `TransferError`.
- `send(root, member)` returns a one-shot iterator of 1..64 KiB byte chunks
  (an empty object yields no chunks) and only serves members of that root that
  pass the same checks. The source root and its normal objects stay in place
  for the whole delivery.

`Roots.receive(name, offer, fetch, *, wire_limit)` is the receiving side.
`fetch(digest)` returns a stream in the same chunk format; each digest may be
requested at most once and the stream is checked for declared length and
whole-object digest. `wire_limit` bounds the total body bytes of this call:
the declared length is reserved before every request, so an over-budget object
is never requested and `TransferError` is raised instead. A stream that yields
more bytes than declared is also a bad stream.

Content-addressed reuse is local-first. A digest already backed by a verified,
non-quarantined local registration is reused with no request for its body, and
several source names sharing one content land on one receiving inode. The same
name with different content is never overwritten (the incoming object gets a
fresh registration name); different names with identical content are shared.
Objects that are missing or can no longer be reused are fetched from the
source. `fetch` may block until another instance successfully calls `scrub` on
this library; if a reuse candidate is found quarantined or corrupt at commit
time it is isolated and the correct bytes are re-fetched, as long as both the
wire and inode budgets still allow delivery.

On success it returns `(Path, {source_member: target_registration_name})`. The
new root is assembled from distinct target registration names as real hard
links readable through the existing `checkout`, and is only published once the
whole link set exists. Commit accounting uses the inode union of the current
active roots and the delivered members; `OverBudget` is raised when it does not
fit, and the registry is capped at 128 objects. Bad streams, unreachable
sources and budget failures leave no new root, no new registration and no
increase in active-root usage; quarantine markers, original bytes and
registrations made by another instance are preserved. A new-root name clash
raises the usual `FileExistsError`. Offers carry 1..32 members, each 0..64 MiB,
and equal digests must declare equal lengths; `wire_limit` is a non-negative
int. Invalid input raises `ValueError`.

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
