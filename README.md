# Hard-linked build roots with publish quotas

Roots.register creates an immutable named input. Roots.publish prepares a flat build root with real hard links, accounting for the logical byte size of distinct inodes referenced across active roots. A new root only becomes visible after its full link set is assembled. Roots.retire removes a root from the published set. Bytes stop counting when no active root references the inode. The budget excludes the backing object registry, transient staging and open reader handles. Treat the directory as owned by this library and published files as read-only. Use a local POSIX filesystem supporting hard links and flock.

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
