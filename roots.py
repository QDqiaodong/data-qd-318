"""Publish build roots under a logical byte budget for hard-linked files."""
import fcntl
import hashlib
import json
import os
import re
import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory


NAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')
CHUNK = 64 * 1024
MAX_CANDIDATES = 8
MAX_ROLES = 16

MAX_RECHECK_ROOTS = 18
MAX_ACTIVE_ROOTS = 128
MAX_ROOT_OBJECTS = 32
MAX_KEEP_GROUPS = 8
MAX_KEEP_GROUP = 8
MAX_COST = 1000000

MAX_MANIFEST = 32
MAX_OBJECT_BYTES = 64 * 1024 * 1024
MAX_REGISTRY_OBJECTS = 128
DIGEST_RE = re.compile(r'[0-9a-f]{64}')

MAX_JOBS = 16
MAX_BUILD_WORKERS = 3
MAX_PRODUCT_BYTES = 8 * 1024 * 1024
BUILD_SUPPORT = 2

BUILD_STATE_NEW = 'new'
BUILD_STATE_RECORDING = 'recording'
BUILD_STATE_CONFIRMED = 'confirmed'
BUILD_STATE_COMPLETE = 'complete'
BUILD_STATES = frozenset({BUILD_STATE_NEW, BUILD_STATE_RECORDING,
                          BUILD_STATE_CONFIRMED, BUILD_STATE_COMPLETE})


class TransferError(Exception):
    pass


class _RetryReceive(Exception):
    """Internal: a reused object failed re-verification; re-plan the fetch."""


class OverBudget(ValueError):
    pass


class ReclaimConflict(Exception):
    pass


class QuarantinedObject(Exception):
    def __init__(self, name):
        self.name = name
        super().__init__('object is quarantined: %s' % name)


class RepairIncomplete(Exception):
    def __init__(self, missing):
        self.missing = tuple(missing)
        super().__init__('repair incomplete: missing %r' % (self.missing,))


class NoUsableRoot(Exception):
    pass


class BuildWitnessError(Exception):
    pass


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('invalid root or object name')
    return value


def _chunk_length(index, length):
    return min(CHUNK, length - index * CHUNK)


def _object_names(objects):
    if not isinstance(objects, (list, tuple)):
        raise ValueError('objects must be a list or tuple')
    names = tuple(_name(key) for key in objects)
    if not names or len(set(names)) != len(names):
        raise ValueError('expected distinct objects')
    return names


def _keep_groups(keep):
    if not isinstance(keep, (list, tuple)):
        raise ValueError('keep must be a list or tuple')
    if len(keep) > MAX_KEEP_GROUPS:
        raise ValueError('too many keep groups')
    groups = []
    for group in keep:
        if not isinstance(group, (list, tuple)):
            raise ValueError('keep group must be a list or tuple')
        if not 1 <= len(group) <= MAX_KEEP_GROUP:
            raise ValueError('invalid keep group size')
        names = tuple(_name(member) for member in group)
        if len(set(names)) != len(names):
            raise ValueError('keep group members must be distinct')
        groups.append(names)
    return tuple(groups)


def _inode_bytes(paths):
    inodes = {}
    for path in paths:
        stat = path.stat()
        inodes[(stat.st_dev, stat.st_ino)] = stat.st_size
    return sum(inodes.values())


_LOCKS = {}


class Roots:
    def __init__(self, directory, limit):
        if type(limit) is not int or limit < 0:
            raise ValueError('invalid byte limit')
        self.base = Path(directory)
        self.objects, self.roots = self.base / 'objects', self.base / 'roots'
        self.seals = self.base / 'seals'
        self.quarantine = self.base / 'quarantine'
        self.jobs = self.base / 'jobs'
        self.objects.mkdir(parents=True, exist_ok=True)
        self.roots.mkdir(exist_ok=True)
        self.seals.mkdir(exist_ok=True)
        self.quarantine.mkdir(exist_ok=True)
        self.jobs.mkdir(exist_ok=True)
        with self._take_lock():
            policy = self.base / 'limit'
            if not policy.exists():
                policy.write_text(str(limit), encoding='ascii')
            if policy.read_text(encoding='ascii') != str(limit):
                raise ValueError('limit differs from the stored policy')
        self.limit = limit
        with self._take_lock():
            try:
                self._recover()
            except Exception:
                pass

    @contextmanager
    def _lock(self):
        with (self.base / 'lock').open('a+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @contextmanager
    def _take_lock(self):
        """Acquire the exclusive lock, honouring reentrancy in this process.

        Callbacks (rerun, before_publish) run while the lock is held.  A
        library instance opened synchronously inside such a callback -- even a
        different instance on the same directory -- must not block on the
        non-reentrant flock, so helpers share one per-process grant.
        """
        key = str(self.base / 'lock')
        depth = _LOCKS.get(key, 0)
        if depth:
            _LOCKS[key] = depth + 1
            try:
                yield
            finally:
                _LOCKS[key] -= 1
            return
        with self._lock():
            _LOCKS[key] = 1
            try:
                yield
            finally:
                _LOCKS[key] = 0

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _fsync_dir(path):
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _atomic_write(self, target, text):
        temp = target.parent / ('.%s.%d.tmp' % (target.name, os.getpid()))
        try:
            with temp.open('w', encoding='ascii') as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, target)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
        self._fsync_dir(target.parent)

    def _load_seal(self, path):
        data = json.loads(path.read_text(encoding='ascii'))
        if data.get('chunk_size') != CHUNK:
            raise ValueError('unsupported seal chunk size')
        length = data['length']
        hashes = data['hashes']
        if (not isinstance(length, int) or isinstance(length, bool)
                or length < 0 or not isinstance(hashes, list)
                or not all(isinstance(digest, str) for digest in hashes)
                or len(hashes) != -(-length // CHUNK)):
            raise ValueError('malformed seal')
        return {'length': length, 'hashes': hashes, 'chunk_size': CHUNK}

    def _seal_file(self, target):
        hashes = []
        length = 0
        with target.open('rb') as stream:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                length += len(chunk)
                hashes.append(hashlib.sha256(chunk).hexdigest())
        return {'length': length, 'hashes': hashes, 'chunk_size': CHUNK}

    @staticmethod
    def _verify_stream(stream, seal):
        """Verify an open binary stream against a seal; leaves the offset moved."""
        length = seal['length']
        hashes = seal['hashes']
        if os.fstat(stream.fileno()).st_size != length:
            return False
        for index, digest in enumerate(hashes):
            expected = _chunk_length(index, length)
            chunk = stream.read(expected)
            if len(chunk) != expected:
                return False
            if hashlib.sha256(chunk).hexdigest() != digest:
                return False
        return True

    @staticmethod
    def _bad_chunks(path, seal):
        length = seal['length']
        hashes = seal['hashes']
        bad = []
        with path.open('rb') as stream:
            for index, digest in enumerate(hashes):
                expected = _chunk_length(index, length)
                chunk = stream.read(expected)
                if len(chunk) != expected:
                    bad.append(index)
                elif hashlib.sha256(chunk).hexdigest() != digest:
                    bad.append(index)
        return bad

    def _is_quarantined(self, name):
        return (self.quarantine / name).exists()

    def _quarantine_object(self, name, path):
        with self._take_lock():
            self._quarantine_locked(name, path)

    def _quarantine_locked(self, name, path):
        marker = self.quarantine / name
        if marker.exists():
            return
        stat = path.stat()
        payload = {'name': name, 'dev': stat.st_dev, 'ino': stat.st_ino,
                   'length': stat.st_size}
        self._atomic_write(marker, json.dumps(payload))

    # ---------------------------------------------------------------- original

    def register(self, name, data):
        if not isinstance(data, bytes):
            raise ValueError('expected bytes')
        target = self.objects / _name(name)
        with self._take_lock(), TemporaryDirectory(dir=self.base) as tmp:
            candidate = Path(tmp) / 'object'
            candidate.write_bytes(data)
            os.link(candidate, target)

    @staticmethod
    def _bytes(paths):
        inodes = {}
        for path in paths:
            stat = path.stat()
            inodes[(stat.st_dev, stat.st_ino)] = stat.st_size
        return sum(inodes.values())

    def usage(self):
        with self._take_lock():
            return self._usage_locked()

    def _usage_locked(self):
        return self._bytes(self.roots.glob('*/*'))

    def publish(self, name, objects):
        target = self.roots / _name(name)
        paths = tuple(self.objects / _name(key) for key in objects)
        if not paths or len(set(paths)) != len(paths):
            raise ValueError('expected distinct objects')
        with self._take_lock():
            if target.exists():
                raise FileExistsError(target)
            for path in paths:
                if self._is_quarantined(path.name):
                    raise QuarantinedObject(path.name)
            if self._bytes([*self.roots.glob('*/*'), *paths]) > self.limit:
                raise OverBudget('active root budget exceeded')
            with TemporaryDirectory(dir=self.base) as tmp:
                candidate = Path(tmp) / 'root'
                candidate.mkdir()
                for path in paths:
                    os.link(path, candidate / path.name)
                candidate.rename(target)
        return target

    def retire(self, name):
        with self._take_lock(), TemporaryDirectory(dir=self.base) as tmp:
            target = Path(tmp) / 'retired'
            (self.roots / _name(name)).rename(target)
            shutil.rmtree(target)

    # ---------------------------------------------------------------- reclaim

    def plan_reclaim(self, objects, costs, keep=()):
        names = _object_names(objects)
        if not isinstance(costs, dict):
            raise ValueError('costs must be a mapping')
        costs = self._checked_costs(costs)
        groups = _keep_groups(keep)
        with self._take_lock():
            roots = self._scan_roots()
            if len(roots) > MAX_ACTIVE_ROOTS:
                raise ValueError('too many active roots')
            paths = {}
            for name in names:
                path = self.objects / name
                if not path.is_file():
                    raise FileNotFoundError(path)
                if self._is_quarantined(name):
                    raise QuarantinedObject(name)
                if len(paths) < MAX_ROOT_OBJECTS:
                    paths[name] = path
            if len(paths) != len(names):
                raise ValueError('too many objects in a root')

            for root_name, members in roots.items():
                if root_name not in costs:
                    continue
                for member in members:
                    if not (self.objects / member).is_file():
                        raise FileNotFoundError(self.objects / member)
            return self._plan_locked(tuple(paths.values()), costs, groups,
                                     roots)

    @staticmethod
    def _checked_costs(costs):
        checked = {}
        for root_name, cost in costs.items():
            root_name = _name(root_name)
            if type(cost) is not int or cost < 0 or cost > MAX_COST:
                raise ValueError('invalid reclaim cost')
            checked[root_name] = cost
        if len(checked) > MAX_RECHECK_ROOTS:
            raise ValueError('too many reclaim costs')
        return checked

    def _scan_roots(self):
        """Map each active root to its ordered member name tuple."""
        roots = {}
        for root in self.roots.iterdir():
            if not root.is_dir() or not NAME.fullmatch(root.name):
                continue
            try:
                members = []
                for entry in root.iterdir():
                    if not NAME.fullmatch(entry.name):
                        continue
                    entry.stat()
                    members.append(entry.name)
            except (FileNotFoundError, NotADirectoryError):
                continue
            roots[root.name] = tuple(sorted(set(members)))
        return roots

    def _plan_locked(self, paths, costs, groups, roots):
        for root_name in costs:
            if root_name not in roots:
                raise FileNotFoundError(self.roots / root_name)
        for members in roots.values():
            for member in members:
                path = self.objects / member
                if not path.is_file():
                    raise FileNotFoundError(path)
        candidates = sorted(costs)
        count = len(candidates)
        position = {name: index for index, name in enumerate(candidates)}
        sizes, owners, fresh = {}, {}, set()
        for path in paths:
            stat = path.stat()
            key = (stat.st_dev, stat.st_ino)
            sizes[key] = stat.st_size
            fresh.add(key)
            owners.setdefault(key, set())
        for root_name, members in roots.items():
            for member in members:
                stat = (self.roots / root_name / member).stat()
                key = (stat.st_dev, stat.st_ino)
                sizes[key] = stat.st_size
                owners.setdefault(key, set()).add(root_name)
        base = sum(sizes.values())
        total = 1 << count
        freed = [0] * total
        for key, size in sizes.items():
            if key in fresh:
                continue
            referenced = owners[key]
            if any(owner not in position for owner in referenced):
                continue
            mask = 0
            for owner in referenced:
                mask |= 1 << position[owner]
            freed[mask] += size
        for bit in range(count):
            step = 1 << bit
            for low in range(0, total, step << 1):
                for mask in range(low + step, low + (step << 1)):
                    freed[mask] += freed[mask - step]
        charges = [0] * total
        population = [0] * total
        for mask in range(1, total):
            low = mask & -mask
            charges[mask] = charges[mask ^ low] + costs[
                candidates[low.bit_length() - 1]]
            population[mask] = population[mask >> 1] + (mask & 1)
        present = []
        for group in groups:
            living = tuple(name for name in group if name in roots)
            if not living:
                raise OverBudget('a keep group has no active root')
            present.append(living)
        best = None
        for mask in range(total):
            usage = base - freed[mask]
            if usage > self.limit:
                continue
            retired = tuple(candidates[index] for index in range(count)
                            if mask & (1 << index))
            departed = set(retired)
            for living in present:
                if not any(name not in departed for name in living):
                    break
            else:
                key = (charges[mask], population[mask], retired)
                if best is None or key < best[0]:
                    best = (key, usage)
        if best is None:
            raise OverBudget('no reclaim plan satisfies the budget and keep')
        return {'retire': best[0][2], 'cost': best[0][0],
                'usage': best[1]}

    # ------------------------------------------------- approved reclaim publish

    def publish_reclaimed(self, name, objects, expected, keep=(),
                          *, after_first_retire=None):
        name = _name(name)
        names = _object_names(objects)
        if len(names) > MAX_ROOT_OBJECTS:
            raise ValueError('too many objects in a root')
        if not isinstance(expected, dict):
            raise ValueError('expected must be a mapping')
        approved = {}
        for root_name, members in expected.items():
            root_name = _name(root_name)
            member_names = _object_names(members)
            if len(member_names) > MAX_ROOT_OBJECTS:
                raise ValueError('too many objects in a root')
            approved[root_name] = frozenset(member_names)
        if len(approved) > MAX_RECHECK_ROOTS:
            raise ValueError('too many approved roots')
        groups = _keep_groups(keep)
        if after_first_retire is not None and not callable(after_first_retire):
            raise ValueError('after_first_retire must be callable')
        target = self.roots / name
        paths = tuple(self.objects / key for key in names)
        with self._take_lock():
            if target.exists():
                raise FileExistsError(target)
            for path in paths:
                if not path.is_file():
                    raise FileNotFoundError(path)
            for path in paths:
                if self._is_quarantined(path.name):
                    raise QuarantinedObject(path.name)
            self._publish_reclaimed_locked(
                name, paths, approved, groups, after_first_retire)
        return target

    def _survivor_bytes(self, roots, retired, paths):
        known = set()
        for root_name, members in roots.items():
            if root_name in retired:
                continue
            for member in members:
                path = self.roots / root_name / member
                try:
                    stat = path.stat()
                except FileNotFoundError:
                    continue
                known.add((stat.st_dev, stat.st_ino, stat.st_size))
        for path in paths:
            stat = path.stat()
            known.add((stat.st_dev, stat.st_ino, stat.st_size))
        return sum(size for _, _, size in known)

    def _publish_reclaimed_locked(self, name, paths, approved, groups,
                                  callback):
        roots = self._scan_roots()
        for root_name, members in approved.items():
            if root_name not in roots:
                raise ReclaimConflict('approved root is missing: %s'
                                      % root_name)
            if frozenset(roots[root_name]) != members:
                raise ReclaimConflict('approved root changed: %s' % root_name)
        retired = frozenset(approved)
        for group in groups:
            if not any(member in roots and member not in retired
                       for member in group):
                raise ReclaimConflict('a keep group would lose every root')
        usage = self._survivor_bytes(roots, retired, paths)
        if usage > self.limit:
            raise OverBudget('approved reclaim does not free enough bytes')

        marker = self.base / '.reclaim'
        stale_dir = self.base / '.retired'
        target = None
        if retired:
            stale_dir.mkdir(exist_ok=True)
            self._atomic_write(marker, json.dumps(
                {'root': name, 'stale': sorted(retired)}))
            moved = []
            published = False
            try:
                for index, root_name in enumerate(sorted(retired)):
                    stale = stale_dir / root_name
                    if stale.exists():
                        shutil.rmtree(stale)
                    os.replace(self.roots / root_name, stale)
                    self._fsync_dir(self.roots)
                    moved.append(root_name)
                    if index == 0 and callback is not None:
                        callback()
                with TemporaryDirectory(dir=self.base) as tmp:
                    candidate = Path(tmp) / 'root'
                    candidate.mkdir()
                    for path in paths:
                        os.link(path, candidate / path.name)
                    if callback is not None:
                        callback()
                    target = self.roots / name
                    candidate.rename(target)
                    self._fsync_dir(self.roots)
                published = True
            except BaseException:
                if not published:
                    self._rollback(stale_dir, moved, marker)
                raise
            self._finish_reclaim(stale_dir, marker)
        else:
            with TemporaryDirectory(dir=self.base) as tmp:
                candidate = Path(tmp) / 'root'
                candidate.mkdir()
                for path in paths:
                    os.link(path, candidate / path.name)
                target = self.roots / name
                candidate.rename(target)
                self._fsync_dir(self.roots)

    def _rollback(self, stale_dir, moved, marker):
        failures = False
        for root_name in moved:
            stale = stale_dir / root_name
            try:
                if stale.exists() and not (self.roots / root_name).exists():
                    os.replace(stale, self.roots / root_name)
            except OSError:
                failures = True
        self._fsync_dir(self.roots)
        if failures:
            # Keep the journal so a fresh instance can finish restoring.
            return
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            pass
        self._fsync_dir(self.base)
        try:
            stale_dir.rmdir()
        except OSError:
            pass

    def _finish_reclaim(self, stale_dir, marker):
        try:
            for entry in stale_dir.iterdir():
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            pass
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            stale_dir.rmdir()
        except OSError:
            pass
        self._fsync_dir(self.base)

    def _recover(self):
        """Complete or roll back a reclaim interrupted by process death."""
        marker = self.base / '.reclaim'
        stale_dir = self.base / '.retired'
        if not marker.exists():
            return
        try:
            data = json.loads(marker.read_text(encoding='ascii'))
        except (OSError, ValueError):
            data = {}
        new_name = data.get('root')
        published = (isinstance(new_name, str)
                     and (self.roots / new_name).is_dir())
        if published:
            if stale_dir.is_dir():
                for entry in stale_dir.iterdir():
                    shutil.rmtree(entry, ignore_errors=True)
        else:
            names = data.get('stale')
            if not isinstance(names, list):
                names = []
            for stale_name in names:
                if not isinstance(stale_name, str) or not NAME.fullmatch(
                        stale_name):
                    continue
                if (self.roots / stale_name).exists():
                    continue
                stale = stale_dir / stale_name
                if stale.is_dir():
                    try:
                        os.replace(stale, self.roots / stale_name)
                    except OSError:
                        # A degraded restore keeps the journal for a later
                        # attempt rather than discarding old roots.
                        self._fsync_dir(self.roots)
                        return
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            stale_dir.rmdir()
        except OSError:
            pass
        self._fsync_dir(self.roots)
        self._fsync_dir(self.base)

    # ------------------------------------------------------------- seal / scrub

    def seal(self, name):
        name = _name(name)
        target = self.objects / name
        seal_path = self.seals / name
        with self._take_lock():
            try:
                current = self._seal_file(target)
            except FileNotFoundError:
                raise FileNotFoundError(target) from None
            if seal_path.exists():
                stored = self._load_seal(seal_path)
                if (stored['length'] == current['length']
                        and stored['hashes'] == current['hashes']):
                    return None
                raise ValueError('sealed object content differs')
            self._atomic_write(seal_path, json.dumps(current))
        return None

    def scrub(self, name):
        name = _name(name)
        target = self.objects / name
        seal_path = self.seals / name
        with self._take_lock():
            if not target.exists():
                raise FileNotFoundError(target)
            if not seal_path.exists():
                raise ValueError('object is not sealed')
            seal = self._load_seal(seal_path)
            bad = self._bad_chunks(target, seal)
            if bad:
                self._quarantine_locked(name, target)
            return tuple(bad)

    # ------------------------------------------------------------------ repair

    def repair(self, name, blocks, *, after_chunk=None):
        name = _name(name)
        target = self.objects / name
        seal_path = self.seals / name
        if after_chunk is not None and not callable(after_chunk):
            raise ValueError('after_chunk must be callable')
        with self._take_lock():
            if not target.exists():
                raise FileNotFoundError(target)
            if not seal_path.exists():
                raise ValueError('object is not sealed')
            if not self._is_quarantined(name):
                raise ValueError('object is not quarantined')
            seal = self._load_seal(seal_path)
            missing = set(self._bad_chunks(target, seal))

        if missing:
            wanted = frozenset(missing)
            try:
                iterator = iter(blocks)
            except TypeError:
                raise ValueError('blocks must be iterable') from None
            with target.open('r+b') as stream:
                assigned = set()
                while missing:
                    try:
                        item = next(iterator)
                    except StopIteration:
                        break
                    index, data = self._block_item(item, seal)
                    if index not in wanted or index in assigned:
                        continue
                    if not self._block_matches(index, data, seal):
                        continue
                    offset = index * CHUNK
                    stream.seek(offset)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                    missing.discard(index)
                    assigned.add(index)
                    if after_chunk is not None:
                        after_chunk(index)
            if missing:
                raise RepairIncomplete(tuple(sorted(missing)))

        self._deliver(name, seal)
        return None

    @staticmethod
    def _block_item(item, seal):
        try:
            index, data = item
        except (TypeError, ValueError):
            raise ValueError('malformed repair block') from None
        if type(index) is not int or index < 0 or index >= len(seal['hashes']):
            raise ValueError('invalid repair block index')
        if not isinstance(data, bytes):
            raise ValueError('repair block data must be bytes')
        return index, data

    @staticmethod
    def _block_matches(index, data, seal):
        expected = _chunk_length(index, seal['length'])
        if len(data) != expected:
            return False
        return hashlib.sha256(data).hexdigest() == seal['hashes'][index]

    def _deliver(self, name, seal):
        target = self.objects / name
        marker = self.quarantine / name
        with self._take_lock():
            if not marker.exists():
                return
            with target.open('rb') as stream:
                if not self._verify_stream(stream, seal):
                    raise ValueError('repaired object failed verification')
            stat = target.stat()
            identity = (stat.st_dev, stat.st_ino)
            for root in self.roots.iterdir():
                alias_path = root / name
                try:
                    alias_stat = alias_path.stat()
                except FileNotFoundError:
                    continue
                if (alias_stat.st_dev, alias_stat.st_ino) != identity:
                    raise ValueError('published alias is not the object')
                with alias_path.open('rb') as alias:
                    if not self._verify_stream(alias, seal):
                        raise ValueError('published alias failed verification')
                    alias_stat = os.fstat(alias.fileno())
                    if (alias_stat.st_dev, alias_stat.st_ino) != identity:
                        raise ValueError('published alias is not the object')
            marker.unlink()
            self._fsync_dir(marker.parent)

    # ---------------------------------------------------------------- checkout

    def _validate_candidates(self, candidates):
        if not isinstance(candidates, (list, tuple)):
            raise ValueError('candidates must be a list or tuple')
        if len(candidates) > MAX_CANDIDATES:
            raise ValueError('too many candidate roots')
        plans = []
        roles = None
        seen_roots = set()
        for candidate in candidates:
            if not isinstance(candidate, (list, tuple)) or len(candidate) != 2:
                raise ValueError('malformed candidate')
            root_name, mapping = candidate
            root_name = _name(root_name)
            if root_name in seen_roots:
                raise ValueError('duplicate candidate root')
            seen_roots.add(root_name)
            if not isinstance(mapping, dict) or not mapping:
                raise ValueError('candidate roles must be a non-empty mapping')
            if len(mapping) > MAX_ROLES:
                raise ValueError('too many roles in candidate')
            files = {}
            for role, filename in mapping.items():
                role = _name(role)
                filename = _name(filename)
                files[role] = filename
            if len(set(files.values())) != len(files):
                raise ValueError('duplicate role filename')
            if roles is None:
                roles = set(files)
            elif set(files) != roles:
                raise ValueError('candidates require different roles')
            plans.append((root_name, files))
        return plans

    @contextmanager
    def checkout(self, candidates):
        plans = self._validate_candidates(candidates)
        handles = None
        selected = None
        try:
            for root_name, files in plans:
                root = self.roots / root_name
                if not root.is_dir():
                    continue
                paths = {}
                usable = True
                for role, filename in files.items():
                    path = root / filename
                    if not path.is_file():
                        usable = False
                        break
                    if not (self.seals / filename).is_file():
                        usable = False
                        break
                    if self._is_quarantined(filename):
                        usable = False
                        break
                    paths[role] = path
                if not usable:
                    continue
                opened = {}
                try:
                    for role, path in paths.items():
                        opened[role] = path.open('rb')
                    for role, filename in files.items():
                        seal = self._load_seal(self.seals / filename)
                        if not self._verify_stream(opened[role], seal):
                            usable = False
                            self._quarantine_object(filename,
                                                    self.objects / filename)
                            break
                    if usable:
                        for stream in opened.values():
                            stream.seek(0)
                        handles = opened
                        selected = root_name
                        break
                    for stream in opened.values():
                        stream.close()
                except BaseException:
                    for stream in opened.values():
                        try:
                            stream.close()
                        except Exception:
                            pass
                    raise
            if handles is None:
                raise NoUsableRoot('no candidate root can supply the build')
            yield selected, handles
        finally:
            if handles is not None:
                for stream in handles.values():
                    try:
                        stream.close()
                    except Exception:
                        pass

    # --------------------------------------------------------------- build jobs

    def _job_dir(self, job):
        return self.jobs / job

    def _job_file(self, job):
        return self._job_dir(job) / 'job.json'

    def _load_job(self, job):
        try:
            data = json.loads(self._job_file(job).read_text(encoding='ascii'))
        except FileNotFoundError:
            raise BuildWitnessError('build job does not exist') from None
        except (OSError, ValueError):
            raise BuildWitnessError('malformed build job state') from None
        if (not isinstance(data, dict)
                or data.get('state') not in BUILD_STATES
                or type(data.get('spool')) is not int
                or isinstance(data.get('spool'), bool) or data['spool'] < 0
                or not isinstance(data.get('witnesses'), list)
                or not isinstance(data.get('identity'), (dict, type(None)))):
            raise BuildWitnessError('malformed build job state')
        data.setdefault('product', None)
        data.setdefault('peak', 0)
        data.setdefault('name', None)
        data.setdefault('registration', None)
        data.setdefault('root', None)
        return data

    def _save_job(self, job, data):
        self._atomic_write(self._job_file(job),
                           json.dumps(data, sort_keys=True))

    @staticmethod
    def _valid_job(job):
        return isinstance(job, str) and NAME.fullmatch(job) is not None

    @staticmethod
    def _check_attested(value):
        if not isinstance(value, tuple) or len(value) != 2:
            raise ValueError('attested must be a (length, sha256) tuple')
        length, digest = value
        if (type(length) is not int or isinstance(length, bool)
                or length < 0 or length > MAX_PRODUCT_BYTES):
            raise ValueError('invalid attested product length')
        if not _valid_digest(digest):
            raise ValueError('invalid attested product digest')
        return {'length': length, 'sha256': digest}

    def _open_candidate(self, root_name, files):
        """Open a healthy candidate root, or return None if it cannot serve."""
        root = self.roots / root_name
        if not root.is_dir():
            return None
        for role, filename in files.items():
            path = root / filename
            if (not path.is_file()
                    or not (self.seals / filename).is_file()
                    or self._is_quarantined(filename)):
                return None
        opened = {}
        try:
            for role, filename in files.items():
                opened[role] = (root / filename).open('rb')
            for role, filename in files.items():
                seal = self._load_seal(self.seals / filename)
                if not self._verify_stream(opened[role], seal):
                    self._quarantine_object(filename, self.objects / filename)
                    self._close(opened)
                    return None
            for stream in opened.values():
                stream.seek(0)
            return opened
        except BaseException:
            for stream in opened.values():
                try:
                    stream.close()
                except Exception:
                    pass
            raise

    @staticmethod
    def _close(handles):
        for stream in handles.values():
            try:
                stream.close()
            except Exception:
                pass

    @staticmethod
    def _file_identity(files, handles):
        """Role -> [length, whole-file sha256], read from handle heads."""
        identity = {}
        for role in files:
            stream = handles[role]
            stream.seek(0)
            digest = hashlib.sha256()
            length = 0
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                length += len(chunk)
                digest.update(chunk)
            stream.seek(0)
            identity[role] = [length, digest.hexdigest()]
        return identity

    def _select_inputs(self, plans):
        """First healthy checkout candidate: root, files, handles, identity."""
        for root_name, files in plans:
            handles = self._open_candidate(root_name, files)
            if handles is None:
                continue
            try:
                identity = self._file_identity(files, handles)
            except BaseException:
                self._close(handles)
                raise
            return root_name, files, handles, identity
        raise BuildWitnessError('no candidate root can supply the build')

    @staticmethod
    def _identity_matches(stored, actual):
        if stored is None:
            return True
        try:
            return (tuple((role, stored[role][0], stored[role][1])
                          for role in sorted(stored))
                    == tuple((role, actual[role][0], actual[role][1])
                             for role in sorted(actual)))
        except (TypeError, KeyError, IndexError):
            return False

    def _spool_usage(self, job):
        """Distinct physical bytes currently staged or retained for a job."""
        keys, total = set(), 0
        for folder in ('staging', 'reservoir'):
            directory = self._job_dir(job) / folder
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                try:
                    stat = entry.stat()
                except FileNotFoundError:
                    continue
                if not entry.is_file():
                    continue
                key = (stat.st_dev, stat.st_ino)
                if key in keys:
                    continue
                keys.add(key)
                total += stat.st_size
        return total

    def _note_peak(self, job, data):
        present = self._spool_usage(job)
        if present > data.get('peak', 0):
            data['peak'] = present
        return data['peak']

    def _reservoir(self, job, digest):
        return self._job_dir(job) / 'reservoir' / digest

    def _digest_file(self, path):
        digest = hashlib.sha256()
        length = 0
        with path.open('rb') as stream:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                length += len(chunk)
                digest.update(chunk)
        return length, digest.hexdigest()

    def _verified_product(self, job, data):
        """The retained, re-checked body for the confirmed product, if any."""
        product = data.get('product')
        if not product:
            return None
        path = self._reservoir(job, product['sha256'])
        if not path.is_file():
            return None
        try:
            length, digest = self._digest_file(path)
        except OSError:
            return None
        if length != product['length'] or digest != product['sha256']:
            return None
        return path

    @staticmethod
    def _consume(stream):
        """Hash a one-shot body without retaining it (nothing on disk)."""
        try:
            iterator = iter(stream)
        except TypeError:
            raise ValueError('stream must be iterable') from None
        digest = hashlib.sha256()
        length = 0
        for chunk in iterator:
            if not isinstance(chunk, bytes) or not chunk:
                raise ValueError('malformed build chunk')
            if len(chunk) > CHUNK:
                raise ValueError('build chunk exceeds 64 KiB')
            length += len(chunk)
            if length > MAX_PRODUCT_BYTES:
                raise BuildWitnessError('product exceeds 8 MiB')
            digest.update(chunk)
        return length, digest.hexdigest()

    def _drain(self, job, stream, spool):
        """Spool one-shot body bytes while hashing, under the spool limit."""
        stage = self._job_dir(job) / 'staging' / 'body'
        for leftover in (stage, self._job_dir(job) / 'staging' / 'aside'):
            try:
                leftover.unlink()
            except FileNotFoundError:
                pass
        base = self._spool_usage(job)
        try:
            iterator = iter(stream)
        except TypeError:
            raise ValueError('stream must be iterable') from None
        digest = hashlib.sha256()
        length = 0
        try:
            with stage.open('wb') as sink:
                for chunk in iterator:
                    if not isinstance(chunk, bytes) or not chunk:
                        raise ValueError('malformed build chunk')
                    if len(chunk) > CHUNK:
                        raise ValueError('build chunk exceeds 64 KiB')
                    if length + len(chunk) > MAX_PRODUCT_BYTES:
                        raise BuildWitnessError('product exceeds 8 MiB')
                    if base + length + len(chunk) > spool:
                        raise BuildWitnessError('spool limit exceeded')
                    length += len(chunk)
                    digest.update(chunk)
                    sink.write(chunk)
                sink.flush()
                os.fsync(sink.fileno())
        except BaseException:
            try:
                stage.unlink()
            except FileNotFoundError:
                pass
            raise
        return stage, length, digest.hexdigest()

    @staticmethod
    def _fold_witness(data, entry):
        """Record a witness; two agreeing witnesses confirm the product."""
        data['witnesses'].append(entry)
        if data.get('product') is not None:
            return
        matching = [other for other in data['witnesses']
                    if (other['length'], other['sha256'])
                    == (entry['length'], entry['sha256'])]
        if len(matching) >= BUILD_SUPPORT:
            data['product'] = {'length': entry['length'],
                               'sha256': entry['sha256']}
            data['state'] = BUILD_STATE_CONFIRMED
        else:
            data['state'] = BUILD_STATE_RECORDING

    @staticmethod
    def _supporter(data):
        product = data.get('product')
        if not product:
            return None
        for entry in data['witnesses']:
            if (entry['length'], entry['sha256']) == \
                    (product['length'], product['sha256']):
                return entry['worker']
        return None

    # ------------------------------------------------------------ build: record

    def start_build(self, job, spool_limit):
        if not self._valid_job(job):
            raise ValueError('invalid job name')
        if (type(spool_limit) is not int or isinstance(spool_limit, bool)
                or spool_limit < 0):
            raise ValueError('spool_limit must be a non-negative integer')
        target = self._job_dir(job)
        with self._take_lock():
            if target.exists():
                raise FileExistsError(target)
            active = [entry for entry in self.jobs.iterdir()
                      if entry.is_dir() and NAME.fullmatch(entry.name)]
            if len(active) >= MAX_JOBS:
                raise BuildWitnessError('too many build jobs')
            target.mkdir()
            (target / 'staging').mkdir()
            (target / 'reservoir').mkdir()
            self._save_job(job, {
                'state': BUILD_STATE_NEW, 'spool': spool_limit,
                'identity': None, 'witnesses': [], 'product': None,
                'peak': 0, 'name': None, 'registration': None, 'root': None})

    def record_build(self, job, worker, candidates, *, run=None,
                     attested=None):
        if not self._valid_job(job):
            raise ValueError('invalid job name')
        if not isinstance(worker, str) or not NAME.fullmatch(worker):
            raise ValueError('invalid worker name')
        if run is not None and attested is not None:
            raise ValueError('pass exactly one of run or attested')
        if run is None and attested is None:
            raise ValueError('pass exactly one of run or attested')
        if run is not None and not callable(run):
            raise ValueError('run must be callable')
        witness = None if attested is None else self._check_attested(attested)
        plans = self._validate_candidates(candidates)
        with self._take_lock():
            data = self._load_job(job)
            if data['state'] == BUILD_STATE_COMPLETE:
                raise BuildWitnessError('build job is already complete')
            if any(entry.get('worker') == worker
                   for entry in data['witnesses']):
                raise BuildWitnessError('worker already recorded')
            if len(data['witnesses']) >= MAX_BUILD_WORKERS:
                raise BuildWitnessError('too many build workers')
            _, _, handles, actual = self._select_inputs(plans)
            stage = None
            try:
                if not self._identity_matches(data.get('identity'), actual):
                    raise BuildWitnessError('inputs differ from the witness')
                if run is None:
                    result = (witness['length'], witness['sha256'])
                elif data.get('product') is not None:
                    # The product body is already retained; a further run can
                    # only corroborate or disagree, so never spool it.
                    result = self._consume(run(handles))
                else:
                    # Only one product body fits the spool: drop the body of
                    # an as-yet-unconfirmed earlier witness before spooling.
                    self._clear_unconfirmed(job, data)
                    stage, length, digest = self._drain(
                        job, run(handles), data['spool'])
                    result = (length, digest)
            finally:
                self._close(handles)
            if data.get('identity') is None:
                data['identity'] = actual
            if stage is not None:
                target = self._reservoir(job, result[1])
                if not target.exists():
                    os.replace(stage, target)
                    self._fsync_dir(target.parent)
                else:
                    try:
                        stage.unlink()
                    except FileNotFoundError:
                        pass
                self._note_peak(job, data)
            entry = {'worker': worker, 'length': result[0],
                     'sha256': result[1]}
            self._fold_witness(data, entry)
            # Keep the newest body even before confirmation: a later
            # attestation may confirm it, and the spool admits only one.
            self._clear_unconfirmed(job, data, keep=result[1])
            self._note_peak(job, data)
            self._save_job(job, data)
        return result[0], result[1]

    def _clear_unconfirmed(self, job, data, keep=None):
        """Discard retained bodies that are neither confirmed nor `keep`.

        Unconfirmed bodies are expendable; only the body a future witness may
        confirm has to survive, and the spool limit admits one product.
        """
        product = data.get('product')
        allowed = {product['sha256']} if product is not None else set()
        if keep is not None:
            allowed.add(keep)
        directory = self._job_dir(job) / 'reservoir'
        if not directory.is_dir():
            return
        for entry in directory.iterdir():
            if not entry.is_file() or entry.name in allowed:
                continue
            try:
                entry.unlink()
            except FileNotFoundError:
                pass

    # ----------------------------------------------------------- build: finish

    def _object_matches(self, path, seal_path, product):
        if not path.is_file():
            return False
        try:
            if seal_path.is_file():
                seal = self._load_seal(seal_path)
                with path.open('rb') as stream:
                    if not self._verify_stream(stream, seal):
                        return False
            length, digest = self._digest_file(path)
        except (OSError, ValueError):
            return False
        return (length, digest) == (product['length'], product['sha256'])

    def _prospective_usage(self, anchor):
        keys, total = set(), 0
        if anchor is not None:
            stat = anchor.stat()
            keys.add((stat.st_dev, stat.st_ino))
            total += stat.st_size
        for entry in self.roots.glob('*/*'):
            try:
                stat = entry.stat()
            except FileNotFoundError:
                continue
            key = (stat.st_dev, stat.st_ino)
            if key in keys:
                continue
            keys.add(key)
            total += stat.st_size
        return total

    def _reconcile(self, job, data):
        """Recognise a delivery that completed just before process exit."""
        if data['state'] != BUILD_STATE_CONFIRMED:
            return data
        name = data.get('name')
        product = data.get('product')
        if not name or not product:
            return data
        root = self.roots / name
        obj = self.objects / name
        if (root.is_dir() and (root / name).is_file() and obj.is_file()
                and self._object_matches(obj, self.seals / name, product)
                and (root / name).samefile(obj)):
            data['state'] = BUILD_STATE_COMPLETE
            data['root'] = name
            data['registration'] = name
            self._save_job(job, data)
        return data

    def finish_build(self, job, name, candidates, rerun, *,
                     before_publish=None):
        if not self._valid_job(job):
            raise ValueError('invalid job name')
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError('invalid result name')
        if rerun is not None and not callable(rerun):
            raise ValueError('rerun must be callable or None')
        if before_publish is not None and not callable(before_publish):
            raise ValueError('before_publish must be callable or None')
        plans = self._validate_candidates(candidates)
        with self._take_lock():
            data = self._load_job(job)
            data = self._reconcile(job, data)
            if data['state'] == BUILD_STATE_COMPLETE:
                raise BuildWitnessError('build job is already complete')
            if data.get('product') is None:
                raise BuildWitnessError('build witness is not confirmed')
            product = data['product']
            target = self.roots / name
            if target.exists():
                raise FileExistsError(target)
            object_path = self.objects / name
            if object_path.exists():
                # A foreign registration blocks the result name, but a
                # registration this job made just before an exit is reusable.
                leftover = (data.get('registration') == name
                            and self._object_matches(
                                object_path, self.seals / name, product))
                if not leftover:
                    raise FileExistsError(object_path)
            _, _, handles, actual = self._select_inputs(plans)
            try:
                if not self._identity_matches(data.get('identity'), actual):
                    raise BuildWitnessError('inputs differ from the witness')
                body = self._verified_product(job, data)
                if body is None:
                    if rerun is None:
                        raise BuildWitnessError('no usable build product')
                    supporter = self._supporter(data)
                    if supporter is None:
                        raise BuildWitnessError('no supporting worker')
                    stale = self._reservoir(job, product['sha256'])
                    if stale.exists():
                        # A corrupt or unsupported body must not occupy the
                        # spool or stand in for the rerun; park it so a
                        # failed retry changes nothing visible.
                        aside = self._job_dir(job) / 'staging' / 'aside'
                        os.replace(stale, aside)
                    stage, length, digest = self._drain(
                        job, rerun(supporter, handles), data['spool'])
                    if (length, digest) != (product['length'],
                                            product['sha256']):
                        try:
                            stage.unlink()
                        except FileNotFoundError:
                            pass
                        raise BuildWitnessError(
                            'rerun product differs from the witness')
                    target_body = self._reservoir(job, product['sha256'])
                    os.replace(stage, target_body)
                    self._fsync_dir(target_body.parent)
                    body = target_body
            finally:
                self._close(handles)
            self._note_peak(job, data)
            if self._prospective_usage(body) > self.limit:
                raise OverBudget('active root budget exceeded')
            data['name'] = name
            if data.get('registration') is None:
                data['registration'] = name
            self._save_job(job, data)
            if before_publish is not None:
                before_publish()
            root = self._deliver_locked(job, data, name, body, product)
            data['state'] = BUILD_STATE_COMPLETE
            data['root'] = name
            data['registration'] = name
            self._save_job(job, data)
            return root, data['peak']

    def _deliver_locked(self, job, data, name, body, product):
        object_path = self.objects / name
        seal_path = self.seals / name
        created_object = created_seal = False
        target = self.roots / name
        try:
            if object_path.exists():
                if not self._object_matches(object_path, seal_path, product):
                    raise FileExistsError(object_path)
                if not seal_path.is_file():
                    self._atomic_write(seal_path,
                                       json.dumps(self._seal_file(object_path)))
                    created_seal = True
            else:
                if self._prospective_usage(body) > self.limit:
                    raise OverBudget('active root budget exceeded')
                os.link(body, object_path)
                created_object = True
                self._atomic_write(seal_path,
                                   json.dumps(self._seal_file(object_path)))
                created_seal = True
                self._fsync_dir(self.objects)
            with TemporaryDirectory(dir=self.base) as tmp:
                candidate = Path(tmp) / 'root'
                candidate.mkdir()
                os.link(object_path, candidate / name)
                if self._bytes([*self.roots.glob('*/*'),
                                candidate / name]) > self.limit:
                    raise OverBudget('active root budget exceeded')
                candidate.rename(target)
                self._fsync_dir(self.roots)
        except BaseException:
            for path, made in ((seal_path, created_seal),
                               (object_path, created_object)):
                if made:
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
            raise
        return target

    # --------------------------------------------------------- build: checkout

    @contextmanager
    def checkout_build(self, job, candidates):
        if not self._valid_job(job):
            raise ValueError('invalid job name')
        plans = self._validate_candidates(candidates)
        handles = None
        product = None
        selected = None
        try:
            with self._take_lock():
                data = self._reconcile(job, self._load_job(job))
                if data['state'] != BUILD_STATE_COMPLETE:
                    raise BuildWitnessError(
                        'build has no confirmed, delivered product')
                identity = data.get('identity')
                expected = data.get('product')
                name = data.get('name') or data.get('root')
                if (not isinstance(identity, dict)
                        or not isinstance(expected, dict)
                        or not isinstance(name, str)
                        or not NAME.fullmatch(name)):
                    raise BuildWitnessError('build witness is incomplete')
                product_path = self.roots / name / name
                object_path = self.objects / name
                seal_path = self.seals / name
                if not product_path.is_file():
                    raise BuildWitnessError('delivered product is missing')
                if not seal_path.is_file():
                    raise BuildWitnessError('build product is not sealed')
                try:
                    same = product_path.samefile(object_path)
                except FileNotFoundError:
                    same = False
                if not same:
                    raise BuildWitnessError(
                        'delivered product is not the registered object')
                for root_name, files in plans:
                    opened = self._open_candidate(root_name, files)
                    if opened is None:
                        continue
                    try:
                        actual = self._file_identity(files, opened)
                    except BaseException:
                        self._close(opened)
                        raise
                    if not self._identity_matches(identity, actual):
                        self._close(opened)
                        continue
                    handles = opened
                    selected = root_name
                    break
                else:
                    raise BuildWitnessError(
                        'no candidate root matches the build witness')
                seal = self._load_seal(seal_path)
                product = product_path.open('rb')
                if not self._verify_stream(product, seal):
                    raise BuildWitnessError('delivered product failed its seal')
                product.seek(0)
                length, digest = self._digest_file_handle(product)
                product.seek(0)
                if (length, digest) != (expected.get('length'),
                                        expected.get('sha256')):
                    raise BuildWitnessError(
                        'delivered product differs from the witness')
            yield selected, handles, product
        finally:
            if handles is not None:
                self._close(handles)
            if product is not None:
                try:
                    product.close()
                except Exception:
                    pass

    @staticmethod
    def _digest_file_handle(stream):
        digest = hashlib.sha256()
        length = 0
        stream.seek(0)
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            length += len(chunk)
            digest.update(chunk)
        return length, digest.hexdigest()


# ------------------------------------------------------------- cross-library


def _valid_digest(value):
    return isinstance(value, str) and DIGEST_RE.fullmatch(value) is not None


def _validate_manifest(offer):
    if not isinstance(offer, dict) or not offer:
        raise ValueError('offer must be a non-empty mapping')
    if len(offer) > MAX_MANIFEST:
        raise ValueError('offer has too many members')
    declared = {}
    for member, entry in offer.items():
        if not isinstance(member, str) or not NAME.fullmatch(member):
            raise ValueError('invalid offer member name')
        if (not isinstance(entry, tuple) or len(entry) != 2
                or type(entry[0]) is not int
                or isinstance(entry[0], bool)
                or not 0 <= entry[0] <= MAX_OBJECT_BYTES
                or not _valid_digest(entry[1])):
            raise ValueError('malformed offer entry: %r' % (member,))
        digest = entry[1]
        if digest in declared and declared[digest] != entry[0]:
            raise ValueError('same digest declared with different lengths')
        declared[digest] = entry[0]


class Sender:
    """Read-only side of a library that serves sealed objects over a wire."""

    def __init__(self, library):
        if not isinstance(library, Roots):
            raise ValueError('Sender requires a Roots library')
        self._library = library

    def _member_state(self, member):
        """Return (path, length, digest) for a servable member or raise."""
        library = self._library
        if not NAME.fullmatch(member):
            raise TransferError('invalid member name: %r' % (member,))
        seal_path = library.seals / member
        if not seal_path.is_file():
            raise TransferError('member is not sealed: %s' % member)
        if library._is_quarantined(member):
            raise TransferError('member is quarantined: %s' % member)
        path = library.objects / member
        if not path.is_file():
            raise TransferError('member object is missing: %s' % member)
        seal = library._load_seal(seal_path)
        with path.open('rb') as stream:
            if not library._verify_stream(stream, seal):
                raise TransferError('member content does not match seal: %s'
                                    % member)
            digest = hashlib.sha256()
            length = 0
            stream.seek(0)
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                length += len(chunk)
                digest.update(chunk)
        if length != seal['length']:
            raise TransferError('member length mismatch: %s' % member)
        return path, length, digest.hexdigest()

    def offer(self, root):
        library = self._library
        root_name = _name(root)
        root_path = library.roots / root_name
        with library._lock():
            if not root_path.is_dir():
                raise FileNotFoundError(root_path)
            members = sorted(
                entry.name for entry in root_path.iterdir()
                if entry.is_file() and NAME.fullmatch(entry.name))
            manifest = {}
            for member in members:
                _, length, digest = self._member_state(member)
                manifest[member] = (length, digest)
        return manifest

    def send(self, root, member):
        library = self._library
        root_name = _name(root)
        member = _name(member)
        root_path = library.roots / root_name
        with library._lock():
            if not root_path.is_dir():
                raise FileNotFoundError(root_path)
            if not (root_path / member).is_file():
                raise FileNotFoundError(root_path / member)
            path, _, _ = self._member_state(member)

            def stream():
                with path.open('rb') as source:
                    while True:
                        chunk = source.read(CHUNK)
                        if not chunk:
                            return
                        yield chunk

            return stream()


def _invent_name(base, taken):
    stem = base[:60]
    candidate = stem
    counter = 1
    while candidate in taken:
        suffix = '-%d' % counter
        candidate = stem[:64 - len(suffix)] + suffix
        counter += 1
    taken.add(candidate)
    return candidate


def _receive_roots_method(self, name, offer, fetch, *, wire_limit):
    name = _name(name)
    _validate_manifest(offer)
    if not callable(fetch):
        raise ValueError('fetch must be callable')
    if type(wire_limit) is not int or wire_limit < 0:
        raise ValueError('wire_limit must be a non-negative integer')

    target_root = self.roots / name
    members = tuple(sorted(offer))
    with self._take_lock():
        if target_root.exists():
            raise FileExistsError(target_root)

    budget_left = wire_limit
    spooled = {}          # digest -> verified spool Path
    spool_dir = TemporaryDirectory(dir=self.base)
    staging = Path(spool_dir.name)
    try:
        # Empty objects need no wire bytes; create their verified spool now.
        for member in members:
            length, digest = offer[member]
            if length == 0 and digest not in spooled:
                empty_path = staging / digest
                empty_path.write_bytes(b'')
                spooled[digest] = empty_path
        while True:
            with self._take_lock():
                local, pending, mapping = self._receive_plan_locked(
                    offer, members, spooled)
            if not pending:
                try:
                    with self._take_lock():
                        root_path, final = self._receive_commit_locked(
                            name, members, mapping, local, spooled, offer)
                except _RetryReceive:
                    # A reused object proved corrupt and was quarantined;
                    # re-plan and obtain the correct bytes ourselves.
                    continue
                member_map = {
                    member: final[offer[member][1]] for member in members}
                return root_path, member_map

            _member, length, digest = pending[0]
            if length > budget_left:
                raise TransferError('wire budget exhausted')
            budget_left -= length

            # The lock is released here on purpose: another instance may have
            # to run scrub inside this fetch call before the bytes arrive.
            try:
                wire = fetch(digest)
            except TransferError:
                raise
            except Exception as exc:
                raise TransferError('source is unreachable: %r'
                                    % (exc,)) from None
            try:
                iterator = iter(wire)
            except TypeError:
                raise TransferError('fetch did not return an iterable stream')
            spool_path = staging / digest
            received = 0
            hasher = hashlib.sha256()
            try:
                with spool_path.open('wb') as sink:
                    for chunk in iterator:
                        if not isinstance(chunk, bytes) or not chunk:
                            raise TransferError('malformed wire chunk')
                        if len(chunk) > CHUNK:
                            raise TransferError('wire chunk exceeds 64 KiB')
                        received += len(chunk)
                        if received > length:
                            raise TransferError('stream longer than declared')
                        hasher.update(chunk)
                        sink.write(chunk)
                        sink.flush()
                        os.fsync(sink.fileno())
            except TransferError:
                raise
            except Exception as exc:
                raise TransferError('wire stream failed: %r' % (exc,)) from None
            if received != length or hasher.hexdigest() != digest:
                raise TransferError('wire stream failed verification')
            spooled[digest] = spool_path
    finally:
        spool_dir.cleanup()


def _receive_plan_locked(self, offer, members, spooled):
    """Build a reuse/fetch plan from the current on-disk state."""
    verified = {}          # digest -> local registration name
    for entry in sorted(self.objects.iterdir()):
        if not entry.is_file() or not NAME.fullmatch(entry.name):
            continue
        if self._is_quarantined(entry.name):
            continue
        seal_path = self.seals / entry.name
        if not seal_path.is_file():
            continue
        try:
            seal = self._load_seal(seal_path)
        except ValueError:
            continue
        try:
            with entry.open('rb') as stream:
                if not self._verify_stream(stream, seal):
                    continue
                hasher = hashlib.sha256()
                length = 0
                stream.seek(0)
                while True:
                    chunk = stream.read(CHUNK)
                    if not chunk:
                        break
                    length += len(chunk)
                    hasher.update(chunk)
        except OSError:
            continue
        if length != seal['length']:
            continue
        verified.setdefault(hasher.hexdigest(), entry.name)

    mapping = {}
    local = {}
    pending = []
    taken = set(verified.values())
    for member in members:
        length, digest = offer[member]
        if digest in mapping:
            continue
        if digest in verified:
            local_name = verified[digest]
            mapping[digest] = local_name
            local[digest] = local_name
        elif digest in spooled:
            mapping[digest] = _invent_name(member, taken)
        else:
            pending.append((member, length, digest))

    # Every still-pending digest needs its own fresh registration slot.
    if len(taken) + len(pending) > MAX_REGISTRY_OBJECTS:
        raise OverBudget('registry object limit exceeded')

    # Inode-byte pre-check: current active union plus distinct new payloads.
    local_digests = set(local)
    new_bytes = 0
    counted = set()
    for member in members:
        length, digest = offer[member]
        if digest not in local_digests and digest not in counted:
            counted.add(digest)
            new_bytes += length
    if self._usage_locked() + new_bytes > self.limit:
        raise OverBudget('active root budget exceeded')
    return local, pending, mapping


def _receive_commit_locked(self, root_name, members, mapping, local,
                           spooled, offer):
    """Re-verify everything under the lock and publish the new root.

    Any failure leaves the registry, seals, roots and usage unchanged apart
    from quarantine markers that other code is entitled to retain.
    """
    target_root = self.roots / root_name
    if target_root.exists():
        raise FileExistsError(target_root)

    final = {}                 # digest -> registration name
    created = []               # (object_path, seal_path) created here
    try:
        for member in members:
            length, digest = offer[member]
            if digest in final:
                continue
            if digest in local:
                local_name = local[digest]
                path = self.objects / local_name
                if not path.is_file() or self._is_quarantined(local_name):
                    # Another instance already isolated it: recover via wire.
                    raise _RetryReceive(local_name)
                seal_path = self.seals / local_name
                if not seal_path.is_file():
                    raise _RetryReceive(local_name)
                seal = self._load_seal(seal_path)
                with path.open('rb') as stream:
                    if not self._verify_stream(stream, seal):
                        self._quarantine_locked(local_name, path)
                        raise _RetryReceive(local_name)
                final[digest] = local_name
                continue

            target_name = mapping[digest]
            target_path = self.objects / target_name
            if target_path.exists():
                # Same name, different content: keep the old registration and
                # invent a distinct one for the incoming content.
                target_name = _invent_name(
                    target_name,
                    set(p.name for p in self.objects.iterdir()))
                target_path = self.objects / target_name
            source = spooled.get(digest)
            if source is None or not source.is_file():
                raise TransferError('verified payload is missing: %s'
                                    % target_name)
            os.link(source, target_path)
            seal = self._seal_file(target_path)
            seal_path = self.seals / target_name
            self._atomic_write(seal_path, json.dumps(seal))
            created.append((target_path, seal_path))
            final[digest] = target_name

        if len([p for p in self.objects.iterdir() if p.is_file()]) > \
                MAX_REGISTRY_OBJECTS:
            raise OverBudget('registry object limit exceeded')

        with TemporaryDirectory(dir=self.base) as tmp:
            candidate = Path(tmp) / 'root'
            candidate.mkdir()
            member_paths = []
            linked = set()
            for member in members:
                digest = offer[member][1]
                if digest in linked:
                    continue
                linked.add(digest)
                target_name = final[digest]
                os.link(self.objects / target_name,
                        candidate / target_name)
                member_paths.append(candidate / target_name)
            if self._bytes([*self.roots.glob('*/*'),
                            *member_paths]) > self.limit:
                raise OverBudget('active root budget exceeded')
            candidate.rename(target_root)
            self._fsync_dir(self.roots)
    except BaseException:
        # Roll back anything this commit created. Pre-existing registrations,
        # seals and quarantine markers are deliberately left untouched.
        for object_path, seal_path in created:
            try:
                object_path.unlink()
            except FileNotFoundError:
                pass
            try:
                seal_path.unlink()
            except FileNotFoundError:
                pass
        try:
            if target_root.exists() and not target_root.is_dir():
                target_root.unlink()
        except OSError:
            pass
        raise
    return target_root, final


Roots.receive = _receive_roots_method
Roots._receive_plan_locked = _receive_plan_locked
Roots._receive_commit_locked = _receive_commit_locked
