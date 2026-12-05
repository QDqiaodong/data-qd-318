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


class OverBudget(ValueError):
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


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('invalid root or object name')
    return value


def _chunk_length(index, length):
    return min(CHUNK, length - index * CHUNK)


class Roots:
    def __init__(self, directory, limit):
        if type(limit) is not int or limit < 0:
            raise ValueError('invalid byte limit')
        self.base = Path(directory)
        self.objects, self.roots = self.base / 'objects', self.base / 'roots'
        self.seals = self.base / 'seals'
        self.quarantine = self.base / 'quarantine'
        self.objects.mkdir(parents=True, exist_ok=True)
        self.roots.mkdir(exist_ok=True)
        self.seals.mkdir(exist_ok=True)
        self.quarantine.mkdir(exist_ok=True)
        with self._lock():
            policy = self.base / 'limit'
            if not policy.exists():
                policy.write_text(str(limit), encoding='ascii')
            if policy.read_text(encoding='ascii') != str(limit):
                raise ValueError('limit differs from the stored policy')
        self.limit = limit

    @contextmanager
    def _lock(self):
        with (self.base / 'lock').open('a+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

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
        with self._lock():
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
        with self._lock(), TemporaryDirectory(dir=self.base) as tmp:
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
        with self._lock():
            return self._bytes(self.roots.glob('*/*'))

    def publish(self, name, objects):
        target = self.roots / _name(name)
        paths = tuple(self.objects / _name(key) for key in objects)
        if not paths or len(set(paths)) != len(paths):
            raise ValueError('expected distinct objects')
        with self._lock():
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
        with self._lock(), TemporaryDirectory(dir=self.base) as tmp:
            target = Path(tmp) / 'retired'
            (self.roots / _name(name)).rename(target)
            shutil.rmtree(target)

    # ------------------------------------------------------------- seal / scrub

    def seal(self, name):
        name = _name(name)
        target = self.objects / name
        seal_path = self.seals / name
        with self._lock():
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
        with self._lock():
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
        with self._lock():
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
        with self._lock():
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
