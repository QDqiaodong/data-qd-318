"""Publish build roots under a logical byte budget for hard-linked files."""
import fcntl
import os
import re
import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory


NAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')


class OverBudget(ValueError):
    pass


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('invalid root or object name')
    return value


class Roots:
    def __init__(self, directory, limit):
        if type(limit) is not int or limit < 0:
            raise ValueError('invalid byte limit')
        self.base = Path(directory)
        self.objects, self.roots = self.base / 'objects', self.base / 'roots'
        self.objects.mkdir(parents=True, exist_ok=True)
        self.roots.mkdir(exist_ok=True)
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
