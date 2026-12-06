import hashlib
import os
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from roots import (CHUNK, OverBudget, Roots, Sender, TransferError,
                    _validate_manifest)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_source(path):
    library = Roots(path, 1 << 20)
    library.register('compiler', b'ABCD')
    library.register('compiler-copy', b'ABCD')
    library.register('library', b'12345')
    for name in ('compiler', 'compiler-copy', 'library'):
        library.seal(name)
    library.publish('toolchain', ['compiler', 'compiler-copy', 'library'])
    return library


def build_receiver(path, limit=16):
    library = Roots(path, limit)
    library.register('cc-local', b'ABCD')
    library.seal('cc-local')
    library.publish('cache', ['cc-local'])
    library.register('compiler', b'old')
    library.seal('compiler')
    library.publish('existing', ['compiler'])
    return library


def make_fetch(source_library, calls, *, corrupt_last=False, gate=None,
               on_library=None):
    sender = Sender(source_library)
    offer = sender.offer('toolchain')

    def fetch(digest):
        if digest in calls:
            raise AssertionError('digest fetched twice: %s' % digest)
        calls.add(digest)
        member = next(name for name, (_, d) in offer.items() if d == digest)
        stream = sender.send('toolchain', member)
        chunks = list(stream)
        if gate is not None and member == 'library':
            # Let the driver corrupt + scrub before bytes are supplied.
            gate.wait()
        if corrupt_last and member == 'library':
            data = b''.join(chunks)
            broken = data[:-1] + bytes((data[-1] ^ 0xFF,))
            chunks = [broken]
        return iter(chunks)

    return fetch


class AcceptanceTests(unittest.TestCase):
    def test_normal_receive_reuses_local_inode_and_only_fetches_new_bytes(self):
        with TemporaryDirectory() as src_dir, TemporaryDirectory() as rcv_dir:
            source = build_source(src_dir)
            receiver = build_receiver(rcv_dir)
            offer = Sender(source).offer('toolchain')
            calls = set()
            fetch = make_fetch(source, calls)

            root, mapping = receiver.receive(
                'toolchain', offer, fetch, wire_limit=64)
            self.assertEqual(set(calls), {sha(b'12345')})

            # Both compiler source names map onto the existing registration.
            self.assertEqual(mapping['compiler'], 'cc-local')
            self.assertEqual(mapping['compiler-copy'], 'cc-local')
            self.assertEqual(mapping['library'], 'library')

            # Real hard links, same inode for both compiler names.
            cc = root / 'cc-local'
            self.assertTrue(cc.samefile(receiver.objects / 'cc-local'))
            lib = root / 'library'
            self.assertTrue(lib.samefile(receiver.objects / 'library'))
            self.assertEqual(cc.stat().st_ino,
                             (receiver.roots / 'cache' / 'cc-local')
                             .stat().st_ino)

            # The pre-existing different-content compiler is untouched.
            self.assertEqual(
                (receiver.roots / 'existing' / 'compiler').read_bytes(),
                b'old')
            self.assertEqual(receiver.usage(), 12)

            # checkout can read the shared compiler file and the library.
            with receiver.checkout(
                    [('toolchain', {'a': mapping['compiler'],
                                    'c': mapping['library']})]) as (rn, h):
                self.assertEqual(rn, 'toolchain')
                self.assertEqual(h['a'].read(), b'ABCD')
                self.assertEqual(h['c'].read(), b'12345')
            # Both source names resolve to the same readable target file.
            self.assertEqual(
                (root / mapping['compiler']).read_bytes(), b'ABCD')
            self.assertEqual(
                (root / mapping['compiler-copy']).read_bytes(), b'ABCD')

    def test_scrub_during_delivery_is_recovered_from_source(self):
        with TemporaryDirectory() as src_dir, TemporaryDirectory() as rcv_dir:
            source = build_source(src_dir)
            receiver = build_receiver(rcv_dir)
            offer = Sender(source).offer('toolchain')

            gate = threading.Event()
            calls = set()

            def fetch(digest):
                if digest in calls:
                    raise AssertionError('digest fetched twice: %s' % digest)
                calls.add(digest)
                if digest == sha(b'12345'):
                    # Corrupt the would-be reused object, then let an
                    # independent instance confirm the quarantine.
                    target = receiver.objects / 'cc-local'
                    data = target.read_bytes()
                    target.write_bytes(b'EFGH')
                    other = Roots(rcv_dir, 16)
                    self.assertEqual(other.scrub('cc-local'), (0,))
                    gate.set()
                    sender = Sender(source)
                    return sender.send('toolchain', 'library')
                sender = Sender(source)
                member = next(n for n, (_, d) in offer.items()
                              if d == digest)
                return sender.send('toolchain', member)

            root, mapping = receiver.receive(
                'toolchain', offer, fetch, wire_limit=9)

            # Both digests cross the wire exactly once: library 5 + compiler 4.
            self.assertEqual(calls, {sha(b'12345'), sha(b'ABCD')})

            # A fresh verified inode backs the compiler content now.
            new_cc = receiver.objects / mapping['compiler']
            self.assertEqual(mapping['compiler'], mapping['compiler-copy'])
            self.assertTrue((root / mapping['compiler']).samefile(new_cc))
            self.assertEqual(new_cc.read_bytes(), b'ABCD')
            self.assertEqual(
                (root / mapping['library']).read_bytes(), b'12345')

            # The original registration stays quarantined; old root preserved.
            self.assertTrue((receiver.quarantine / 'cc-local').exists())
            self.assertEqual(
                (receiver.roots / 'existing' / 'compiler').read_bytes(),
                b'old')
            self.assertEqual(receiver.usage(), 16)

            with receiver.checkout(
                    [('toolchain', {'a': mapping['compiler'],
                                    'c': mapping['library']})]) as (rn, h):
                self.assertEqual(h['a'].read(), b'ABCD')
                self.assertEqual(h['c'].read(), b'12345')

    def test_bad_stream_leaves_library_unchanged(self):
        with TemporaryDirectory() as src_dir, TemporaryDirectory() as rcv_dir:
            source = build_source(src_dir)
            receiver = build_receiver(rcv_dir)
            before_roots = sorted(p.name for p in receiver.roots.iterdir())
            before_objects = sorted(p.name for p in receiver.objects.iterdir())
            before_usage = receiver.usage()

            offer = Sender(source).offer('toolchain')
            calls = set()
            fetch = make_fetch(source, calls, corrupt_last=True)
            with self.assertRaises(TransferError):
                receiver.receive('toolchain', offer, fetch, wire_limit=64)

            self.assertFalse((receiver.roots / 'toolchain').exists())
            self.assertEqual(
                sorted(p.name for p in receiver.roots.iterdir()),
                before_roots)
            self.assertEqual(
                sorted(p.name for p in receiver.objects.iterdir()),
                before_objects)
            self.assertEqual(receiver.usage(), before_usage)

    def test_bad_stream_from_initial_library_keeps_state(self):
        # Rebuild the initial libraries, then damage/quarantine the local
        # reusable object so the bad library body must cross the wire.
        with TemporaryDirectory() as src_dir, TemporaryDirectory() as rcv_dir:
            source = build_source(src_dir)
            receiver = build_receiver(rcv_dir)
            (receiver.objects / 'cc-local').write_bytes(b'EFGH')
            Roots(rcv_dir, 16).scrub('cc-local')

            roots_before = sorted(p.name for p in receiver.roots.iterdir())
            objects_before = sorted(p.name for p in
                                    receiver.objects.iterdir())
            usage_before = receiver.usage()

            offer = Sender(source).offer('toolchain')
            bad_calls = set()
            bad_fetch = make_fetch(source, bad_calls, corrupt_last=True)
            with self.assertRaises(TransferError):
                receiver.receive('redo', offer, bad_fetch, wire_limit=64)

            self.assertFalse((receiver.roots / 'redo').exists())
            self.assertEqual(
                sorted(p.name for p in receiver.roots.iterdir()),
                roots_before)
            self.assertEqual(
                sorted(p.name for p in receiver.objects.iterdir()),
                objects_before)
            self.assertEqual(receiver.usage(), usage_before)
            self.assertTrue((receiver.quarantine / 'cc-local').exists())
            # Only the compiler body was fetched before the bad library.
            self.assertEqual(bad_calls, {sha(b'ABCD'), sha(b'12345')})


class WireAndValidationTests(unittest.TestCase):
    def setUp(self):
        self._src = TemporaryDirectory()
        self._rcv = TemporaryDirectory()
        self.source = build_source(self._src.name)
        self.receiver = build_receiver(self._rcv.name)
        self.offer = Sender(self.source).offer('toolchain')

    def tearDown(self):
        self._src.cleanup()
        self._rcv.cleanup()

    def test_wire_limit_precharge_blocks_request(self):
        calls = set()
        fetch = make_fetch(self.source, calls)
        before_objects = sorted(p.name for p in
                                self.receiver.objects.iterdir())
        before_usage = self.receiver.usage()
        with self.assertRaises(TransferError):
            self.receiver.receive('toolchain', self.offer, fetch,
                                  wire_limit=4)
        self.assertEqual(calls, set())
        self.assertFalse((self.receiver.roots / 'toolchain').exists())
        self.assertEqual(
            sorted(p.name for p in self.receiver.objects.iterdir()),
            before_objects)
        self.assertEqual(self.receiver.usage(), before_usage)

    def test_stream_longer_than_declared_is_bad(self):
        def fetch(digest):
            return iter([b'12345', b'EXTRA'])
        with self.assertRaises(TransferError):
            self.receiver.receive('toolchain', self.offer, fetch,
                                  wire_limit=100)
        self.assertEqual(self.receiver.usage(), 7)

    def test_root_name_collision_raises_file_exists(self):
        calls = set()
        fetch = make_fetch(self.source, calls)
        with self.assertRaises(FileExistsError):
            self.receiver.receive('cache', self.offer, fetch, wire_limit=64)
        self.assertEqual(calls, set())

    def test_invalid_offer_shapes_raise_value_error(self):
        good = {'a': (1, sha(b'x'))}
        bad_offers = [
            {},
            {'a': (1, 'ABC')},
            {'a': (-1, sha(b'x'))},
            {'a': (1, sha(b'x').upper())},
            {'a': (1.0, sha(b'x'))},
            {'Bad/Name': (1, sha(b'x'))},
            [('a', (1, sha(b'x')))],
        ]
        for bad in bad_offers:
            with self.assertRaises(ValueError):
                _validate_manifest(bad)
        # Conflicting lengths for one digest.
        with self.assertRaises(ValueError):
            _validate_manifest({
                'a': (1, sha(b'x')),
                'b': (2, sha(b'x')),
            })

    def test_invalid_wire_limit(self):
        fetch = make_fetch(self.source, set())
        for limit in (-1, 1.5, True, '9'):
            with self.assertRaises(ValueError):
                self.receiver.receive('toolchain', self.offer, fetch,
                                      wire_limit=limit)

    def test_offer_too_large(self):
        big = {'m%02d' % i: (0, sha(bytes([i]))) for i in range(33)}
        with self.assertRaises(ValueError):
            _validate_manifest(big)

    def test_sender_rejects_unknown_root_and_unsealed_member(self):
        sender = Sender(self.source)
        with self.assertRaises(FileNotFoundError):
            sender.offer('ghost')
        self.source.register('loose', b'loose')
        self.source.publish('loose-root', ['loose'])
        with self.assertRaises(TransferError):
            sender.offer('loose-root')
        with self.assertRaises(TransferError):
            sender.send('loose-root', 'loose')

    def test_empty_object_uses_no_wire_budget(self):
        self.source.register('blank', b'')
        self.source.seal('blank')
        self.source.publish('blank-root', ['blank'])
        offer = Sender(self.source).offer('blank-root')
        self.assertEqual(offer['blank'], (0, sha(b'')))
        calls = set()

        def fetch(digest):
            calls.add(digest)
            return iter([])

        with TemporaryDirectory() as empty_rcv:
            library = Roots(empty_rcv, 1 << 20)
            root, mapping = library.receive('r', offer, fetch, wire_limit=0)
            self.assertEqual(calls, set())
            self.assertEqual((root / mapping['blank']).read_bytes(), b'')
            self.assertEqual(mapping, {'blank': 'blank'})

    def test_over_budget_changes_nothing(self):
        with TemporaryDirectory() as tight_dir:
            tight = build_receiver(tight_dir, limit=9)
            before = sorted(p.name for p in tight.objects.iterdir())
            fetch = make_fetch(self.source, set())
            with self.assertRaises(OverBudget):
                tight.receive('toolchain', self.offer, fetch, wire_limit=64)
            self.assertFalse((tight.roots / 'toolchain').exists())
            self.assertEqual(
                sorted(p.name for p in tight.objects.iterdir()), before)


if __name__ == '__main__':
    unittest.main()
