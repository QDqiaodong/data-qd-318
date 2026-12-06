import hashlib
import os
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from roots import BuildWitnessError, CHUNK, OverBudget, Roots

HERE = str(Path(__file__).resolve().parent)
BASE = [('base', {'cc': 'cc-base'})]
OTHER = [('other', {'cc': 'cc-other'})]
BOTH = [('other', {'cc': 'cc-other'}), ('base', {'cc': 'cc-base'})]


def block(seed):
    return hashlib.sha256(seed).digest() * (CHUNK // 32)


def shared_payload(last):
    """Three 64 KiB blocks: the first two shared, the last distinct."""
    return [block(b'one'), block(b'two'), block(last)]


def whole(chunks):
    return b''.join(chunks)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture(path, limit=1 << 20):
    roots = Roots(path, limit)
    roots.register('cc-base', b'BASE-INPUT')
    roots.register('cc-other', b'OTHER-INPUT')
    roots.seal('cc-base')
    roots.seal('cc-other')
    roots.publish('base', ['cc-base'])
    roots.publish('other', ['cc-other'])
    return roots


CHILD = textwrap.dedent('''
    import os, sys
    sys.path.insert(0, sys.argv[1])
    from roots import Roots, CHUNK
    db, payload = sys.argv[2], sys.argv[3]
    data = open(payload, 'rb').read()
    chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
    mode = os.getenv('MODE', 'exit')
    calls = []

    def rerun(worker, inputs):
        calls.append(worker)
        assert worker == 'west', worker
        return iter(chunks)

    def before():
        # Nothing may be published yet, and the body must be recoverable.
        assert not os.path.exists(os.path.join(db, 'roots', 'delivered'))
        assert not os.path.exists(os.path.join(db, 'objects', 'delivered'))
        os._exit(31)

    roots = Roots(db, 1 << 20)
    runner = None if mode == 'retry' else rerun
    callback = None if mode == 'retry' else before
    roots.finish_build('job', 'delivered',
                       [('base', {'cc': 'cc-base'})], runner,
                       before_publish=callback)
''')


class WitnessScenarioTests(unittest.TestCase):
    A = shared_payload(b'A-last')
    B = shared_payload(b'B-last')

    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)

    def tearDown(self):
        self._temp.cleanup()

    def test_disagreement_cannot_deliver_then_reopen_confirms(self):
        A, B = self.A, self.B
        self.assertEqual(A[:2], B[:2])
        spool = 4 * CHUNK
        self.roots.start_build('job', spool)
        self.assertEqual(self.roots.record_build(
            'job', 'east', BASE, run=lambda handles: iter(A)),
            (len(whole(A)), sha(whole(A))))
        self.assertEqual(self.roots.record_build(
            'job', 'west', BASE, run=lambda handles: iter(B)),
            (len(whole(B)), sha(whole(B))))
        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'delivered', BASE, None)
        self.assertFalse((self.roots.roots / 'delivered').exists())

        reopened = Roots(self.temp, 1 << 20)
        reopened.record_build('job', 'north', BASE,
                              attested=(len(whole(B)), sha(whole(B))))
        # Reopen preserved the witnesses: a third B attestation confirms it.
        with reopened.checkout(BOTH) as (name, handles):
            self.assertEqual(name, 'other')
            self.assertEqual(handles['cc'].read(), b'OTHER-INPUT')

        helper = self.temp / 'child.py'
        helper.write_text(CHILD)
        payload = self.temp / 'B.bin'
        payload.write_bytes(whole(B))
        first = subprocess.run(
            [sys.executable, '-I', str(helper), HERE, str(self.temp),
             str(payload)], capture_output=True)
        self.assertEqual(first.returncode, 31, first.stderr.decode())

        fresh = Roots(self.temp, 1 << 20)
        self.assertFalse((fresh.roots / 'delivered').exists())
        self.assertFalse((fresh.objects / 'delivered').exists())
        self.assertFalse((fresh.seals / 'delivered').exists())
        self.assertEqual(fresh.usage(), 21)  # base + other inputs only
        with self.assertRaises(BuildWitnessError):
            with fresh.checkout_build('job', BASE):
                pass

        second = subprocess.run(
            [sys.executable, '-I', str(helper), HERE, str(self.temp),
             str(payload)], env=dict(os.environ, MODE='retry'),
            capture_output=True)
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        root = fresh.roots / 'delivered'
        self.assertEqual((root / 'delivered').read_bytes(), whole(B))
        self.assertTrue((root / 'delivered').samefile(
            fresh.objects / 'delivered'))
        with fresh.checkout_build('job', BASE) as (name, handles, product):
            self.assertEqual(name, 'base')
            self.assertEqual(product.read(), whole(B))
            self.assertEqual(handles['cc'].read(), b'BASE-INPUT')
        with self.assertRaises(BuildWitnessError):
            with fresh.checkout_build('job', OTHER):
                pass

    def test_peak_never_exceeds_spool_and_tracks_delivery(self):
        B = self.B
        spool = 4 * CHUNK
        self.roots.start_build('job', spool)
        self.roots.record_build('job', 'east', BASE, run=lambda h: iter(B))
        self.roots.record_build('job', 'west', BASE, run=lambda h: iter(B))
        path, peak = self.roots.finish_build('job', 'delivered', BASE, None)
        self.assertLessEqual(peak, spool)
        self.assertEqual(peak, len(whole(B)))
        self.assertEqual((path / 'delivered').read_bytes(), whole(B))

    def test_oversized_chunk_is_refused(self):
        self.roots.start_build('job', 1 << 20)
        with self.assertRaises(ValueError):
            self.roots.record_build('job', 'east', BASE,
                                    run=lambda h: iter([b'x' * (CHUNK + 1)]))
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'east', BASE,
                                    run=lambda h: iter([b'x' * CHUNK] * 300))
        self.assertEqual(self.roots._spool_usage('job'), 0)


class AttestedAndRerunTests(unittest.TestCase):
    B = shared_payload(b'B-last')
    A = shared_payload(b'A-last')

    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)
        self.roots.start_build('job', 4 * CHUNK)

    def tearDown(self):
        self._temp.cleanup()

    def confirm(self):
        target = (len(whole(self.B)), sha(whole(self.B)))
        self.roots.record_build('job', 'east', BASE, attested=target)
        self.roots.record_build('job', 'west', BASE, attested=target)

    def test_attested_confirmations_require_one_rerun(self):
        self.confirm()
        calls = []

        def rerun(worker, handles):
            calls.append(worker)
            return iter(self.B)

        path, peak = self.roots.finish_build('job', 'delivered', BASE, rerun)
        self.assertEqual(calls, ['east'])
        self.assertLessEqual(peak, 4 * CHUNK)
        with self.roots.checkout_build('job', BASE) as (name, handles, product):
            self.assertEqual(name, 'base')
            self.assertEqual(product.read(), whole(self.B))
            self.assertEqual(handles['cc'].read(), b'BASE-INPUT')

    def test_wrong_root_is_refused_before_rerun(self):
        self.confirm()
        calls = []
        before = self.roots.usage()

        def rerun(worker, handles):
            calls.append(worker)
            return iter(self.B)

        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'delivered', OTHER, rerun)
        self.assertEqual(calls, [])
        self.assertFalse((self.roots.roots / 'delivered').exists())
        self.assertFalse((self.roots.objects / 'delivered').exists())
        self.assertEqual(self.roots.usage(), before)

    def test_rerun_mismatch_is_refused_without_leaving_artifacts(self):
        self.confirm()
        before = self.roots.usage()
        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'delivered', BASE,
                                    lambda worker, handles: iter(self.A))
        self.assertFalse((self.roots.roots / 'delivered').exists())
        self.assertFalse((self.roots.objects / 'delivered').exists())
        self.assertEqual(self.roots.usage(), before)
        # The retained verified body still lets a correct retry succeed.
        self.roots.finish_build('job', 'delivered', BASE,
                                lambda worker, handles: iter(
                                    shared_payload(b'B-last')))
        with self.roots.checkout_build('job', BASE) as (name, handles, product):
            self.assertEqual(product.read(), whole(self.B))

    def test_checkout_build_prefers_the_witness_matching_root(self):
        self.confirm()
        self.roots.finish_build('job', 'delivered', BASE,
                                lambda worker, handles: iter(
                                    shared_payload(b'B-last')))
        with self.roots.checkout(BOTH) as (name, handles):
            self.assertEqual(name, 'other')
            self.assertEqual(handles['cc'].read(), b'OTHER-INPUT')
        with self.roots.checkout_build('job', BOTH) as (name, handles, product):
            self.assertEqual(name, 'base')
            self.assertEqual(product.read(), whole(self.B))
        with self.assertRaises(BuildWitnessError):
            with self.roots.checkout_build('job', OTHER):
                pass


class GuardTests(unittest.TestCase):
    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)
        self.target = (len(whole(shared_payload(b'B-last'))),
                       sha(whole(shared_payload(b'B-last'))))

    def tearDown(self):
        self._temp.cleanup()

    def test_duplicate_and_overcount_workers_are_refused(self):
        self.roots.start_build('job', 1 << 20)
        self.roots.record_build('job', 'w1', BASE, attested=self.target)
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'w1', BASE, attested=self.target)
        self.roots.record_build('job', 'w2', BASE, attested=self.target)
        self.roots.record_build('job', 'w3', BASE, attested=self.target)
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'w4', BASE, attested=self.target)

    def test_input_mismatch_is_refused(self):
        self.roots.start_build('job', 1 << 20)
        payload = whole(shared_payload(b'X'))
        witness = (len(payload), sha(payload))
        self.roots.record_build('job', 'w1', BASE, attested=witness)
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'w2', OTHER, attested=witness)

    def test_sealed_input_must_verify_before_run(self):
        self.roots.start_build('job', 1 << 20)
        target = self.roots.objects / 'cc-base'
        data = bytearray(target.read_bytes())
        data[0] ^= 0xFF
        target.write_bytes(bytes(data))
        called = []
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'w1', BASE, run=lambda h: (
                called.append(1) or iter([])))
        self.assertEqual(called, [])
        self.assertTrue((self.roots.quarantine / 'cc-base').exists())

    def test_all_three_witnesses_agree_then_recording_stops(self):
        self.roots.start_build('job', 1 << 20)
        self.roots.record_build('job', 'w1', BASE, attested=self.target)
        self.roots.record_build('job', 'w2', BASE, attested=self.target)
        path, _ = self.roots.finish_build(
            'job', 'delivered', BASE,
            lambda worker, handles: iter(shared_payload(b'B-last')))
        self.assertEqual((path / 'delivered').read_bytes(),
                         whole(shared_payload(b'B-last')))
        with self.assertRaises(BuildWitnessError):
            self.roots.record_build('job', 'w3', BASE, attested=self.target)
        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'again', BASE, None)
        self.assertFalse((self.roots.roots / 'again').exists())

    def test_names_collide_and_arguments_are_validated(self):
        self.roots.start_build('job', 1 << 20)
        with self.assertRaises(FileExistsError):
            self.roots.start_build('job', 1 << 20)
        for bad in (-1, True, 1.5, '9'):
            with self.assertRaises(ValueError):
                self.roots.start_build('other-job', bad)
        for bad in ('Bad', '', 'j' * 65, None):
            with self.assertRaises(ValueError):
                self.roots.start_build(bad, 0)
        with self.assertRaises(ValueError):
            self.roots.record_build('job', 'w', BASE)
        with self.assertRaises(ValueError):
            self.roots.record_build('job', 'w', BASE, run=iter([]),
                                    attested=(0, sha(b'')))
        self.roots.record_build('job', 'w1', BASE, attested=self.target)
        self.roots.record_build('job', 'w2', BASE, attested=self.target)
        with self.assertRaises(FileExistsError):
            self.roots.finish_build('job', 'base', BASE,
                                    lambda worker, handles: iter(
                                    shared_payload(b'B-last')))
        self.roots.finish_build('job', 'delivered', BASE,
                                lambda worker, handles: iter(
                                    shared_payload(b'B-last')))
        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'delivered', BASE, None)
        with self.assertRaises(BuildWitnessError):
            self.roots.finish_build('job', 'again', BASE, None)
        self.assertFalse((self.roots.roots / 'again').exists())
        with self.assertRaises(BuildWitnessError):
            with self.roots.checkout_build('absent', BASE):
                pass
        with self.assertRaises(ValueError):
            with self.roots.checkout_build('job', [('base', {})]):
                pass

    def test_job_cap(self):
        for index in range(16):
            self.roots.start_build('job%02d' % index, 0)
        with self.assertRaises(BuildWitnessError):
            self.roots.start_build('seventeenth', 0)

    def test_overbudget_delivery_leaves_no_artifacts(self):
        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        tight = fixture(other.name, limit=21)
        tight.start_build('job', 4 * CHUNK)
        tight.record_build('job', 'w1', BASE,
                           run=lambda h: iter(shared_payload(b'B-last')))
        tight.record_build('job', 'w2', BASE,
                           attested=self.target)
        before = tight.usage()
        with self.assertRaises(OverBudget):
            tight.finish_build('job', 'delivered', BASE, None)
        self.assertFalse((tight.roots / 'delivered').exists())
        self.assertFalse((tight.objects / 'delivered').exists())
        self.assertFalse((tight.seals / 'delivered').exists())
        self.assertEqual(tight.usage(), before)

    def test_recorded_metadata_is_insulated_from_callers(self):
        self.roots.start_build('job', 1 << 20)
        snapshot = {name: self.roots.objects.joinpath(name).read_bytes()
                    for name in ('cc-base', 'cc-other')}
        self.roots.record_build('job', 'w1', BASE, attested=self.target)
        self.roots.record_build('job', 'w2', BASE, attested=self.target)
        self.roots.finish_build('job', 'delivered', BASE,
                                lambda worker, handles: iter(
                                    shared_payload(b'B-last')))
        for name, data in snapshot.items():
            self.assertEqual((self.roots.objects / name).read_bytes(), data)
        self.assertEqual(self.roots.usage(),
                         sum(len(v) for v in snapshot.values())
                         + len(whole(shared_payload(b'B-last'))))
        self.assertEqual(
            (self.roots.roots / 'base' / 'cc-base').read_bytes(), b'BASE-INPUT')




class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)
        self.roots.start_build('job', 4 * CHUNK)
        self.B = shared_payload(b'B-last')
        target = (len(whole(self.B)), sha(whole(self.B)))
        self.roots.record_build('job', 'w1', BASE, attested=target)
        self.roots.record_build('job', 'w2', BASE, attested=target)

    def tearDown(self):
        self._temp.cleanup()

    def deliver(self):
        return self.roots.finish_build(
            'job', 'delivered', BASE,
            lambda worker, handles: iter(self.B))

    def test_checkout_build_rejects_a_tampered_product(self):
        self.deliver()
        target = self.roots.objects / 'delivered'
        data = bytearray(target.read_bytes())
        data[-1] ^= 0xFF
        target.write_bytes(bytes(data))
        with self.assertRaises(BuildWitnessError):
            with self.roots.checkout_build('job', BASE):
                pass

    def test_reopen_keeps_completed_state_and_still_serves(self):
        self.deliver()
        reopened = Roots(self.temp, 1 << 20)
        with reopened.checkout_build('job', BASE) as (name, handles, product):
            self.assertEqual(name, 'base')
            self.assertEqual(product.read(), whole(self.B))
        with self.assertRaises(BuildWitnessError):
            reopened.record_build('job', 'w3', BASE,
                                  attested=(len(whole(self.B)), sha(whole(self.B))))

    def test_empty_product_delivers(self):
        # A fresh job isolates the empty product from the setUp witnesses.
        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        blank = fixture(other.name)
        blank.start_build('job', 0)
        blank.record_build('job', 'w1', BASE, run=lambda h: iter([]))
        blank.record_build('job', 'w2', BASE, attested=(0, sha(b'')))
        path, peak = blank.finish_build('job', 'delivered', BASE, None)
        self.assertEqual((path / 'delivered').read_bytes(), b'')
        self.assertEqual(peak, 0)


class SynchronousExitTests(unittest.TestCase):
    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)
        self.B = shared_payload(b'B-last')
        target = (len(whole(self.B)), sha(whole(self.B)))
        self.roots.start_build('job', 4 * CHUNK)
        self.roots.record_build('job', 'w1', BASE, run=lambda h: iter(self.B))
        self.roots.record_build('job', 'w2', BASE, attested=target)

    def tearDown(self):
        self._temp.cleanup()

    def test_callback_exception_is_transparent_and_retry_skips_rerun(self):
        before = self.roots.usage()

        class Stop(Exception):
            pass

        def blow_up():
            raise Stop('stop')

        with self.assertRaises(Stop):
            self.roots.finish_build('job', 'delivered', BASE, None,
                                    before_publish=blow_up)
        fresh = Roots(self.temp, 1 << 20)
        self.assertFalse((fresh.roots / 'delivered').exists())
        self.assertFalse((fresh.objects / 'delivered').exists())
        self.assertFalse((fresh.seals / 'delivered').exists())
        self.assertEqual(fresh.usage(), before)
        calls = []
        path, peak = fresh.finish_build(
            'job', 'delivered', BASE,
            lambda worker, handles: calls.append(worker) or iter(self.B))
        self.assertEqual(calls, [])
        self.assertEqual((path / 'delivered').read_bytes(), whole(self.B))
        self.assertLessEqual(peak, 4 * CHUNK)


class DeliveryShapeTests(unittest.TestCase):
    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = fixture(self.temp)
        self.B = shared_payload(b'B-last')
        self.roots.start_build('job', 4 * CHUNK)
        target = (len(whole(self.B)), sha(whole(self.B)))
        self.roots.record_build('job', 'w1', BASE, run=lambda h: iter(self.B))
        self.roots.record_build('job', 'w2', BASE, attested=target)

    def tearDown(self):
        self._temp.cleanup()

    def test_root_and_file_share_the_name_and_a_real_inode(self):
        path, peak = self.roots.finish_build('job', 'delivered', BASE, None)
        self.assertEqual(sorted(p.name for p in path.iterdir()), ['delivered'])
        self.assertTrue((path / 'delivered').samefile(
            self.roots.objects / 'delivered'))
        self.assertTrue((self.roots.seals / 'delivered').is_file())
        self.assertEqual(os.stat(path).st_nlink >= 2, True)

    def test_result_name_may_not_reuse_an_registration(self):
        self.roots.register('delivered', whole(self.B))
        self.roots.seal('delivered')
        self.roots.publish('old', ['delivered'])
        with self.assertRaises(FileExistsError):
            self.roots.finish_build('job', 'delivered', BASE, None)


if __name__ == '__main__':
    unittest.main()
