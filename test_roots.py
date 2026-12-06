import hashlib
import json
import os
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import exercise
from roots import (NoUsableRoot, OverBudget, QuarantinedObject, ReclaimConflict,
                   RepairIncomplete, Roots, CHUNK)

HERE = str(Path(__file__).resolve().parent)
KIB = 1024


def chunk_bytes(seed, count=3):
    data = bytearray()
    for index in range(count):
        data.extend(hashlib.sha256(b'%s:%d' % (seed, index)).digest() * (CHUNK // 32))
    return bytes(data)


def overwrite(path, index, data=None):
    """Simulate an equal-length media fault at one sealed chunk."""
    with open(path, 'r+b') as stream:
        stream.seek(index * CHUNK)
        if data is None:
            current = stream.read(CHUNK)
            data = bytes((byte ^ 0xFF) for byte in current)
            stream.seek(index * CHUNK)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def wait_for(path, timeout=30):
    deadline = time.time() + timeout
    while not os.path.exists(path):
        if time.time() > deadline:
            raise AssertionError('timed out waiting for %s' % path)
        time.sleep(0.005)


class SealScrubTests(unittest.TestCase):
    def test_seal_and_scrub_cover_empty_and_short_objects(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 1 << 20)
            roots.register('empty', b'')
            roots.register('tiny', b'ab')
            roots.seal('empty')
            roots.seal('tiny')
            self.assertEqual(roots.scrub('empty'), ())
            self.assertEqual(roots.scrub('tiny'), ())
            self.assertIsNone(roots.seal('tiny'))
            with self.assertRaises(FileNotFoundError):
                roots.seal('missing')
            with self.assertRaises(FileNotFoundError):
                roots.scrub('missing')
            unsealed = Roots(temp, 1 << 20)
            unsealed.register('loose', b'xyz')
            with self.assertRaises(ValueError):
                unsealed.scrub('loose')
            with self.assertRaises(ValueError):
                unsealed.repair('loose', [])

    def test_reseal_mismatch_keeps_old_seal_and_quarantine(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 1 << 20)
            roots.register('obj', chunk_bytes(b'reseal'))
            roots.seal('obj')
            overwrite(roots.objects / 'obj', 0)
            self.assertEqual(roots.scrub('obj'), (0,))
            self.assertIn('obj', os.listdir(roots.quarantine))
            with self.assertRaises(ValueError):
                roots.seal('obj')
            self.assertIn('obj', os.listdir(roots.quarantine))
            self.assertEqual(roots.scrub('obj'), (0,))
            # An unchanged sealed object re-seals successfully.
            fresh = Roots(temp, 1 << 20)
            fresh.register('other', b'steady')
            fresh.seal('other')
            self.assertIsNone(fresh.seal('other'))

    def test_scrub_quarantines_every_physical_alias(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 1 << 20)
            roots.register('obj', chunk_bytes(b'alias'))
            roots.seal('obj')
            first = roots.publish('first', ['obj'])
            second = roots.publish('second', ['obj'])
            self.assertTrue((first / 'obj').samefile(second / 'obj'))
            overwrite(roots.objects / 'obj', 1)
            self.assertEqual(roots.scrub('obj'), (1,))
            self.assertTrue((roots.quarantine / 'obj').exists())
            with self.assertRaises(QuarantinedObject) as caught:
                roots.publish('third', ['obj'])
            self.assertEqual(caught.exception.name, 'obj')
            self.assertFalse((roots.roots / 'third').exists())


class CheckoutTests(unittest.TestCase):
    def test_candidate_validation(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 1 << 20)
            roots.register('a', b'a')
            roots.register('b', b'b')
            roots.seal('a')
            roots.seal('b')
            cases = [
                [('r', {'x': 'a'}), ('r', {'x': 'a'})],          # duplicate root
                [('r', {'x': 'a', 'y': 'a'})],                    # duplicate file
                [('r', {'x': 'a'}), ('s', {'x': 'a', 'y': 'b'})],  # role mismatch
                [('r', {})],                                      # empty roles
                [('r', {'x': 'A'})],                              # bad name
                [('r', {'x': 'a', 'y': 'b', 'z': 'a'})],
                [('r%d' % i, {'x': 'a'}) for i in range(9)],       # too many roots
            ]
            for candidates in cases:
                with self.assertRaises(ValueError):
                    with roots.checkout(candidates):
                        pass

    def test_skips_missing_unsealed_and_damaged_candidates(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 1 << 20)
            roots.register('a', b'alpha')
            roots.register('b', b'beta!')
            roots.register('c', b'gamma')
            roots.seal('a')
            roots.seal('b')
            # 'c' stays unsealed.
            roots.publish('one', ['a'])
            roots.publish('two', ['c'])
            overwrite(roots.objects / 'a', 0)
            candidates = [
                ('ghost', {'x': 'a'}),
                ('two', {'x': 'c'}),
                ('one', {'x': 'a'}),
            ]
            with self.assertRaises(NoUsableRoot):
                with roots.checkout(candidates):
                    pass
            self.assertIn('a', os.listdir(roots.quarantine))
            roots.register('d', b'delta')
            roots.seal('d')
            roots.publish('three', ['d'])
            with roots.checkout([('three', {'x': 'd'})]) as (name, handles):
                self.assertEqual(name, 'three')
                self.assertEqual(handles['x'].read(), b'delta')


class RepairTests(unittest.TestCase):
    def setUp(self):
        self._temp = TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.roots = Roots(self.temp, 4 << 20)
        self.compiler = chunk_bytes(b'compiler')
        self.stdlib = b'stdlib-bytes'
        self.roots.register('compiler', self.compiler)
        self.roots.register('stdlib', self.stdlib)
        self.roots.register('compiler-backup', self.compiler)
        self.roots.register('stdlib-backup', self.stdlib)
        for name in ('compiler', 'stdlib', 'compiler-backup', 'stdlib-backup'):
            self.roots.seal(name)

    def tearDown(self):
        self._temp.cleanup()

    def test_repair_accepts_out_of_order_duplicates_and_skips_bad(self):
        target = self.roots.objects / 'compiler'
        overwrite(target, 0)
        self.roots.scrub('compiler')
        self.assertEqual(self.roots.scrub('compiler'), (0,))
        wrong = b'Z' * CHUNK
        good = self.compiler[:CHUNK]
        seen = []
        self.roots.repair('compiler', [(1, self.compiler[CHUNK:2 * CHUNK]),
                                       (0, wrong),
                                       (0, wrong),
                                       (0, good)], after_chunk=seen.append)
        self.assertEqual(seen, [0])

    def test_malformed_block_keeps_validated_progress(self):
        target = self.roots.objects / 'compiler'
        overwrite(target, 0)
        overwrite(target, 2)
        self.roots.scrub('compiler')
        self.assertEqual(self.roots.scrub('compiler'), (0, 2))
        with self.assertRaises(ValueError):
            self.roots.repair('compiler', [(0, self.compiler[:CHUNK]),
                                           (True, b'x')])
        fresh = Roots(self.temp, 4 << 20)
        with self.assertRaises(RepairIncomplete) as caught:
            fresh.repair('compiler', [(2, b'bad' * (CHUNK // 3))])
        self.assertEqual(caught.exception.missing, (2,))
        fresh.repair('compiler', [(2, self.compiler[2 * CHUNK:])])
        self.assertEqual(
            (fresh.objects / 'compiler').read_bytes(), self.compiler)

    def test_repair_requires_quarantine_and_does_not_pull(self):
        pulled = []
        with self.assertRaises(ValueError):
            self.roots.repair('compiler', iter([(0, b'x')]))
        self.assertEqual(pulled, [])
        with self.assertRaises(ValueError):
            self.roots.repair('stdlib', iter([(0, self.stdlib)]))
        for bad in ([(0, object())], [(-1, b'')], [(1.0, b'')],
                    [('0', b'')], 'not-a-list', [{0: b'x'}]):
            with TemporaryDirectory() as other:
                local = Roots(other, 4 << 20)
                local.register('obj', self.compiler)
                local.seal('obj')
                overwrite(local.objects / 'obj', 0)
                local.scrub('obj')
                with self.assertRaises(ValueError):
                    local.repair('obj', bad)


class ScenarioOneTests(unittest.TestCase):
    def test_checkout_heals_via_alternate_root(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 8 << 20)
            compiler = chunk_bytes(b'cc')
            stdlib = b'standard-library'
            roots.register('compiler', compiler)
            roots.register('stdlib', stdlib)
            roots.register('compiler-backup', compiler)
            roots.register('stdlib-backup', stdlib)
            for name in ('compiler', 'stdlib', 'compiler-backup',
                         'stdlib-backup'):
                roots.seal(name)
            main = roots.publish('main', ['compiler', 'stdlib'])
            shadow = roots.publish('shadow', ['compiler'])
            thin = roots.publish('thin', ['compiler-backup'])
            reserve = roots.publish('reserve', ['compiler-backup',
                                                'stdlib-backup'])
            self.assertTrue((main / 'compiler').samefile(shadow / 'compiler'))
            candidates = [
                ('thin', {'cc': 'compiler-backup', 'lib': 'stdlib-backup'}),
                ('main', {'cc': 'compiler', 'lib': 'stdlib'}),
                ('reserve', {'cc': 'compiler-backup', 'lib': 'stdlib-backup'}),
            ]
            with roots.checkout(candidates) as (name, handles):
                self.assertEqual(name, 'main')
                self.assertEqual(handles['cc'].read(), compiler)
                self.assertEqual(handles['lib'].read(), stdlib)
            overwrite(roots.objects / 'compiler', 0)
            overwrite(roots.objects / 'compiler', 2)
            with roots.checkout(candidates) as (name, handles):
                self.assertEqual(name, 'reserve')
                self.assertEqual(handles['cc'].read(), compiler)
                self.assertEqual(handles['lib'].read(), stdlib)
            with self.assertRaises(QuarantinedObject):
                roots.publish('mixed', ['compiler'])
            self.assertEqual(roots.scrub('compiler'), (0, 2))
            self.assertIn('compiler', os.listdir(roots.quarantine))
            with self.assertRaises(NoUsableRoot):
                with roots.checkout([('main', {'cc': 'compiler',
                                               'lib': 'stdlib'})]):
                    pass


WRITER = textwrap.dedent('''
 import os, sys, time
 sys.path.insert(0, sys.argv[1])
 from roots import Roots
 db, good_path, signal, cont, limit = sys.argv[2:7]
 right = open(good_path, 'rb').read()
 wrong = bytes([right[0] ^ 0xFF]) * len(right)
 writer = Roots(db, int(limit))
 def after(index):
     open(signal, 'w').close()
     while not os.path.exists(cont):
         time.sleep(0.005)
     os._exit(17)
 writer.repair('compiler', iter([(0, wrong), (0, right)], ), after_chunk=after)
''')


class ScenarioTwoTests(unittest.TestCase):
    def test_cross_process_pause_resume_and_final_delivery(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            roots = Roots(temp, 8 << 20)
            compiler = chunk_bytes(b'p2')
            stdlib = b'lib-payload'
            roots.register('compiler', compiler)
            roots.register('stdlib', stdlib)
            roots.register('compiler-backup', compiler)
            roots.register('stdlib-backup', stdlib)
            for name in ('compiler', 'stdlib', 'compiler-backup',
                         'stdlib-backup'):
                roots.seal(name)
            main = roots.publish('main', ['compiler', 'stdlib'])
            shadow = roots.publish('shadow', ['compiler'])
            roots.publish('thin', ['compiler-backup'])
            roots.publish('reserve', ['compiler-backup', 'stdlib-backup'])
            candidates = [
                ('thin', {'cc': 'compiler-backup', 'lib': 'stdlib-backup'}),
                ('main', {'cc': 'compiler', 'lib': 'stdlib'}),
                ('reserve', {'cc': 'compiler-backup', 'lib': 'stdlib-backup'}),
            ]
            stdlib_before = os.stat(roots.objects / 'stdlib')
            usage_before = roots.usage()
            target = roots.objects / 'compiler'
            overwrite(target, 0)
            overwrite(target, 2)
            roots.scrub('compiler')
            self.assertEqual(roots.scrub('compiler'), (0, 2))

            helper = temp / 'writer.py'
            helper.write_text(WRITER)
            good_path = temp / 'chunk0'
            good_path.write_bytes(compiler[:CHUNK])
            signal, cont = temp / 'pause', temp / 'continue'
            script = str(helper)
            writer = subprocess.Popen(
                [sys.executable, '-I', script, HERE, str(temp),
                 str(good_path), str(signal), str(cont), str(8 << 20)])
            wait_for(signal)
            observer = Roots(temp, 8 << 20)
            with observer.checkout(candidates) as (name, handles):
                self.assertEqual(name, 'reserve')
                self.assertEqual(handles['cc'].read(), compiler)
                self.assertEqual(handles['lib'].read(), stdlib)
            self.assertEqual(observer.usage(), usage_before)
            cont.write_text('go')
            self.assertEqual(writer.wait(timeout=30), 17)

            reopened = Roots(temp, 8 << 20)
            with reopened.checkout(candidates) as (name, _):
                self.assertEqual(name, 'reserve')
            with self.assertRaises(QuarantinedObject):
                reopened.publish('blocked', ['compiler'])

            with self.assertRaises(RepairIncomplete) as caught:
                reopened.repair('compiler', [(2, b'X' * CHUNK)])
            self.assertEqual(caught.exception.missing, (2,))
            reopened.repair('compiler', [(2, compiler[2 * CHUNK:])])
            self.assertFalse((reopened.quarantine / 'compiler').exists())

            with reopened.checkout(candidates) as (name, handles):
                self.assertEqual(name, 'main')
                self.assertEqual(handles['cc'].read(), compiler)
                self.assertEqual(handles['lib'].read(), stdlib)
            for root in (main, shadow):
                path = root / 'compiler'
                self.assertEqual(path.read_bytes(), compiler)
                self.assertTrue(path.samefile(reopened.objects / 'compiler'))
            after = os.stat(reopened.objects / 'stdlib')
            self.assertEqual((after.st_ino, after.st_size),
                             (stdlib_before.st_ino, stdlib_before.st_size))
            self.assertEqual((reopened.objects / 'stdlib').read_bytes(), stdlib)
            self.assertEqual(reopened.usage(), usage_before)
            reopened.publish('final', ['compiler'])
            self.assertEqual(
                (reopened.roots / 'final' / 'compiler').read_bytes(), compiler)

    def test_exit_in_last_block_callback_resumes_delivery(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            roots = Roots(temp, 1 << 20)
            data = chunk_bytes(b'deliver', count=1)
            roots.register('obj', data)
            roots.seal('obj')
            published = roots.publish('root', ['obj'])
            overwrite(roots.objects / 'obj', 0)
            roots.scrub('obj')
            helper = temp / 'lastexit.py'
            helper.write_text(textwrap.dedent('''
                import os, sys
                sys.path.insert(0, sys.argv[1])
                from roots import Roots
                db, block = sys.argv[2:4]
                roots = Roots(db, 1 << 20)
                payload = open(block, 'rb').read()
                roots.repair('obj', [(0, payload)],
                             after_chunk=lambda i: os._exit(23))
            '''))
            block = temp / 'block'
            block.write_bytes(data)
            result = subprocess.run(
                [sys.executable, '-I', str(helper), HERE, str(temp),
                 str(block)], capture_output=True)
            self.assertEqual(result.returncode, 23)
            fresh = Roots(temp, 1 << 20)
            self.assertTrue((fresh.quarantine / 'obj').exists())
            with self.assertRaises(QuarantinedObject):
                fresh.publish('blocked', ['obj'])
            fresh.repair('obj', iter(()))
            self.assertEqual((published / 'obj').read_bytes(), data)
            self.assertFalse((fresh.quarantine / 'obj').exists())


LIMITED = textwrap.dedent('''
    import hashlib, os, sys
    sys.path.insert(0, sys.argv[1])
    from roots import Roots, CHUNK
    db, block_path, expected = sys.argv[2:5]
    roots = Roots(db, int(sys.argv[5]))

    def vm_size():
        with open('/proc/self/status') as stream:
            for line in stream:
                if line.startswith('VmSize:'):
                    return int(line.split()[1]) * 1024
    import resource
    current = vm_size()
    resource.setrlimit(resource.RLIMIT_AS, (current + 12 << 20, current + 12 << 20))

    roots.seal('big')
    bad = bytearray(open(roots.objects / 'big', 'rb').read(CHUNK))
    bad[0] ^= 0xFF
    index = int(sys.argv[6])
    with open(roots.objects / 'big', 'r+b') as stream:
        stream.seek(index * CHUNK)
        stream.write(bytes(bad))
    report = []
    report.append(('bad', roots.scrub('big')))
    with open(block_path, 'rb') as source:
        good = source.read()
    roots.repair('big', [(index, good)])
    digest = hashlib.sha256()
    with roots.checkout([('root', {'blob': 'big'})]) as (name, handles):
        stream = handles['blob']
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    report.append(('digest', digest.hexdigest()))
    report.append(('usage', roots.usage()))
    print(repr(report))
''')


class ScenarioThreeTests(unittest.TestCase):
    def test_64_mib_under_twelve_mib_headroom(self):
        size = 64 << 20
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            data = (b'0123456789abcdef' * (size // 16))
            roots = Roots(temp, size + (1 << 20))
            roots.register('big', data)
            roots.publish('root', ['big'])
            block_path = temp.parent / (temp.name + '-block')
            index = 100
            block_path.write_bytes(data[index * CHUNK:(index + 1) * CHUNK])
            helper = temp.parent / (temp.name + '-limited.py')
            helper.write_text(LIMITED)
            try:
                result = subprocess.run(
                    [sys.executable, '-I', str(helper), HERE, str(temp),
                     str(block_path),
                     hashlib.sha256(data).hexdigest(), str(size + (1 << 20)),
                     str(index)], capture_output=True, timeout=120)
            finally:
                block_path.unlink(missing_ok=True)
                helper.unlink(missing_ok=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            report = eval(result.stdout.decode().strip().splitlines()[-1])
            self.assertEqual(report[0], ('bad', (index,)))
            self.assertEqual(report[1][1],
                             hashlib.sha256(data).hexdigest())
            self.assertEqual(report[2], ('usage', size))


RECLAIM_APPROVED = {'east-a': ['shared', 'left'],
                    'east-b': ['shared', 'right']}
RECLAIM_KEEP = [('east-a', 'west-a')]


def build_reclaim_fixture(path, limit=17):
    roots = Roots(path, limit)
    for name, data in (('shared', b'base!'), ('left', b'L'),
                       ('right', b'R'), ('solo', b'solo!!'),
                       ('warm', b'warm'), ('incoming', b'fresh')):
        roots.register(name, data)
    roots.publish('east-a', ['shared', 'left'])
    roots.publish('east-b', ['shared', 'right'])
    roots.publish('west-a', ['solo'])
    roots.publish('steady', ['warm'])
    return roots


RECLAIM_CHILD = textwrap.dedent('''
    import os, sys
    sys.path.insert(0, sys.argv[1])
    from roots import Roots
    db, code = sys.argv[2], int(sys.argv[3])
    def after():
        present = os.path.isdir(os.path.join(db, 'roots', 'east-a'))
        present += os.path.isdir(os.path.join(db, 'roots', 'east-b'))
        assert present == 1, present
        assert not os.path.exists(os.path.join(db, 'roots', 'job'))
        os._exit(code)
    roots = Roots(db, 17)
    roots.publish_reclaimed(
        'job', ['incoming'],
        {'east-a': ['shared', 'left'], 'east-b': ['shared', 'right']},
        [('east-a', 'west-a')], after_first_retire=after)
''')


class ReclaimPlanTests(unittest.TestCase):
    def test_plans_minimise_cost_then_count(self):
        with TemporaryDirectory() as temp:
            roots = build_reclaim_fixture(temp)
            costs = {'east-a': 2, 'east-b': 2, 'west-a': 5}
            plan = roots.plan_reclaim(['incoming'], costs,
                                      [('east-a', 'west-a')])
            self.assertEqual(plan, {'retire': ('east-a', 'east-b'),
                                    'cost': 4, 'usage': 15})
            self.assertEqual(roots.usage(), 17)
            self.assertEqual(
                roots.plan_reclaim(['incoming'], costs,
                                   [('east-a', 'east-b')]),
                {'retire': ('west-a',), 'cost': 5, 'usage': 16})
            self.assertEqual(
                roots.plan_reclaim(['shared', 'incoming'], costs,
                                   [('east-a', 'west-a')]),
                {'retire': ('west-a',), 'cost': 5, 'usage': 16})
            self.assertEqual(roots.plan_reclaim(['shared'], {}),
                             {'retire': (), 'cost': 0, 'usage': 17})
            with self.assertRaises(OverBudget):
                roots.publish('incoming', ['incoming'])

    def test_plan_validation_and_missing_inputs(self):
        with TemporaryDirectory() as temp:
            roots = build_reclaim_fixture(temp)
            with self.assertRaises(FileNotFoundError):
                roots.plan_reclaim(['incoming'], {'ghost': 1})
            with self.assertRaises(FileNotFoundError):
                roots.plan_reclaim(['absent'], {})
            for bad in ({'east-a': True}, {'east-a': -1},
                        {'east-a': 1000001}, {'east-a': 1.5}):
                with self.assertRaises(ValueError):
                    roots.plan_reclaim(['incoming'], bad)
            for bad in ([['east-a']] * 9, [('east-a', 'east-a')], [[],]):
                with self.assertRaises(ValueError):
                    roots.plan_reclaim(['incoming'],
                                       {'east-a': 1}, bad)
            with self.assertRaises(OverBudget):
                roots.plan_reclaim(['incoming'], {'east-a': 1},
                                   [('ghost',)])

    def test_plan_ties_break_by_sorted_names(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 3)
            roots.register('n', b'N')
            for name, data in (('aa', b'a'), ('bb', b'b'), ('cc', b'c')):
                roots.register(name, data)
                roots.publish(name, [name])
            plan = roots.plan_reclaim(['n'], {'aa': 1, 'bb': 1, 'cc': 1})
            self.assertEqual(plan['retire'], ('aa',))
            self.assertEqual(plan['cost'], 1)


class ReclaimPublishTests(unittest.TestCase):
    def test_conflict_and_overbudget_leave_every_root(self):
        with TemporaryDirectory() as temp:
            roots = build_reclaim_fixture(temp)
            roots.publish('guard', ['shared'])
            with self.assertRaises(OverBudget):
                roots.publish_reclaimed('job', ['incoming'],
                                        RECLAIM_APPROVED, RECLAIM_KEEP)
            for name in ('east-a', 'east-b', 'west-a', 'steady', 'guard'):
                self.assertTrue((roots.roots / name).is_dir(), name)
            self.assertFalse((roots.roots / 'job').exists())
            roots.retire('guard')
            changed = dict(RECLAIM_APPROVED)
            changed['east-a'] = ['shared', 'warm']
            with self.assertRaises(ReclaimConflict):
                roots.publish_reclaimed('job', ['incoming'], changed,
                                        RECLAIM_KEEP)
            with self.assertRaises(ReclaimConflict):
                roots.publish_reclaimed('job', ['incoming'], RECLAIM_APPROVED,
                                        [('east-a', 'east-b')])
            for name in ('east-a', 'east-b', 'west-a', 'steady'):
                self.assertTrue((roots.roots / name).is_dir(), name)
            self.assertFalse((roots.roots / 'job').exists())

    def test_callback_exception_restores_every_root(self):
        with TemporaryDirectory() as temp:
            roots = build_reclaim_fixture(temp)
            def observe():
                self.assertTrue((roots.roots / 'west-a').is_dir())
                raise RuntimeError('stop')
            with self.assertRaises(RuntimeError):
                roots.publish_reclaimed('job', ['incoming'],
                                        RECLAIM_APPROVED, RECLAIM_KEEP,
                                        after_first_retire=observe)
            self.assertEqual(sorted(p.name for p in roots.roots.iterdir()),
                             ['east-a', 'east-b', 'steady', 'west-a'])
            self.assertFalse((roots.roots / 'job').exists())
            self.assertEqual(roots.usage(), 17)

    def test_process_exit_midway_reopens_with_old_state_then_delivers(self):
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            roots = build_reclaim_fixture(temp)
            helper = temp / 'reclaim-child.py'
            helper.write_text(RECLAIM_CHILD)
            result = subprocess.run(
                [sys.executable, '-I', str(helper), HERE, str(temp), '41'],
                capture_output=True)
            self.assertEqual(result.returncode, 41, result.stderr.decode())
            fresh = Roots(temp, 17)
            self.assertEqual(fresh.usage(), 17)
            for name in ('east-a', 'east-b', 'west-a', 'steady'):
                self.assertTrue((fresh.roots / name).is_dir(), name)
            self.assertEqual((fresh.roots / 'east-a' / 'left').read_bytes(),
                             b'L')
            self.assertTrue(
                (fresh.roots / 'east-a' / 'shared').samefile(
                    fresh.objects / 'shared'))
            self.assertFalse((fresh.roots / 'job').exists())
            job = fresh.publish_reclaimed('job', ['incoming'],
                                          RECLAIM_APPROVED, RECLAIM_KEEP)
            self.assertEqual((job / 'incoming').read_bytes(), b'fresh')
            self.assertTrue((job / 'incoming').samefile(
                fresh.objects / 'incoming'))
            self.assertFalse((fresh.roots / 'east-a').exists())
            self.assertFalse((fresh.roots / 'east-b').exists())
            self.assertEqual((fresh.roots / 'west-a' / 'solo').read_bytes(),
                             b'solo!!')
            self.assertEqual((fresh.roots / 'steady' / 'warm').read_bytes(),
                             b'warm')
            self.assertEqual(fresh.usage(), 15)


if __name__ == '__main__':
    unittest.main()
