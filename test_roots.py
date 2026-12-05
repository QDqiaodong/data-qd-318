import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import exercise
from roots import Roots


class RootsTests(unittest.TestCase):
    def test_real_hard_links_and_last_reference(self):
        with TemporaryDirectory() as temp:
            self.assertEqual(exercise(Path(temp)), (4, 5, b'more!'))

    def test_missing_object_never_publishes_a_partial_root(self):
        with TemporaryDirectory() as temp:
            roots = Roots(temp, 100)
            roots.register('valid', b'good')
            with self.assertRaises(FileNotFoundError):
                roots.publish('test', ['valid', 'missing'])
            self.assertEqual(list(roots.roots.iterdir()), [])
            new = roots.publish('test', ['valid'])
            self.assertEqual((new / 'valid').read_bytes(), b'good')
