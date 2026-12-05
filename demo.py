from pathlib import Path
from tempfile import TemporaryDirectory

from roots import OverBudget, Roots


def exercise(path):
    roots = Roots(path, 8)
    roots.register('shared', b'base')
    roots.register('extra', b'more!')
    old = roots.publish('first', ['shared'])
    other = roots.publish('second', ['shared'])
    assert (old / 'shared').samefile(other / 'shared')
    try:
        roots.publish('third', ['extra'])
    except OverBudget:
        assert not (roots.roots / 'third').exists()
    else:
        raise AssertionError('budget exceeded')
    retained = roots.usage()
    roots.retire('first')
    assert roots.usage() == retained
    roots.retire('second')
    final = roots.publish('third', ['extra'])
    return retained, roots.usage(), (final / 'extra').read_bytes()


if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        assert exercise(Path(temp)) == (4, 5, b'more!')
        print('shared_bytes=4 quota=rejected last_reference_retired=true new_bytes=5')
