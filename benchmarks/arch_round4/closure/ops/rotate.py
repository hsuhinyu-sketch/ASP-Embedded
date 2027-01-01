"""Linux offline rotation. Never run alongside a supervisor that can restart ASP."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify(stream):
    active, pending = set(), set()
    digest = hashlib.sha256()
    expected = 1
    version = None
    for index, line in enumerate(stream):
        digest.update(line)
        require(len(line) <= 2048 and line.endswith(b'\n'), 'bad frame')
        row = json.loads(line)
        kind = row['kind']
        if not index:
            version = row['version']
            require(kind == 'executionJournal' and version in (1, 2), 'unknown schema')
        elif kind == 'intent':
            require(row['id'] == expected and len(active) < 1024, 'intent sequence')
            require(row['requestId'] and row['operationId'] and row['targetDigest'], 'missing identity')
            active.add(expected)
            expected += 1
            if version == 2 and row['trackDelivery']:
                pending.add(row['requestId'])
                require(len(pending) <= 1024, 'delivery capacity')
        elif kind == 'end':
            require(row['id'] in active, 'orphan or duplicate result')
            require(row['evidence'] in ('rpcResult','rpcError','toolError','bodyComplete','notSent'),
                    'uncertain outcome or pending task requires independent review')
            active.remove(row['id'])
        elif kind == 'delivery' and version == 2:
            require(row['requestId'] in pending and row['state'] in ('complete','filtered'),
                    'unresolved or duplicate delivery')
            pending.remove(row['requestId'])
        else:
            raise ValueError('unexpected record')
    require(version and not active and not pending, 'empty or unclosed journal')
    return dict(version=version, attempts=expected-1, sha256=digest.hexdigest())


def rotate(path, apply=False):
    require(path.is_absolute(), 'absolute path required')
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(not os.fstat(parent).st_mode & 0o077, 'private directory required')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd,'rb') as stream:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077
                    and info.st_size <= 64*1024**2, 'unsafe journal')
            result = verify(stream)
            if not apply:
                return result
            sealed = 'sealed-' + result['sha256']
            os.mkdir(sealed, 0o700, dir_fd=parent)
            archive = os.open(sealed, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                require(os.path.samestat(info,current) and current.st_size == info.st_size
                        and current.st_mtime_ns == info.st_mtime_ns, 'journal changed')
                os.fsync(fd)
                os.fsync(parent)
                os.rename(path.name, 'journal.jsonl', src_dir_fd=parent,dst_dir_fd=archive)
                os.fsync(archive)
                os.fsync(parent)
                result['archive'] = sealed
            finally:
                os.close(archive)
            return result
    finally:
        os.close(parent)


if __name__ == '__main__':
    if len(sys.argv) not in (2,3) or (len(sys.argv)==3 and sys.argv[2]!='--apply'):
        sys.exit('rotate.py /absolute/private/ledger [--apply]')
    print(json.dumps(rotate(Path(sys.argv[1]),len(sys.argv)==3)))
