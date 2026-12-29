#!/usr/bin/env python3
"""Record LK1b InstantSend conflict transcripts IS1-IS4 and IS3b from release dashd 24.0.6.

Run with python3 -I. --build-source CORE builds the input network with CORE's
v24.0.6 functional framework (Core's own feature_llmq_is_cl_conflicts.py setup)
and freezes it in bootstrap.json.gz. The default run replays that bootstrap into
fresh wallet-disabled release observers and records IS1-IS4 and IS3b. --check re-records
every row and compares it with the stored transcript, listing every mask.
--selftest checks the parser and formatting offline. Datadirs stay below
/work/scratch/lk1b-captures, mode 0700.
"""

import argparse
import ast
import contextlib
import difflib
import gzip
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[3]
ROOT = Path('/work/scratch/lk1b-captures')
FIXTURES = REPO / 'dashd-node/tests/fixtures/lk1b-dashd-v24.0.6'
DASHD = Path.home() / '.rust-dashcore-test/dashcore-24.0.6/bin/dashd'
CORE_TAG, CORE_COMMIT = 'v24.0.6', '9d6000ea41949e24b3b2808d0b1a784a0e6caf4f'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gv1b = load('lk1b_gv1b', REPO / 'contrib/node/gv1b-transcripts/capture.py')
p2a = gv1b.p2a
gv1b.ROOT = p2a.ROOT = ROOT
gv1b.DASHD, p2a.DASHD = DASHD, str(DASHD)
# The source's chain parameters: set_dash_test_params, set_dash_llmq_test_params(4, 4),
# delay_v20_and_mn_rr(2000) in feature_llmq_is_cl_conflicts.py.
CHAIN_ARGS = ['-dip3params=2:2', '-testactivationheight=v20@2000', '-testactivationheight=mn_rr@2000',
              '-llmqtestparams=4:4', '-llmqtestinstantsendparams=4:4', '-llmqtestplatformparams=4:4']
OBSERVER_ARGS = CHAIN_ARGS + ['-txindex=1', '-disablewallet', '-deprecatedrpc=banscore',
                              '-debug=instantsend', '-debug=chainlocks', '-par=2', '-rpcthreads=2']
# IS3 holds the observer in IBD by chain work alone, IS3b restarts into IBD with it;
# clock and blocks match IS1.
IBD_ARGS = ['-minimumchainwork=' + 'f' * 64]
MSG_TX, MSG_CLSIG, MSG_ISDLOCK = 1, 29, 31
# Row: bootstrap row, ChainLock delivered before the block, observer in IBD.
ROWS = {'IS1': ('conflict', False, False), 'IS2': ('conflict', True, False),
        'IS3': ('conflict', False, True), 'IS3b': ('conflict', False, False), 'IS4': ('payee', True, False)}
# IS3b stores the lock outside IBD, then restarts the same datadir into IBD before the block.
RESTART_INTO_IBD = ('IS3b',)
LOG_KEEP = ('ConnectBlock(DASH)', 'ConnectBlock(): ', 'InvalidChainFound', 'ISLOCK',
            'received islock', 'processing islock', 'processed new CLSIG', 'invalid CLSIG', 'marked block',
            'Misbehaving', 'ActivateBestChain failed', 'conflicts with')
MASKS = ('runtime listener ports in the args comment', 'outgoing version nonce and MNAUTH challenge',
         'ordinary ping nonce', 'log wall timestamps', 'verificationprogress (wall-clock estimate)')
IS_KEYS = {'label', 'txs', 'islocks', 'blocks', 'best', 'ibd', 'tips', 'mempool', 'bestchainlock'}


def rpc_error(e):
    """p2a raises `method(params): {error}`; keep Core's error object."""
    return {'error': ast.literal_eval(str(e).split(': ', 1)[1])}


def until(predicate, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def displayed_hash(raw):
    return p2a.sha256d(raw)[::-1].hex()


class Transcript(gv1b.Transcript):
    def __init__(self, name, node, now, row, prefix):
        super().__init__(name, node, now)
        self.row = row
        self.seen = set()
        ibd = node.replay_ibd
        self.lines[2] = '# bootstrap: bootstrap.json.gz; `bootstrap N` replays its first N blocks'
        at = self.lines.index('ibd 0')
        self.lines[at:at + 1] = [f'bootstrap {prefix}', f'ibd {int(ibd)}']

    def logs(self):
        with (self.node.dir / 'regtest/debug.log').open('rb') as f:
            f.seek(self.log_offset)
            complete, _, _ = f.read().rpartition(b'\n')
        if not complete:
            return
        self.log_offset += len(complete) + 1
        for line in complete.decode(errors='strict').splitlines():
            text = line.split(' ', 1)[-1]
            # ChainLock enforcement retries a failed locked block every 5 s of wall time,
            # so a repeated line is kept once, at its first occurrence.
            if any(k in line for k in LOG_KEEP) and text not in self.seen:
                self.seen.add(text)
                self.observed_logs.append('log ' + gv1b.encoded(line))

    def ask(self, method, *params, pick=None):
        try:
            result = self.node.rpc(method, *params)
        except RuntimeError as e:
            return rpc_error(e)
        return {k: result.get(k) for k in pick} if pick else result

    def observe(self, label):
        self.node.rpc('syncwithvalidationinterfacequeue')
        self.settle()
        row = self.row
        txids = [row['locked_txid'], row['rival_txid']]
        info = self.node.rpc('getblockchaininfo')
        self.lines.append('check is ' + gv1b.encoded({
            'label': label,
            'txs': {t: self.ask('getrawtransaction', t, True, pick=('instantlock', 'instantlock_internal'))
                    for t in txids},
            'islocks': self.ask('getislocks', txids),
            'blocks': {h: self.ask('getblock', h, 1, pick=('chainlock',))
                       for h in (row['parent_hash'], row['block_hash'])},
            'best': {'hash': info['bestblockhash'], 'height': info['blocks']},
            'ibd': info['initialblockdownload'], 'tips': self.node.rpc('getchaintips'),
            'mempool': sorted(self.node.rpc('getrawmempool')), 'bestchainlock': self.ask('getbestchainlock')}))

    def offer(self, kind, cmd, raw):
        """inv, the node's getdata if it asks, then the payload either way."""
        h = displayed_hash(raw)
        start = len(self.lines)
        self.send(1, 'inv', gv1b.inventory(kind, [h]))
        for _ in range(10):
            if any(line.startswith('< 1 getdata ') and gv1b.hbytes(h) in line for line in self.lines[start:]):
                break
            self.settle()
        self.send(1, cmd, raw)

    def locked(self):
        state = self.ask('getrawtransaction', self.row['locked_txid'], True, pick=('instantlock_internal',))
        return state.get('instantlock_internal') is True

    def best_lock(self):
        return self.ask('getbestchainlock').get('blockhash') == self.row['block_hash']

    def restart(self, extra):
        """Clean stop, then the same datadir, arguments and startup mock time plus `extra`."""
        for peer in self.peers.values():
            peer.sock.close()
        self.peers.clear()
        self.node.stop()
        if self.node.proc.returncode != 0:
            raise RuntimeError(f'{self.name}: dashd did not stop cleanly ({self.node.proc.returncode})')
        self.flush_logs()
        self.lines.append(' '.join(['restart', *extra]))
        self.node.args += extra
        self.node.stderr = open(self.node.dir / 'restart-stderr.txt', 'wb')  # noqa: SIM115
        self.node.proc = subprocess.Popen(self.node.args, stdout=subprocess.DEVNULL, stderr=self.node.stderr)
        if not until(self.ready, 120):
            raise RuntimeError(f'{self.name}: dashd did not answer after the restart')
        self.set_time(self.now)
        self.lines.append(f'ibd {int(self.node.rpc("getblockchaininfo")["initialblockdownload"])}')
        self.rpc_record('spork', 'show')

    def ready(self):
        if self.node.proc.poll() is not None:
            raise RuntimeError(f'{self.name}: dashd exited on restart')
        try:
            # Core's test_node.py waits for the mempool reload the same way after warmup.
            return self.node.rpc('getblockcount') >= 0 and self.node.rpc('getmempoolinfo')['loaded']
        except (OSError, RuntimeError):
            return False


@contextlib.contextmanager
def observer(name, data, prefix, ibd):
    p2a.PORT_BASE = gv1b.free_ports()
    run_root = Path(tempfile.mkdtemp(prefix=f'{name}-', dir=ROOT))
    p2a.ROOT = run_root
    node = None
    try:
        node = gv1b.Node(name, 0, p2a.SIM_START, extra=OBSERVER_ARGS + (IBD_ARGS if ibd else []))
        for block in data['blocks'][:prefix]:
            answer = node.rpc('submitblock', block)
            if answer is not None:
                raise RuntimeError(f'{name}: bootstrap block rejected: {answer}')
        # Recorded as `ibd` and then the `time` line after `bootstrap N`.
        node.replay_ibd = node.rpc('getblockchaininfo')['initialblockdownload']
        node.rpc('setmocktime', data['time'])
        yield node
    finally:
        if node is not None:
            node.stop()
        p2a.ROOT = ROOT
        shutil.rmtree(run_root)


def record(name, data, out):
    kind, chainlocked, ibd = ROWS[name]
    row = data['rows'][kind]
    with observer(name, data, row['parent_height'], ibd) as node:
        t = Transcript(name, node, data['time'], row, row['parent_height'])
        t.peer()
        for raw in data['sporks']:
            t.send(1, 'spork', bytes.fromhex(raw))
        t.rpc_record('spork', 'show')
        t.finish_sync()
        t.observe('start')
        t.send(1, 'tx', bytes.fromhex(row['locked']))
        t.observe('tx')
        t.offer(MSG_ISDLOCK, 'isdlock', bytes.fromhex(row['islock']))
        if not until(t.locked) and not ibd:
            raise RuntimeError(f'{name}: observer did not verify the InstantSend lock')
        t.observe('isdlock')
        if name in RESTART_INTO_IBD:
            t.restart(IBD_ARGS)
            t.observe('restart')
        if chainlocked:
            t.send(1, 'headers', b'\x01' + bytes.fromhex(row['block'][:160]) + b'\x00')
            t.observe('headers')
            t.offer(MSG_CLSIG, 'clsig', bytes.fromhex(row['clsig']))
            if not until(t.best_lock):
                raise RuntimeError(f'{name}: observer did not verify the ChainLock')
            t.observe('clsig')
        t.block(row['block'])
        t.observe('block')
        t.write(out)


def parse(text):
    """GV1b's grammar plus `bootstrap N`, `restart ARGS` and `check is JSON`, in file order."""
    plain, mine = [], {}
    for index, line in enumerate(text.splitlines(), 1):
        try:
            if line.startswith('bootstrap '):
                if not re.fullmatch(r'bootstrap [1-9][0-9]*', line):
                    raise ValueError('bootstrap count')
                mine[index], line = ('bootstrap', line[10:]), '#'
            elif line.startswith('restart '):
                if not re.fullmatch(r'restart( -[a-z]+=(?:[0-9a-f]{2})+)+', line):
                    raise ValueError('restart arguments')
                mine[index], line = tuple(line.split(' ')), 'restart'
            elif line.startswith('check is '):
                mine[index], line = ('check', 'is', check_is(json.loads(line[9:]))), '#'
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise ValueError(f'line {index}: {e}: {line[:100]}') from e
        plain.append(line)
    # GV1b's parser yields one record per line that is neither blank nor a comment.
    theirs = iter(gv1b.parse_records('\n'.join(plain)))
    records = []
    for index, line in enumerate(plain, 1):
        record = next(theirs) if line and not line.startswith('#') else None
        if index in mine or record is not None:
            records.append(mine.get(index, record))
    return records


def check_is(data):
    def require(ok, message):
        if not ok:
            raise ValueError(message)

    def h256(value):
        require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None, 'hash')

    def answer(value, fields):
        require(isinstance(value, dict), 'answer object')
        if 'error' in value:
            require(set(value) == {'error'} and set(value['error']) == {'code', 'message'}, 'error shape')
            require(type(value['error']['code']) is int, 'error code')
        else:
            require(set(value) == set(fields), 'answer fields')
            require(all(v is None or type(v) is bool for v in value.values()), 'lock flags')

    require(isinstance(data, dict) and set(data) == IS_KEYS, 'IS check keys')
    require(isinstance(data['label'], str) and bool(data['label']), 'label')
    require(isinstance(data['txs'], dict) and len(data['txs']) == 2, 'two transactions')
    for txid, value in data['txs'].items():
        h256(txid)
        answer(value, ('instantlock', 'instantlock_internal'))
    require(isinstance(data['blocks'], dict) and 1 <= len(data['blocks']) <= 2, 'blocks')
    for h, value in data['blocks'].items():
        h256(h)
        answer(value, ('chainlock',))
    require(isinstance(data['islocks'], (list, dict)), 'islocks')
    require(set(data['best']) == {'hash', 'height'} and type(data['best']['height']) is int, 'best')
    h256(data['best']['hash'])
    require(type(data['ibd']) is bool, 'ibd')
    require(isinstance(data['tips'], list) and all({'hash', 'height', 'status'} <= set(t) for t in data['tips']), 'tips')
    require(isinstance(data['mempool'], list) and data['mempool'] == sorted(data['mempool']), 'mempool')
    for txid in data['mempool']:
        h256(txid)
    require(isinstance(data['bestchainlock'], dict), 'best ChainLock')
    return data


def plan(name):
    """Each row's inputs and `check is` labels (`is:LABEL`), in their interleaved order."""
    steps = ['tx', 'isdlock'] + (['restart'] if name in RESTART_INTO_IBD else []) \
        + (['headers', 'clsig'] if ROWS[name][1] else []) + ['submitblock']
    return ['bootstrap', 'is:start'] + [x for s in steps for x in (s, 'is:' + ('block' if s == 'submitblock' else s))]


def skeleton(records):
    return [r[2] if r[0] == '>' else 'is:' + r[2]['label'] if r[0] == 'check' else r[0] for r in records
            if r[0] in ('bootstrap', 'restart', 'submitblock') or r[:2] == ('check', 'is')
            or (r[0] == '>' and r[2] in ('tx', 'isdlock', 'headers', 'clsig'))]


def contract(name, records):
    assert skeleton(records) == plan(name), f'{name}: input and checkpoint order'
    checks = [r[2] for r in records if r[:2] == ('check', 'is')]
    verdicts = [r[2].get('result', r[2].get('error')) for r in records
                if r[:2] == ('check', 'rpc') and r[2]['method'] == 'submitblock']
    assert len(verdicts) == 1, f'{name}: one block verdict'
    restarted, ibd = False, []
    for r in records:
        restarted |= r[0] == 'restart'
        if r[:2] == ('check', 'is'):
            ibd.append(ROWS[name][2] or restarted)
    assert [c['ibd'] for c in checks] == ibd, f'{name}: IBD state'
    locked = displayed_hash(bytes.fromhex(next(r[3] for r in records if r[:3] == ('>', '1', 'tx'))))
    block = next(r[2]['params'][0] for r in records if r[:2] == ('check', 'rpc') and r[2]['method'] == 'getblock')
    lock_state = [c['txs'][locked].get('instantlock_internal') for c in checks]
    stored = [isinstance(c['islocks'][0], dict) and c['islocks'][0].get('txid') == locked for c in checks]
    assert ROWS[name][2] or (lock_state[2] is True and stored[2]), f'{name}: lock verified before the block'
    expected = {'IS1': 'conflict-tx-lock', 'IS4': 'bad-cb-payee'}.get(name)
    assert verdicts == [expected], f'{name}: block verdict'
    final, connected = checks[-1], checks[-1]['best']['hash'] == block
    gone = final['txs'][locked].get('error', {}).get('code') == -5
    outcome = {'IS1': not connected and stored[-1] and lock_state[-1] is True,
               'IS2': connected and not stored[-1] and gone,
               'IS3': connected and not any(stored) and not any(lock_state),
               'IS3b': connected and stored[3] and stored[-1] and gone,
               'IS4': not connected and not stored[-1] and lock_state[-1] is False}[name]
    assert outcome, f'{name}: lock outcome'
    return verdicts[0]


def fixture(out, name):
    return (out / f'{name}.txt').read_text().splitlines()


def last_check(lines):
    return json.loads(next(line for line in reversed(lines) if line.startswith('check is '))[9:])


def edit_check(lines, label, **changes):
    """The transcript with fields of its `label` checkpoint replaced."""
    marker = f'"label":"{label}"'
    return ['check is ' + gv1b.encoded({**json.loads(line[9:]), **changes})
            if line.startswith('check is ') and marker in line else line for line in lines]


def selftest(out):
    files = sorted(out.glob('IS*.txt'))
    if {p.stem for p in files} != set(ROWS):
        raise RuntimeError(f'fixtures {sorted(p.stem for p in files)} are not the rows {sorted(ROWS)}')
    total = 0
    for path in files:
        records = parse(path.read_text())
        verdict = contract(path.stem, records)
        total += len(records)
        print(f'--selftest: {path.name}: {len(records)} records, verdict {verdict!r}')
    good = {'label': 'x', 'txs': {'00' * 32: {'instantlock': True, 'instantlock_internal': True},
                                  '11' * 32: {'error': {'code': -5, 'message': 'No such tx'}}},
            'islocks': [], 'blocks': {'22' * 32: {'chainlock': False}}, 'best': {'hash': '22' * 32, 'height': 1},
            'ibd': False, 'tips': [{'hash': '22' * 32, 'height': 1, 'status': 'active'}],
            'mempool': ['00' * 32], 'bestchainlock': {}}
    parse('bootstrap 7\naccept 1\nrestart -minimumchainwork=ff\nibd 1\ncheck is ' + gv1b.encoded(good))
    bad = [dict(good, extra=1), dict(good, label=''), dict(good, ibd=0), dict(good, mempool=['11' * 32, '00' * 32]),
           dict(good, txs={'00' * 32: {'instantlock': True}, '11' * 32: {'instantlock': None}}), dict(good, best={'hash': 'zz', 'height': 1}),
           dict(good, blocks={'22' * 32: {'error': {'code': -5}}}), dict(good, tips=[{'hash': '22' * 32}])]
    invalid = ['check is ' + gv1b.encoded(b) for b in bad] + [
        'bootstrap 0', 'bootstrap -1', 'bootstrap x', 'restart -a=zz', 'restart -a=f', 'restart x',
        'check is []', 'check is {', 'check other {}']
    for text in invalid:
        try:
            parse(text)
        except ValueError:
            continue
        raise AssertionError(f'malformed control accepted: {text}')
    lines = (out / 'IS3b.txt').read_text().splitlines()
    at = {key: next(i for i, line in enumerate(lines) if line.startswith(key))
          for key in ('bootstrap ', 'restart ', '> 1 isdlock ')}
    tx_check = next(i for i, line in enumerate(lines) if line.startswith('check is ') and '"label":"tx"' in line)
    moved = lines[:tx_check] + lines[tx_check + 1:at['> 1 isdlock '] + 1] + [lines[tx_check]] \
        + lines[at['> 1 isdlock '] + 1:]
    order = 'input and checkpoint order'
    broken = [('IS3b', lines[:i] + lines[i + 1:], order) for i in (at['bootstrap '], at['restart '])]
    broken += [('IS3b', moved, order), ('IS3', lines, order), ('IS2', fixture(out, 'IS1'), order),
               ('IS3b', edit_check(lines, 'block', ibd=False), 'IBD state'),
               ('IS1', [line.replace('"result":"conflict-tx-lock"', '"result":null') for line in fixture(out, 'IS1')],
                'block verdict'),
               ('IS2', edit_check(fixture(out, 'IS2'), 'block', islocks=last_check(fixture(out, 'IS1'))['islocks']),
                'lock outcome')]
    for name, text, reason in broken:
        try:
            contract(name, parse('\n'.join(text)))
        except AssertionError as e:
            assert str(e) == f'{name}: {reason}', f'control for {name} fired {e!r}, not {reason!r}'
            continue
        raise AssertionError(f'contract accepted a broken {name}')
    assert rpc_error(RuntimeError("getblock('ab', 1): {'code': -5, 'message': 'Block not found'}")) == \
        {'error': {'code': -5, 'message': 'Block not found'}}
    assert displayed_hash(b'') == '56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d'
    assert gv1b.inventory(MSG_CLSIG, ['01' + '00' * 31]) == b'\x01\x1d\x00\x00\x00' + b'\x00' * 31 + b'\x01'
    version = '< 1 version ' + 'ab' * 120
    masked = gv1b.normalize(version + '\nlog "2026-01-01T00:00:00Z x"')
    assert 'ab' * 120 not in masked and 'WALLTIME' in masked
    assert all(plan(n)[-2:] == ['submitblock', 'is:block'] for n in ROWS) and 'clsig' in plan('IS4')
    print(f'--selftest: {len(files)} fixtures, {total} records; '
          f'{len(invalid) + len(broken)} negative controls passed')


def network_worker(core, out):
    """Core's own IS/ChainLock conflict network; keys never leave the framework."""
    sys.path.insert(0, str(core / 'test/functional'))
    base = load('lk1b_conflicts', core / 'test/functional/feature_llmq_is_cl_conflicts.py')
    from test_framework.blocktools import create_block_with_mnpayments
    from test_framework.messages import tx_from_hex
    from test_framework.script import CScript
    from test_framework.util import PortSeed, p2p_port, rpc_port

    class Builder(base.LLMQ_IS_CL_Conflicts):
        def set_test_params(self):
            # The framework metaclass requires this override in every subclass.
            super().set_test_params()

        def _initialize_mocktime(self, is_genesis):
            self.mocktime = p2a.SIM_START
            for node in self.nodes:
                node.mocktime = self.mocktime

        def run_test(self):
            node = self.nodes[0]
            conf = Path(node.datadir, 'dash.conf').read_text().split()
            missing = set(CHAIN_ARGS) - set(node.extra_args) - {'-' + line for line in conf}
            if missing:
                raise RuntimeError(f'source chain arguments differ: {sorted(missing)}')
            node.sporkupdate('SPORK_17_QUORUM_DKG_ENABLED', 0)
            self.wait_for_sporks_same()
            self.mine_cycle_quorum()
            self.generate(node, 1, sync_fun=self.no_op)
            self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
            rows = {'conflict': self.conflict(node, None)}
            # The source mines the locked tx at T+1; its own lock at T+1 conflicts with the
            # signed CLSIG for the row block, so it locks T+2 instead.
            self.generate(node, 2, sync_fun=self.sync_blocks)
            self.wait_for_chainlocked_block_all_nodes(node.getbestblockhash())
            rows['payee'] = self.conflict(node, node.getnewaddress())
            tip = node.getblockcount()
            data = {'blocks': [node.getblock(node.getblockhash(h), 0) for h in range(1, tip + 1)],
                    'time': int(self.mocktime), 'rows': rows, 'sporks': self.sporks(node),
                    'source': {'networkinfo': node.getnetworkinfo(), 'args': CHAIN_ARGS,
                               'start_mocktime': p2a.SIM_START, 'core': [CORE_TAG, CORE_COMMIT],
                               'quorums': node.quorum('list')}}
            with gzip.GzipFile(out / 'bootstrap.json.gz', 'wb', mtime=0) as f:
                f.write((gv1b.encoded(data) + '\n').encode())

        def conflict(self, node, payee):
            raws = [self.create_raw_tx(node, node, 1, 1, 100)['hex'] for _ in range(2)]
            locked, rival = (tx_from_hex(raw) for raw in raws)
            spent = [{i.prevout.serialize() for i in tx.vin} for tx in (locked, rival)]
            if not spent[0] & spent[1]:
                raise RuntimeError('row transactions do not conflict')
            txid = node.sendrawtransaction(raws[0])
            self.wait_for_instantlock(txid)
            islock = node.getislocks([txid])[0]['hex']
            block = create_block_with_mnpayments(self.mninfo, node, [rival])
            if payee:
                # Same amount to a script the masternode list does not select: bad-cb-payee.
                script = bytes.fromhex(node.getblocktemplate()['masternode'][0]['script'])
                out = next(o for o in block.vtx[0].vout if o.scriptPubKey == script)
                out.scriptPubKey = CScript(bytes.fromhex(node.validateaddress(payee)['scriptPubKey']))
                block.vtx[0].rehash()
                block.hashMerkleRoot = block.calc_merkle_root()
                block.solve()
            height = node.getblockcount()
            clsig = self.create_chainlock(height + 1, block)
            rival.rehash()
            return {'parent_height': height, 'parent_hash': node.getbestblockhash(),
                    'locked': raws[0], 'locked_txid': txid, 'rival': raws[1], 'rival_txid': rival.hash,
                    'islock': islock, 'block': block.serialize().hex(), 'block_hash': block.hash,
                    'clsig': clsig.serialize().hex(), 'payee': payee}

        def sporks(self, node):
            adapter = SimpleNamespace(
                rpc=lambda method, *params: getattr(node, method)(*params), args=[str(DASHD)],
                chain='regtest', port=p2p_port(0),
                header=lambda h: bytes.fromhex(node.getblockheader(node.getblockhash(h), False)))
            wire = p2a.Transcript('source', adapter, [], False)
            wire.accept(1)
            wire.handshake(1, p2a.FULL)
            start = len(wire.lines)
            wire.send(1, 'getsporks')
            wire.peers[1].sock.close()
            return [line.split()[3] for line in wire.lines[start:] if line.startswith('< 1 spork ')]

    for seed in range(1, 80):
        PortSeed.n = seed
        try:
            with contextlib.ExitStack() as stack:
                for port in [p(i) for p in (p2p_port, rpc_port) for i in range(6)]:
                    if port >= 32768:
                        raise OSError('framework port outside allowed range')
                    stack.enter_context(socket.socket()).bind(('127.0.0.1', port))
            break
        except OSError:
            continue
    else:
        raise RuntimeError('no free framework port set')
    config = ROOT / 'framework.ini'
    config.write_text('[environment]\nPACKAGE_NAME=Dash Core\nPACKAGE_BUGREPORT=none\n'
                      f'SRCDIR={core}\nBUILDDIR={DASHD.parent.parent}\nEXEEXT=\n'
                      '[components]\nENABLE_WALLET=true\nUSE_SQLITE=true\nUSE_BDB=true\n'
                      'ENABLE_CLI=true\nENABLE_UTIL_TOOL=true\nENABLE_WALLET_TOOL=true\n'
                      'ENABLE_BITCOIND=true\nENABLE_ZMQ=false\n')
    network_dir = Path(tempfile.mkdtemp(prefix='network-', dir=ROOT))
    network_dir.rmdir()
    sys.argv = [sys.argv[0], f'--configfile={config}', f'--tmpdir={network_dir}',
                '--timeout-factor=8', f'--portseed={seed}', '--randomseed=2406']
    os.environ['DASHD'] = str(DASHD)
    os.environ['DASHCLI'] = str(DASHD.with_name('dash-cli'))
    Builder().main()


def artifacts(out):
    """Refresh PROVENANCE.md's artifact table; the prose above it is maintained by hand."""
    path = out / 'PROVENANCE.md'
    head = path.read_text().split('## Artifacts')[0] if path.exists() else '# LK1b recordings\n\n'
    files = sorted(p for p in out.iterdir() if p.is_file() and p.name != 'PROVENANCE.md')
    rows = ''.join(f'| `{p.name}` | {p.stat().st_size} | `{hashlib.sha256(p.read_bytes()).hexdigest()}` |\n'
                   for p in files)
    path.write_text(head + '## Artifacts\n\n| File | Bytes | SHA256 |\n|---|---:|---|\n' + rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=FIXTURES)
    parser.add_argument('--build-source', type=Path)
    parser.add_argument('--network-worker', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('rows', nargs='*', choices=sorted(ROWS))
    args = parser.parse_args()
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    args.out.mkdir(parents=True, exist_ok=True)
    if args.selftest:
        selftest(args.out)
        return
    if args.network_worker:
        network_worker(args.network_worker, args.out)
        return
    if args.build_source:
        with tempfile.TemporaryDirectory(prefix='source-', dir=ROOT) as directory:
            subprocess.run([sys.executable, '-I', __file__, '--network-worker', str(args.build_source),
                            '--out', directory], check=True)
            shutil.copyfile(Path(directory) / 'bootstrap.json.gz', args.out / 'bootstrap.json.gz')
    with gzip.open(args.out / 'bootstrap.json.gz', 'rt') as f:
        data = json.load(f)
    names = args.rows or sorted(ROWS)
    if args.check:
        print('Excluded from comparison: ' + '; '.join(MASKS) + '.')
        failed = []
        with tempfile.TemporaryDirectory(prefix='check-', dir=ROOT) as directory:
            for name in names:
                record(name, data, Path(directory))
                before = gv1b.normalize((args.out / f'{name}.txt').read_text())
                after = gv1b.normalize((Path(directory) / f'{name}.txt').read_text())
                if before != after:
                    sys.stdout.writelines(difflib.unified_diff(
                        before.splitlines(True), after.splitlines(True), f'{name} fixture', f'{name} recapture'))
                    failed.append(name)
        if failed:
            raise SystemExit(f'--check: {", ".join(failed)} differ')
        print(f'--check: {", ".join(names)} match')
        return
    for name in names:
        print(f'Capturing {name}', flush=True)
        record(name, data, args.out)
    artifacts(args.out)


if __name__ == '__main__':
    main()
