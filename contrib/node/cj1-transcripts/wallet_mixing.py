#!/usr/bin/env python3
"""Wallets of rdashd and of dashd v24.0.7 mix with each other until their denominated coins have the
configured rounds (US-CJ-01, US-CJS-01, US-MN-13), and keep them in the other program (US-CJ-06).

One network of capture.py's regtest-mn image: a dashd controller, four masternodes that are all
dashd or all rdashd, and four wallet nodes, a legacy and a descriptor wallet of each program. When
the wallets are done, dashd loads each wallet of rdashd (`rdash-wallet dump`, then Core's
`dash-wallet createfromdump`) and has to report the same coins with the same rounds, balances,
transactions and fees as rdashd does; rdashd loads each of dashd's (`rdash-wallet import-core`) and
has to report what dashd does. Then each wallet of rdashd's pays with mixed coins only, those it
mixed itself and those that dashd mixed.
"""
import argparse
import contextlib
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import capture
from capture import Network, SCRATCH

ROUNDS = 2
# Enough for coins of the two smallest denominations.
FUNDS = ('0.02', '0.02', '0.02')
WALLET = 'mix'
# Several sessions at once, so that a wallet does not wait for a block after each.
WALLET_ARGS = ['-coinjoinamount=2', f'-coinjoinrounds={ROUNDS}', '-coinjoinmultisession=1', '-coinjoinsessions=4',
               '-coinjoindenomsgoal=10', '-coinjoindenomshardcap=10', '-keypool=300']
# More than the mixed coins: a wallet has this much in coins that did not mix.
TOO_MUCH = Decimal('0.0001')
# Steps without a mixing transaction until the partner wallet gets new coins to mix.
QUIET = 24
PARTNER_FUNDS = '0.0275'
# The wallet nodes: name, program, descriptors.
CLIENTS = (('dashd-legacy', 'dashd', False), ('dashd-described', 'dashd', True),
           ('rdashd-legacy', 'rdashd', False), ('rdashd-described', 'rdashd', True))
DENOMINATIONS = {Decimal(d) for d in ('10.0001', '1.00001', '0.100001', '0.0100001', '0.00100001')}


def say(text):
    print(f'{time.strftime("%H:%M:%S")} {text}', file=sys.stderr, flush=True)


class MixingNetwork(Network):
    """capture.py's network, whose masternodes may be rdashd: those start without the image's chain."""

    def __init__(self, dashd, rdashd, image, masternodes, extra=()):
        self.programs = {'dashd': dashd, 'rdashd': rdashd}
        self.masternode_program = masternodes
        self.ours, self.hold, self.partner = [], False, None
        self.wallet_args = [*extra, *WALLET_ARGS]
        with tempfile.TemporaryDirectory(prefix='empty-', dir=SCRATCH) as empty:
            self.empty = Path(empty)
            super().__init__(dashd, image, extra=extra)

    def start(self, binary, source, name, extra, wallet=''):
        if name.startswith('mn') and self.masternode_program == 'rdashd':
            binary, source = self.programs['rdashd'], self.empty
        return super().start(binary, source, name, extra, wallet)

    def wallet_node(self, name, program):
        with tempfile.TemporaryDirectory(prefix='empty-', dir=SCRATCH) as empty:
            node = Network.start(self, self.programs[program], Path(empty), name,
                                 self.metadata['dashd_extra_args'] + self.wallet_args)
        node.rpc('setmocktime', self.now)
        node.rpc('addnode', f'127.0.0.1:{self.controller.port}', 'onetry')
        return node


def number(value):
    return Decimal(str(value)).quantize(Decimal('0.00000001'))


def denominated(node):
    return [u for u in node.rpc('listunspent', 0) if number(u['amount']) in DENOMINATIONS]


class Ledger:
    """What the blocks say of a wallet: each of its transactions with what it put in and took out.
    The wallet's own list leaves out those that pay change alone, as its denominating does."""

    def __init__(self, net, node):
        self.own, self.spent, self.paid, outputs, known = {}, set(), {}, {}, {}
        chain = net.controller

        def mine(output):
            address = output['scriptPubKey'].get('address')
            if address not in known:
                known[address] = bool(address) and node.rpc('getaddressinfo', address)['ismine']
            return known[address]

        for height in range(net.first_height, chain.rpc('getblockcount') + 1):
            for tx in chain.rpc('getblock', chain.rpc('getblockhash', height), 2)['tx']:
                inputs = [(i['txid'], i['vout']) for i in tx['vin'] if 'txid' in i]
                spent = [outputs[i] for i in inputs if i in outputs]
                received = {(tx['txid'], o['n']): number(o['value']) for o in tx['vout'] if mine(o)}
                outputs.update(received)
                self.spent.update(i for i in inputs if i in outputs)
                if spent or received:
                    # Whether others took part, too.
                    self.own[tx['txid']] = len(spent) < len(inputs)
                    self.paid[tx['txid']] = sum(spent) - sum(received.values())
        self.coins = {point: value for point, value in outputs.items() if point not in self.spent}


def state(node, txids):
    """What a node of either program says of the wallet, now its only one, and of its `txids`."""
    def ordered(entries):
        return sorted(entries, key=lambda entry: json.dumps(entry, sort_keys=True))
    info = node.rpc('getwalletinfo')
    return dict(
        info={key: info[key] for key in ('descriptors', 'txcount', 'balance', 'coinjoin_balance') if key in info},
        balances=node.rpc('getbalances'),
        coins=ordered(node.rpc('listunspent', 0)),
        locked=ordered(node.rpc('listlockunspent')),
        transactions=ordered(node.rpc('listtransactions', '*', 100000, 0, True)),
        each={txid: node.rpc('gettransaction', txid, True) for txid in txids},
        salt=node.rpc('coinjoinsalt', 'get'),
    )


def without(found, txid):
    """`found` but for a payment of which its sender alone knows the time and that it spent mixed coins."""
    del found['each'][txid]
    found['transactions'] = [entry for entry in found['transactions'] if entry['txid'] != txid]
    return found


def differences(a, b, path=''):
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for key in sorted({*a, *b}) for d in differences(a.get(key), b.get(key), f'{path}.{key}')]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [d for i, pair in enumerate(zip(a, b)) for d in differences(*pair, f'{path}[{i}]')]
    return [] if a == b else [f'{path}: {str(a)[:300]} != {str(b)[:300]}']


def in_sessions(net, node):
    """The denominated amounts that the wallet has locked for its sessions."""
    found = (net.controller.rpc('gettxout', u['txid'], u['vout']) for u in node.rpc('listlockunspent'))
    return [number(o['value']) for o in found if o and number(o['value']) in DENOMINATIONS]


def finish_sync(net, nodes):
    for _ in range(12):
        net.bump(30)
        if all(n.rpc('mnsync', 'status')['IsBlockchainSynced'] for n in nodes):
            break
        time.sleep(1)
    for n in nodes:
        for _ in range(8):
            if n.rpc('mnsync', 'status')['IsSynced']:
                break
            n.rpc('mnsync', 'next')
        assert n.rpc('mnsync', 'status')['IsSynced'], n.name


def stop_mixing(net, clients):
    """Ends mixing, with the sessions that still wait: they hold coins locked, which `listunspent` omits.
    A masternode may charge a collateral when a session runs out, so all of them do and are in a block."""
    for c in (*clients, net.partner):
        c.rpc('coinjoin', 'stop')
        c.rpc('coinjoin', 'reset')
    for _ in range(12):
        net.bump(5)
        time.sleep(0.5)

    def settled():
        net.mine(1)
        return not any(n.rpc('getrawmempool') for n in net.nodes)
    capture.wait_for(settled, 'every transaction to be in a block')


def add_partner(net):
    """A dashd wallet that no check looks at: the others always find it to mix their last coins with."""
    net.partner = net.wallet_node('partner', 'dashd')
    net.partner.rpc('createwallet', WALLET, False, False, '', False, True, False)
    net.sync()
    net.controller.rpc('sendtoaddress', net.partner.rpc('getnewaddress'), PARTNER_FUNDS)


def refresh(net, node):
    """The node's coins become one, which it denominates and mixes anew."""
    node.rpc('coinjoin', 'stop')
    node.rpc('coinjoin', 'reset')
    node.rpc('sendall', [node.rpc('getnewaddress')])
    net.mine(1)
    node.rpc('coinjoin', 'start')


def short_of_rounds(net, node):
    """How many of the wallet's denominated coins still have rounds to go, and how many it has.
    `listunspent` omits the coins in a session: they do not count as done."""
    coins, waiting = denominated(node), len(in_sessions(net, node))
    return waiting + sum(u['coinjoin_rounds'] < ROUNDS for u in coins), len(coins) + waiting


def steps(net, clients, seconds, what, pause=lambda: time.sleep(1)):
    """Lets the clients and the partner mix for up to `seconds`; a block every sixth step unless
    `net.hold`. Each step calls `pause`."""
    end, step = time.monotonic() + seconds, 0
    found, last = 0, 0
    while time.monotonic() < end:
        step += 1
        net.bump(5)
        if step % 6 == 0 and not net.hold:
            net.mine(1)
            count = len(capture.accepted_dstx(net))
            if count > found:
                found, last = count, step
            elif step - last >= QUIET:
                refresh(net, net.partner)
                last = step
        pause()
        for c in (*clients, net.partner):
            capture.close_idle_masternode_connections(c, capture.rpc_masternodes(c))
        yield step
    for c in clients:
        say(f'{c.name}: {c.rpc("getcoinjoininfo")} {capture.mixing_lines(c)}')
    raise RuntimeError(f'not in {seconds} s: {what}')


def interrupt(net, clients, nodes, seconds):
    """Stops each of `nodes` once while it has its coins in a session, and has its wallet mix again after
    the restart. Returns the mixing transactions until then by the node."""
    earlier = {}

    def watch():
        end = time.monotonic() + 1
        while time.monotonic() < end:
            for node in nodes:
                if node in earlier:
                    continue
                states = {s['state'] for s in node.rpc('getcoinjoininfo')['sessions']}
                if not states & {'ACCEPTING_ENTRIES', 'SIGNING'}:
                    continue
                with stopped(net, node):
                    pass
                if WALLET not in node.rpc('listwallets'):
                    node.rpc('loadwallet', WALLET)
                # Longer than a session has to end: a mixing transaction from here on is of a new one.
                finish_sync(net, [node])
                earlier[node] = set(capture.accepted_dstx(net))
                node.rpc('coinjoin', 'start')
                say(f'{node.name}: stopped with sessions in {sorted(states)}')

    for step in steps(net, clients, seconds, 'each wallet of rdashd in a session', pause=watch):
        if len(earlier) == len(nodes):
            return earlier
        watch()
        # A wallet that is done has no more sessions to stop it in.
        for node in nodes if step % 6 == 0 else ():
            short, count = short_of_rounds(net, node)
            if node not in earlier and count and not short:
                say(f'{node.name}: done before it was stopped, mixes its coins anew')
                refresh(net, node)


def mixed_since(net, node, earlier):
    """The wallet's mixing transactions that are not among the `earlier` ones."""
    accepted = set(capture.accepted_dstx(net)) - earlier
    return [txid for txid, others in Ledger(net, node).own.items() if others and txid in accepted]


def mix(net, clients, interrupted, seconds):
    """Mixes until each coin has its rounds, and each of the `interrupted` wallets has mixed since."""
    for step in steps(net, clients, seconds, f'every coin at {ROUNDS} rounds'):
        if step % 6:
            continue
        left = {c.name: short_of_rounds(net, c) for c in clients}
        done = all(count and not short for short, count in left.values())
        if step % 30 == 0 or done:
            say(f'step {step}: {len(capture.accepted_dstx(net))} mixing transactions; '
                f'coins below {ROUNDS} rounds, of all: {left}')
        if done:
            idle = [node for node, earlier in interrupted.items() if not mixed_since(net, node, earlier)]
            if not idle:
                break
            for node in idle:
                refresh(net, node)
    stop_mixing(net, clients)


def tool(program, *args):
    out = subprocess.run([str(program), '-regtest', *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if out.returncode or out.stderr:
        raise RuntimeError(f'{Path(program).name} {args[-1]}: exit {out.returncode} {out.stderr}')


@contextlib.contextmanager
def stopped(net, node):
    """`node` down meanwhile: rdashd's wallet tool takes the lock of the data directory."""
    errors = node.reap()
    assert not errors, f'{node.name}: {errors}'
    yield
    node.args = [f'-mocktime={net.now}' if arg.startswith('-mocktime=') else arg for arg in node.args]
    node.stderr = open(node.dir / 'stderr.txt', 'ab')
    node.proc = subprocess.Popen(node.args, stdout=subprocess.DEVNULL, stderr=node.stderr)

    def ready():
        assert node.proc.poll() is None, (node.dir / 'stderr.txt').read_text()
        try:
            return node.rpc('getblockcount') is not None
        except (RuntimeError, OSError):
            return False
    capture.wait_for(ready, f'{node.name} to start again')
    node.rpc('addnode', f'127.0.0.1:{net.controller.port}', 'onetry')


def in_the_other(net, node, other, rdash_wallet, txids):
    """The state of `node`'s wallet in `other`, a node of the other program."""
    own = f'-datadir={node.dir}'
    to, name = f'-datadir={other.dir}', f'-wallet={node.name}'
    node.rpc('unloadwallet', WALLET)
    if node in net.ours:
        dump = SCRATCH / f'run-{os.getpid()}' / f'{node.name}.dump'
        try:
            with stopped(net, node):
                tool(rdash_wallet, own, f'-wallet={WALLET}', f'-dumpfile={dump}', 'dump')
            tool(net.binary.with_name('dash-wallet'), to, name, f'-dumpfile={dump}', 'createfromdump')
        finally:
            dump.unlink(missing_ok=True)
    else:
        with stopped(net, other):
            tool(rdash_wallet, to, name, 'import-core', str(node.dir / 'regtest/wallets' / WALLET / 'wallet.dat'))
    node.rpc('loadwallet', WALLET)
    other.rpc('loadwallet', node.name)
    return state(other, txids)


def check_wallet(net, node, other, rdash_wallet):
    """Both programs say the same of the wallet, and its own says it again after a reload."""
    txids = sorted(Ledger(net, node).own)
    before = state(node, txids)
    moved = in_the_other(net, node, other, rdash_wallet, txids)
    found = differences(before, moved) + differences(before, state(node, txids), ' after a reload')
    assert not found, f'{node.name}, its own program != the other: ' + '; '.join(found[:20])


def check_books(net, node):
    """The wallet has the coins that the blocks leave it, and names what each transaction cost it."""
    ledger = Ledger(net, node)
    coins = {(u['txid'], u['vout']): number(u['amount']) for u in node.rpc('listunspent', 0)}
    assert coins == ledger.coins, f'{node.name}: the wallet has {coins}, the blocks {ledger.coins}'
    mine = node.rpc('getbalances')['mine']
    assert number(mine['trusted']) == sum(coins.values()), f'{node.name}: {mine}'
    costs = []
    for txid, others in ledger.own.items():
        cost = ledger.paid[txid]
        if others:
            # A payment to the wallet, or a mixing transaction, which costs nothing.
            assert cost <= 0, f'{node.name}: {txid} cost {cost}'
        else:
            fee = -number(node.rpc('gettransaction', txid)['fee'])
            assert fee == cost, f'{node.name}: {txid} cost {cost}, the wallet says {fee}'
            costs.append(cost)
    mixing = sum(ledger.paid[txid] == 0 for txid in ledger.own)
    rounds = {}
    for u in denominated(node):
        rounds[u['coinjoin_rounds']] = rounds.get(u['coinjoin_rounds'], 0) + 1
    say(f'{node.name}: coins by rounds {dict(sorted(rounds.items()))}, mixed {mine["coinjoin"]} of {mine["trusted"]}, '
        f'{mixing} mixing transactions, {len(costs)} of its own that cost {sorted(map(str, costs))}')
    assert mixing and 0 < number(mine['coinjoin']) <= number(mine['trusted']), f'{node.name}: {mine}'


def pay_mixed(net, node, amount):
    return node.rpc('sendtoaddress', net.controller.rpc('getnewaddress'), str(amount), '', '', False, False, True)


def check_payment(net, node):
    """Pays with mixed coins only: from coins with their rounds, without change."""
    rounds = {(u['txid'], u['vout']): u['coinjoin_rounds'] for u in node.rpc('listunspent', 0)}
    amount = (number(node.rpc('getbalances')['mine']['coinjoin']) / 2).quantize(Decimal('0.00000001'))
    txid = pay_mixed(net, node, amount)
    tx = net.controller.rpc('decoderawtransaction', node.rpc('gettransaction', txid)['hex'])
    spent = [rounds[i['txid'], i['vout']] for i in tx['vin']]
    say(f'{node.name}: paid {amount} from coins of {sorted(spent)} rounds with {len(tx["vout"])} outputs')
    assert min(spent) >= ROUNDS, f'{node.name} paid with coins of {spent} rounds'
    assert len(tx['vout']) == 1, 'a payment from mixed coins has change'

    def relayed():
        net.bump(1)
        return txid in net.controller.rpc('getrawmempool')
    capture.wait_for(relayed, f'the payment by {node.name} to reach the miner')
    return txid


def check_refusal(net, nodes):
    """More than there is mixed is refused alike, though the wallets have it."""
    said = []
    for node in nodes:
        mixed = number(node.rpc('getbalances')['mine']['coinjoin'])
        assert number(node.rpc('getbalance')) > mixed + TOO_MUCH, f'{node.name}: nothing but mixed coins'
        try:
            pay_mixed(net, node, mixed + TOO_MUCH)
        except RuntimeError as error:
            said.append(str(error).split(': ', 1)[1])
        else:
            raise AssertionError(f'{node.name} paid more than it has mixed')
    assert len(set(said)) == 1, said


def run(net, args):
    clients = []
    for name, program, descriptors in CLIENTS:
        node = net.wallet_node(name, program)
        node.rpc('createwallet', WALLET, False, False, '', False, descriptors, False)
        clients.append(node)
        if program == 'rdashd':
            net.ours.append(node)
    others = {program: net.wallet_node(f'other-{program}', program) for program in ('dashd', 'rdashd')}
    add_partner(net)
    net.first_height = net.controller.rpc('getblockcount') + 1
    for node in clients:
        for amount in FUNDS:
            net.controller.rpc('sendtoaddress', node.rpc('getnewaddress'), amount)
    net.mine(2)
    finish_sync(net, [*clients, net.partner])
    versions = {n.name: n.rpc('getnetworkinfo')['subversion'] for n in net.nodes}
    say(f'masternodes on {net.masternode_program}; {versions}')
    for c in (*clients, net.partner):
        c.rpc('coinjoin', 'start')
    interrupted = interrupt(net, clients, net.ours, args.seconds)
    mix(net, clients, interrupted, args.seconds)
    for node, earlier in interrupted.items():
        later = mixed_since(net, node, earlier)
        assert later, f'{node.name} has not mixed since it was stopped'
        say(f'{node.name}: in {len(later)} mixing transactions since it was stopped')
    compare(net, clients, others, args.rdash_wallet)
    say(f'pass: masternodes on {net.masternode_program}, {len(capture.accepted_dstx(net))} mixing transactions')


def compare(net, clients, others, rdash_wallet):
    for node in clients:
        check_books(net, node)
    check_refusal(net, clients)
    for node in clients:
        other = others['dashd' if node in net.ours else 'rdashd']
        check_wallet(net, node, other, rdash_wallet)
        # rdashd pays: with its own wallet, or with dashd's that it has now.
        paid = check_payment(net, node if node in net.ours else other)
        net.mine(1)
        txids = sorted(Ledger(net, node).own)
        assert paid in txids
        found = differences(*(without(state(n, txids), paid) for n in (node, other)))
        assert not found, f'{node.name} after a payment, its own program != the other: ' + '; '.join(found[:20])
        other.rpc('unloadwallet', node.name)


def main(test=run, extra=()):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--setup', type=Path, default=SCRATCH / 'setup.json')
    parser.add_argument('--rdashd', type=Path, required=True)
    parser.add_argument('--rdash-wallet', type=Path, required=True)
    parser.add_argument('--masternodes', choices=('dashd', 'rdashd'), required=True)
    parser.add_argument('--seconds', type=int, default=2400, help='the time the wallets have to mix')
    parser.add_argument('--keep', action='store_true', help='keep the datadirs of a failed run')
    args = parser.parse_args()
    setup = json.loads(args.setup.read_text())
    dashd = Path(setup['dashd'])
    capture.verify_version(dashd)
    SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
    net = MixingNetwork(dashd, args.rdashd, Path(setup['network']), args.masternodes, extra)
    try:
        test(net, args)
    except BaseException:
        for node in net.nodes:
            if args.keep:
                say(f'{node.name}: {node.dir}')
                node.delete_datadir = lambda: []
        raise
    finally:
        net.close()
    if net.cleanup_errors:
        raise SystemExit('cleanup failed')


if __name__ == '__main__':
    main()
