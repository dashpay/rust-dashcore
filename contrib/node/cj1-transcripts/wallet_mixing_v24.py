#!/usr/bin/env python3
"""Wallets mix across the activation of V24 and convert denominations after it (US-CJS-04, US-CJ-07).

The network and the checks are wallet_mixing.py's. A session that opens before V24 is active ends
well after it. Then two wallets have ten mixed coins of the smallest denomination and one of the
next, and two have nine of the next and none of the smallest, one of rdashd and one of dashd each:
the first promote and the others demote, ten to one, with each other.

No wallet without conversions is here: the last release before them, v23.1, does not take the
blocks after V24. capture.py's scenario `rebalance` has such a client and sees it turned away.
"""
from decimal import Decimal
import re

import capture
import wallet_mixing as base
from wallet_mixing import ROUNDS, WALLET, number, say, steps

SMALL, LARGE = Decimal('0.00100001'), Decimal('0.0100001')
# The most that Core takes for a collateral: such a coin is never denominated.
COLLATERAL = Decimal('0.0004')
HEIGHT = 440
VBPARAMS = f'-vbparams=v24:0:999999999999:{HEIGHT}:10:8:6:5:0'
# name, program, funds
PROMOTERS = (('dashd-promotes', 'dashd', '0.0275'), ('rdashd-promotes', 'rdashd', '0.0275'))
DEMOTERS = (('dashd-demotes', 'dashd', '0.1075'), ('rdashd-demotes', 'rdashd', '0.1075'))


def v24_active(net):
    return net.controller.rpc('getdeploymentinfo')['deployments']['v24']['active']


def open_sessions(client):
    """The sessions that a dashd client has joined and that have not ended yet."""
    log = capture.whole_log(client)
    ended = set(re.findall(r'DSCOMPLETE -- nMsgSessionID (\d+)', log))
    return set(re.findall(r'Set nSessionID to (\d+)', log)[-4:]) - ended


def completed(client):
    return set(re.findall(r'DSCOMPLETE -- nMsgSessionID (\d+) .*Transaction created successfully', capture.whole_log(client)))


class Shapes:
    """What each wallet put into the mixing transactions and took out, by denomination."""

    def __init__(self, net, clients):
        self.net, self.clients, self.seen, self.outputs, self.mine = net, clients, {}, {}, {}

    def output(self, txid, n):
        if txid not in self.outputs:
            tx = self.net.controller.rpc('getrawtransaction', txid, True)
            self.outputs[txid] = [(number(o['value']), o['scriptPubKey'].get('address')) for o in tx['vout']]
        return self.outputs[txid][n]

    def owner(self, address):
        if address not in self.mine:
            self.mine[address] = next((c.name for c in self.clients if c.rpc('getaddressinfo', address)['ismine']), None)
        return self.mine[address]

    def update(self):
        """{txid: {wallet: (small in, small out, large in, large out)}}"""
        for txid in capture.accepted_dstx(self.net):
            if txid in self.seen:
                continue
            tx = self.net.controller.rpc('getrawtransaction', txid, True)
            coins = [(0, self.output(i['txid'], i['vout'])) for i in tx['vin']]
            coins += [(1, self.output(txid, n)) for n in range(len(tx['vout']))]
            found = {}
            for side, (value, address) in coins:
                counts = found.setdefault(self.owner(address), [0, 0, 0, 0])
                counts[side + (2 if value == LARGE else 0)] += 1
                assert value in (SMALL, LARGE), f'{txid}: {value}'
            self.seen[txid] = {name: tuple(counts) for name, counts in found.items()}
        return self.seen


def cross(net, clients, seconds):
    """A session is open when V24 becomes active, and ends well."""
    dashds = [c for c in clients if c not in net.ours]
    # Blocks have to come until the wallets have their coins.
    for _ in steps(net, clients, seconds, 'the first mixing transactions'):
        if len(capture.accepted_dstx(net)) > 1:
            break
    net.mine(HEIGHT - 3 - net.controller.rpc('getblockcount'))
    net.hold = True
    assert not v24_active(net)
    before = set()
    for step in steps(net, clients, seconds, 'a session that is open across the activation'):
        if not before:
            before = {i for c in dashds for i in open_sessions(c)}
            if before:
                net.mine(3)
                assert v24_active(net)
                opened = step
                say(f'V24 is active at {net.controller.rpc("getblockcount")}, sessions {before} are open')
            continue
        after = {i for c in dashds for i in completed(c)}
        if before & after:
            say(f'session {before & after}, opened before, is complete {step - opened} steps later')
            break
        if not any(open_sessions(c) & before for c in dashds):
            raise RuntimeError(f'none of the sessions {before} was completed')
    net.hold = False


def coins(node):
    return [u for u in base.denominated(node) if u['spendable']]


def has_mixed(net, node, count, value):
    """Whether at least `count` coins of `value` are mixed fully: no RPC names those, only their sum."""
    others = sum(number(u['amount']) for u in base.denominated(node)
                 if number(u['amount']) != value and u['coinjoin_rounds'] >= ROUNDS)
    others += sum(amount for amount in base.in_sessions(net, node) if amount != value)
    return number(node.rpc('getbalances')['mine']['coinjoin']) - others >= count * value


def keep_large(net, node):
    """Sweeps all but the wallet's coins of LARGE to the controller, which sends coins for collaterals
    back: with nothing to make new small coins from, the wallet demotes to have some."""
    rest = [u for u in node.rpc('listunspent', 0) if number(u['amount']) != LARGE]
    node.rpc('sendall', [net.controller.rpc('getnewaddress')], None, 'unset', None,
             dict(inputs=[dict(txid=u['txid'], vout=u['vout']) for u in rest]))
    net.controller.rpc('sendmany', '', {node.rpc('getnewaddress'): str(COLLATERAL) for _ in range(8)})
    say(f'{node.name}: swept {len(rest)} coins, {len(base.denominated(node))} of {LARGE} left')


def run(net, args):
    clients, funds = [], {}
    for name, program, amount in (*PROMOTERS, *DEMOTERS):
        node = net.wallet_node(name, program)
        node.rpc('createwallet', WALLET, False, False, '', False, True, False)
        funds[node] = Decimal(amount)
        clients.append(node)
        if program == 'rdashd':
            net.ours.append(node)
    others = {program: net.wallet_node(f'other-{program}', program) for program in ('dashd', 'rdashd')}
    base.add_partner(net)
    promoters, demoters = clients[:2], clients[2:]
    net.first_height = net.controller.rpc('getblockcount') + 1
    for node in clients:
        net.controller.rpc('sendtoaddress', node.rpc('getnewaddress'), str(funds[node]))
    net.mine(2)
    base.finish_sync(net, [*clients, net.partner])
    say(f'masternodes on {net.masternode_program}; {[(n.name, n.rpc("getnetworkinfo")["protocolversion"]) for n in net.nodes]}')
    for c in (*clients, net.partner):
        c.rpc('coinjoin', 'start')
    cross(net, clients, args.seconds)

    shapes = Shapes(net, [*clients, net.partner])
    promoted, demoted = (10, 0, 0, 1), (0, 10, 1, 0)

    def did():
        seen = shapes.update()
        return {c.name: {s[c.name] for s in seen.values() if c.name in s} for c in clients}

    for step in steps(net, clients, args.seconds, 'the mixed coins to convert'):
        done = did()
        ready = {c.name: promoted in done[c.name] or has_mixed(net, c, 10, SMALL) for c in promoters}
        ready |= {c.name: has_mixed(net, c, 1, LARGE) for c in demoters}
        if step % 30 == 0:
            say(f'step {step}: {len(shapes.seen)} mixing transactions; ready {ready}')
        if all(ready.values()):
            break
    # A session that ended after the sweep would spend a swept coin first.
    base.stop_mixing(net, clients)
    for c in demoters:
        keep_large(net, c)
    net.mine(1)
    assert all({number(u['amount']) for u in base.denominated(c)} == {LARGE} for c in demoters)
    for c in (*clients, net.partner):
        c.rpc('coinjoin', 'start')

    for step in steps(net, clients, args.seconds, 'a conversion by each wallet'):
        done = did()
        if step % 30 == 0:
            say(f'step {step}: {len(shapes.seen)} mixing transactions; {done}')
        if all(promoted in done[c.name] for c in promoters) and all(demoted in done[c.name] for c in demoters):
            break
    conversions = 0
    for txid, wallets in shapes.update().items():
        converts = {name for name, shape in wallets.items() if shape in (promoted, demoted)}
        for name in wallets.keys() - converts:
            small_in, small_out, large_in, large_out = wallets[name]
            assert small_in == small_out and large_in == large_out and not (small_in and large_in), wallets
        if converts:
            conversions += 1
            say(f'{txid[:16]}: {wallets}')
    say(f'{conversions} of {len(shapes.seen)} mixing transactions have conversions')

    base.stop_mixing(net, clients)
    for node in clients:
        other = others['dashd' if node in net.ours else 'rdashd']
        base.check_wallet(net, node, other, args.rdash_wallet)
        other.rpc('unloadwallet', node.name)
        rounds = sorted(u['coinjoin_rounds'] for u in base.denominated(node))
        say(f'{node.name}: the same in the other program; coins of {rounds} rounds, target {ROUNDS}')
    say(f'pass: masternodes on {net.masternode_program}, V24, {len(shapes.seen)} mixing transactions')


if __name__ == '__main__':
    base.main(run, extra=[VBPARAMS])
