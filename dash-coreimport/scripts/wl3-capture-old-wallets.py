#!/usr/bin/env python3
"""WL3 fixture capture: wallets that older releases of Dash Core wrote, with what v24.0.7 says of
each. Not part of Core. Run:

    python3 wl3-capture-old-wallets.py --bindir <v24.0.7>/bin --releases <dir> --outdir <out>

`<dir>` has a directory per release, `v0.16.1.1` to `v22.1.3`, each with `bin/dashd` and
`bin/dash-cli`. The files are those of wl3-capture-wallets.py, without `<name>.dump`; the RPC
answers are of a v24.0.7 node that loads a copy of the wallet and has the same chain. The two nodes
are no peers: this script hands the blocks and the payments over.
"""
import argparse
import importlib.util
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("wallets", f"{HERE}/wl3-capture-wallets.py")
wallets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wallets)

# Those of wallet_backwards_compatibility.py, and the last v22.
RELEASES = ["v0.16.1.1", "v0.17.0.3", "v18.2.2", "v19.3.0", "v20.1.1", "v21.1.1", "v22.1.3"]
# These make a wallet that `-wallet` names and that is not there.
MAKE_AT_START = ["v0.16.1.1", "v0.17.0.3", "v18.2.2"]
WITH_DESCRIPTORS = ["v21.1.1", "v22.1.3"]
SEED = ["-usehd=1", f"-mnemonic={wallets.LEGAL}", "-mnemonicpassphrase=TREZOR"]


class Old:
    """A node of an old release with one wallet, beside the v24.0.7 node that mines."""

    def __init__(self, rig, bindir, datadir, name, seeded, descriptors, passphrase):
        self.rig, self.bindir, self.datadir, self.name = rig, bindir, datadir, name
        release = os.path.basename(os.path.dirname(bindir))
        self.creates = release not in MAKE_AT_START
        self.args = SEED if seeded and not self.creates else [f"-usehd={int(seeded)}"]
        self.args = [*self.args, f"-mocktime={rig.time}"]
        if not self.creates:
            self.args.append(f"-wallet={name}")
        self.blocks = 0
        self.meta = {"descriptors": descriptors, "watch_only": False,
                     "wallet_passphrase": passphrase}
        # `upgradetohd` takes no descriptor wallet there: those have a random phrase.
        phrase = seeded and not descriptors
        if phrase:
            self.meta |= {"mnemonic": wallets.LEGAL, "mnemonic_passphrase": "TREZOR"}
        self.start()
        if self.creates:
            kind = [descriptors, False] if release in WITH_DESCRIPTORS else []
            self.call("createwallet", name, False, phrase, "", False, *kind)
            if phrase:
                self.call("upgradetohd", wallets.LEGAL, "TREZOR", wallet=name)
        if passphrase:
            # Older nodes stop after this.
            said = self.call("encryptwallet", passphrase, wallet=name)
            if "stopping" in str(said):
                self.node.proc.wait(timeout=120)
                self.start()
            self.unlock()

    def start(self):
        self.node = wallets.Node(self.bindir, self.datadir, self.args)

    def call(self, method, *params, wallet=None):
        return self.node.call(method, *params, wallet=wallet)

    def own(self, method, *params):
        return self.call(method, *params, wallet=self.name)

    def unlock(self):
        if self.meta["wallet_passphrase"]:
            self.own("walletpassphrase", self.meta["wallet_passphrase"], 100000)

    def catch_up(self):
        new = self.rig.node
        self.call("setmocktime", self.rig.time)
        while self.blocks < new.call("getblockcount"):
            self.blocks += 1
            block = new.call("getblock", new.call("getblockhash", self.blocks), 0)
            # The text itself: `call` would read a block of digits as a number.
            said = self.node.cli("submitblock", block)
            assert said == "", said
        assert self.call("getbestblockhash") == new.call("getbestblockhash")

    def pay(self, address, amount, *comments):
        txid = self.own("sendtoaddress", address, amount, *comments)
        self.rig.node.call("sendrawtransaction", self.own("gettransaction", txid)["hex"])

    def mine(self):
        self.rig.mine()
        self.catch_up()

    def use(self, extra):
        rig = self.rig
        self.catch_up()
        rig.fund(self.own("getnewaddress", ""), 5)
        rig.fund(self.own("getnewaddress", "savings"), "2.5")
        rig.fund(self.own("getnewaddress", "tab\there and % and \u00e9"), 1)
        self.mine()
        self.pay(rig.mine_to, "1.25", "rent", "landlord")
        self.mine()
        extra(self)
        self.mine()
        # Of a payment without a confirmation, too.
        self.pay(rig.mine_to, "0.5")

    def stop(self):
        self.node.stop()
        network = os.path.join(self.datadir, "regtest")
        for path in (os.path.join(network, "wallets", self.name), os.path.join(network, self.name)):
            if os.path.isdir(path):
                path = os.path.join(path, "wallet.dat")
            if os.path.isfile(path):
                return path
        raise RuntimeError(f"{self.name} is not there")


def loose(old):
    """What a legacy wallet takes in: a key, a watched address, a multisig of an own key."""
    old.own("importprivkey", wallets.wif("loose"), "imported", False)
    other = old.rig.node.call("getnewaddress", wallet="miner")
    old.own("importaddress", other, "watched", False)
    mine = old.own("getnewaddress", "cosigner")
    multisig = old.own("addmultisigaddress", 1, [mine], "one of one")
    address = multisig["address"] if isinstance(multisig, dict) else multisig
    for to, amount in ((other, "0.6"), (address, "0.75")):
        old.rig.fund(to, amount)


def accounts(old):
    """Only the oldest one still moves amounts between accounts."""
    loose(old)
    old.own("move", "savings", "rent", "0.25")


def described(old):
    text = f"pkh({wallets.wif('single')})"
    text += "#" + old.call("getdescriptorinfo", text)["checksum"]
    done = old.own("importdescriptors", [{"desc": text, "timestamp": 0, "label": "single key"}])
    assert done[0]["success"], done


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bindir", required=True)
    parser.add_argument("--releases", required=True)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--only", nargs="+", default=RELEASES)
    args = parser.parse_args()
    outdir = os.path.abspath(args.outdir)
    workdir = outdir + ".work"
    os.umask(0o077)
    os.makedirs(outdir, exist_ok=True)
    os.makedirs(workdir)
    rig = wallets.Rig(wallets.Node(args.bindir, f"{workdir}/new", []))
    walletdir = f"{workdir}/new/regtest/wallets"
    old = None
    try:
        rig.meta = {}
        reader = rig.node.call("getnetworkinfo")["subversion"]
        for release in args.only:
            bindir = f"{os.path.abspath(args.releases)}/{release}/bin"
            short = release.removeprefix("v0.").removeprefix("v").split(".")[0]
            # Name, whether it has a phrase and descriptors, its passphrase, and what is its own.
            kinds = [("hd", True, False, wallets.WALLET_PASS, lambda old: None),
                     ("loose", False, False, "", accounts if short == "16" else loose)]
            if release in WITH_DESCRIPTORS:
                kinds += [("open", True, True, "", described),
                          ("encrypted", True, True, wallets.WALLET_PASS, described)]
            for kind, seeded, descriptors, passphrase, extra in kinds:
                name = f"{'desc' if descriptors else 'bdb'}-v{short}-{kind}"
                old = Old(rig, bindir, f"{workdir}/{name}", name, seeded, descriptors, passphrase)
                version = old.call("getnetworkinfo")["subversion"]
                old.use(extra)
                file, rig.meta[name] = old.stop(), old.meta
                old = None
                shutil.copyfile(file, f"{outdir}/{name}.dat")
                wallets.dump_records(rig.node, file, name, outdir)
                os.makedirs(f"{walletdir}/{name}")
                shutil.copyfile(file, f"{walletdir}/{name}/wallet.dat")
                print(name, version, os.path.getsize(file), "bytes", flush=True)
                rig.node.call("loadwallet", name)
                rig.mine()
                rig.node.call("syncwithvalidationinterfacequeue")
                rig.capture(name)
                rig.node.call("unloadwallet", name)
                truth = {"core": version, "read_by": reader, **rig.meta.pop(name)}
                with open(f"{outdir}/{name}.json", "w") as f:
                    json.dump(truth, f, indent=1, ensure_ascii=False,
                              default=lambda amount: format(amount, "f"))
                    f.write("\n")
    finally:
        for node in (rig.node, old and old.node):
            if node and node.proc.poll() is None:
                node.proc.terminate()
                node.proc.wait(timeout=120)


if __name__ == "__main__":
    sys.exit(main())
