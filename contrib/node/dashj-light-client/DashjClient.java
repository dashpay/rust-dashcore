// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

import org.bitcoinj.core.Address;
import org.bitcoinj.core.BlockChain;
import org.bitcoinj.core.Coin;
import org.bitcoinj.core.Context;
import org.bitcoinj.core.MasternodeSync;
import org.bitcoinj.core.Message;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.core.Peer;
import org.bitcoinj.core.PeerAddress;
import org.bitcoinj.core.PeerGroup;
import org.bitcoinj.core.StoredBlock;
import org.bitcoinj.core.Transaction;
import org.bitcoinj.core.TransactionConfidence;
import org.bitcoinj.core.Utils;
import org.bitcoinj.core.listeners.DownloadProgressTracker;
import org.bitcoinj.core.listeners.PreMessageReceivedEventListener;
import org.bitcoinj.crypto.BLSScheme;
import org.bitcoinj.evolution.SimplifiedMasternodeList;
import org.bitcoinj.evolution.SimplifiedMasternodeListEntry;
import org.bitcoinj.manager.DashSystem;
import org.bitcoinj.params.RegTestParams;
import org.bitcoinj.quorums.ChainLockSignature;
import org.bitcoinj.quorums.InstantSendLock;
import org.bitcoinj.quorums.LLMQParameters;
import org.bitcoinj.quorums.SimplifiedQuorumList;
import org.bitcoinj.script.Script;
import org.bitcoinj.store.SPVBlockStore;
import org.bitcoinj.utils.ListenerRegistration;
import org.bitcoinj.utils.Threading;
import org.bitcoinj.wallet.DeterministicSeed;
import org.bitcoinj.wallet.SendRequest;
import org.bitcoinj.wallet.Wallet;
import org.dashj.bls.BLSJniLibrary;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * dashj's SPV client and wallet with one peer, wired as Dash Wallet for Android wires them.
 *
 * Takes one JSON command per line on stdin and answers each with one JSON line on stdout.
 * Arguments: data directory, peer port, clock (Unix time), V19 height, V20 height.
 */
public class DashjClient {
    private static final int[] QUORUM_TYPES = {100, 103, 104, 106};
    private static final List<String> events = new ArrayList<>();
    private static final Set<String> locksReceived = ConcurrentHashMap.newKeySet();
    private static volatile long chainLockReceived = -1;

    private final File dir;
    private final Context context;
    private final DashSystem system;
    private final Wallet wallet;
    private final SPVBlockStore blockStore;
    private final SPVBlockStore headerStore;
    private final BlockChain blockChain;
    private final BlockChain headerChain;
    private final PeerGroup peerGroup;

    private static void event(String text) {
        synchronized (events) {
            events.add(text);
        }
    }

    /**
     * What dashj 24.0.0 has wrong about regtest, set to Dash Core's values: it checks the genesis block
     * and then hands out another one, it has testnet's spork address, and its llmq_test_dip0024 does not
     * rotate and has other thresholds.
     */
    private static NetworkParameters regtest() throws Exception {
        LLMQParameters rotated = LLMQParameters.fromType(LLMQParameters.LLMQType.LLMQ_TEST_DIP0024);
        field(LLMQParameters.class, "useRotation").set(rotated, true);
        field(LLMQParameters.class, "minSize").set(rotated, 4);
        field(LLMQParameters.class, "threshold").set(rotated, 3);

        RegTestParams params = RegTestParams.get();
        field(NetworkParameters.class, "strSporkAddress").set(params, "yj949n1UH6fDhw6HtVE5VMj2iSTaSWBMcW");
        field(RegTestParams.class, "genesis").set(null, field(NetworkParameters.class, "genesisBlock").get(params));
        return params;
    }

    private static Field field(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private DashjClient(File dir, int port, int v19, int v20) throws Exception {
        this.dir = dir;
        NetworkParameters params = regtest();
        params.setV19Active(v19);
        params.setV20Active(v20);
        BLSScheme.setLegacyDefault(false);
        context = new Context(params);
        context.setDebugMode(true);
        Context.propagate(context);

        EnumSet<MasternodeSync.SYNC_FLAGS> flags = MasternodeSync.SYNC_DEFAULT_SPV.clone();
        flags.add(MasternodeSync.SYNC_FLAGS.SYNC_HEADERS_MN_LIST_FIRST);
        flags.add(MasternodeSync.SYNC_FLAGS.SYNC_BLOCKS_AFTER_PREPROCESSING);
        system = new DashSystem(context);
        system.initDash(true, true, flags, MasternodeSync.VERIFY_DEFAULT_SPV);

        File walletFile = new File(dir, "wallet");
        if (walletFile.exists()) {
            wallet = Wallet.loadFromFile(walletFile);
        } else {
            byte[] entropy = new byte[16];
            long birthday = params.getGenesisBlock().getTimeSeconds();
            wallet = Wallet.fromSeed(params, new DeterministicSeed(entropy, "", birthday), Script.ScriptType.P2PKH);
        }

        blockStore = new SPVBlockStore(params, new File(dir, "blocks"));
        headerStore = new SPVBlockStore(params, new File(dir, "headers"));
        blockChain = new BlockChain(context, wallet, blockStore);
        headerChain = new BlockChain(context, headerStore);
        system.initDashSync(dir.getPath());

        peerGroup = new PeerGroup(params, blockChain, headerChain);
        listenFirst(this::received);
        system.setPeerGroupAndBlockChain(peerGroup, blockChain, headerChain);
        peerGroup.setDownloadTxDependencies(0);
        peerGroup.addWallet(wallet);
        system.addWallet(wallet);
        peerGroup.addAddress(new PeerAddress(params, InetAddress.getByName("127.0.0.1"), port));
        peerGroup.setMaxConnections(1);
        peerGroup.setUseCompressedHeaders(false);
        peerGroup.setMaxStalls(0); // It hangs up on a peer that has no new block for ten seconds.

        peerGroup.addPreBlocksDownloadListener(Threading.THREAD_POOL, peer -> peerGroup.triggerPreBlockDownloadComplete());
        blockChain.addReorganizeListener(Threading.SAME_THREAD, (split, oldBlocks, newBlocks) ->
            event("reorg at " + split.getHeight() + ", " + oldBlocks.size() + " blocks out, " + newBlocks.size() + " in"));
        wallet.addCoinsReceivedEventListener(Threading.SAME_THREAD, (w, tx, before, after) ->
            event("received " + tx.getTxId() + " " + after.subtract(before).value));
        wallet.addCoinsSentEventListener(Threading.SAME_THREAD, (w, tx, before, after) ->
            event("sent " + tx.getTxId() + " " + before.subtract(after).value));

        peerGroup.startAsync();
        peerGroup.startBlockChainDownload(new DownloadProgressTracker(true));
    }

    /** Adds a listener in front of dashj's own, which take the locks out of the stream. */
    @SuppressWarnings("unchecked")
    private void listenFirst(PreMessageReceivedEventListener listener) throws Exception {
        List<ListenerRegistration<PreMessageReceivedEventListener>> listeners =
            (List<ListenerRegistration<PreMessageReceivedEventListener>>)
                field(PeerGroup.class, "peersPreMessageReceivedEventListeners").get(peerGroup);
        listeners.add(0, new ListenerRegistration<>(listener, Threading.SAME_THREAD));
    }

    private Message received(Peer peer, Message message) {
        if (message instanceof InstantSendLock) {
            locksReceived.add(((InstantSendLock) message).getTxId().toString());
        } else if (message instanceof ChainLockSignature) {
            chainLockReceived = Math.max(chainLockReceived, ((ChainLockSignature) message).getHeight());
        }
        return message;
    }

    private static JSONObject tip(BlockChain chain) {
        StoredBlock head = chain.getChainHead();
        return new JSONObject().put("height", head.getHeight()).put("hash", head.getHeader().getHash().toString());
    }

    private static JSONObject masternode(SimplifiedMasternodeListEntry entry) {
        return new JSONObject()
            .put("proRegTxHash", entry.getProRegTxHash().toString())
            .put("confirmedHash", entry.getConfirmedHash().toString())
            .put("service", entry.getService().toString().replace("[0:0:0:0:0:0:0:0]", "[::]"))
            .put("pubKeyOperator", entry.getPubKeyOperator().toString(entry.getVersion() == 1))
            .put("votingAddress", Address.fromPubKeyHash(RegTestParams.get(), entry.getKeyIdVoting().getBytes()).toString())
            .put("nVersion", entry.getVersion())
            .put("nType", entry.getType())
            .put("isValid", entry.isValid());
    }

    private JSONObject masternodes() {
        SimplifiedMasternodeList list = system.masternodeListManager.getListAtChainTip();
        JSONArray entries = new JSONArray();
        list.forEachMN(false, entry -> entries.put(masternode((SimplifiedMasternodeListEntry) entry)));
        return new JSONObject()
            .put("height", list.getHeight())
            .put("hash", list.getBlockHash().toString())
            .put("root", list.size() == 0 ? "" : list.calculateMerkleRoot().toString())
            .put("list", entries);
    }

    private JSONObject quorums() {
        JSONObject all = new JSONObject();
        for (int type : QUORUM_TYPES) {
            SimplifiedQuorumList list = system.masternodeListManager.getQuorumListAtTip(LLMQParameters.LLMQType.fromValue(type));
            JSONArray entries = new JSONArray();
            list.forEachQuorum(false, commitment -> {
                if (commitment.getLlmqType().getValue() == type) {
                    entries.put(new JSONObject()
                        .put("quorumHash", commitment.getQuorumHash().toString())
                        .put("quorumIndex", commitment.toJson().getInt("quorumIndex"))
                        .put("quorumPublicKey", commitment.getQuorumPublicKey().toString(false)));
                }
            });
            all.put(Integer.toString(type), new JSONObject().put("height", list.getHeight()).put("list", entries));
        }
        return all;
    }

    private JSONObject transactions() {
        TreeMap<String, JSONObject> all = new TreeMap<>();
        for (Transaction tx : wallet.getTransactions(true)) {
            TransactionConfidence confidence = tx.getConfidence();
            JSONObject entry = new JSONObject()
                .put("type", confidence.getConfidenceType().toString())
                .put("instantLocked", confidence.isTransactionLocked())
                .put("lockReceived", locksReceived.contains(tx.getTxId().toString()))
                .put("chainLocked", confidence.isChainLocked())
                .put("rejected", confidence.hasRejections())
                .put("value", tx.getValue(wallet).value);
            if (confidence.getConfidenceType() == TransactionConfidence.ConfidenceType.BUILDING) {
                entry.put("height", confidence.getAppearedAtChainHeight()).put("depth", confidence.getDepthInBlocks());
            }
            all.put(tx.getTxId().toString(), entry);
        }
        return new JSONObject(all);
    }

    private JSONObject state() {
        JSONObject state = new JSONObject()
            .put("peers", peerGroup.getConnectedPeers().size())
            .put("stage", peerGroup.getSyncStage().name())
            .put("blocks", tip(blockChain))
            .put("headers", tip(headerChain))
            .put("masternodes", masternodes())
            .put("quorums", quorums())
            .put("balance", wallet.getBalance(Wallet.BalanceType.ESTIMATED).value)
            .put("spendable", wallet.getBalance(Wallet.BalanceType.AVAILABLE_SPENDABLE).value)
            .put("transactions", transactions())
            .put("chainlockReceived", chainLockReceived);
        StoredBlock locked = system.chainLockHandler.getBestChainLockBlock();
        if (locked != null) {
            state.put("chainlock", new JSONObject()
                .put("height", locked.getHeight())
                .put("hash", locked.getHeader().getHash().toString()));
        }
        synchronized (events) {
            state.put("events", new JSONArray(events));
        }
        return state;
    }

    private JSONObject send(String address, long value) throws Exception {
        Address to = Address.fromString(RegTestParams.get(), address);
        Transaction tx = wallet.sendCoins(SendRequest.to(to, Coin.valueOf(value))).tx;
        return new JSONObject().put("txid", tx.getTxId().toString()).put("fee", tx.getFee().value);
    }

    private void stop() throws Exception {
        peerGroup.stop();
        peerGroup.removeWallet(wallet);
        system.removeWallet(wallet);
        system.close();
        wallet.saveToFile(new File(dir, "wallet"));
        blockStore.close();
        headerStore.close();
    }

    private JSONObject run(JSONObject command) throws Exception {
        switch (command.getString("command")) {
            case "clock":
                Utils.setMockClock(command.getLong("time"));
                return new JSONObject();
            case "address":
                return new JSONObject().put("address", wallet.freshReceiveAddress().toString());
            case "send":
                return send(command.getString("address"), command.getLong("value"));
            case "state":
                return state();
            case "stop":
                stop();
                return new JSONObject();
            default:
                throw new IllegalArgumentException(command.toString());
        }
    }

    public static void main(String[] args) throws Exception {
        BLSJniLibrary.init();
        Utils.setMockClock(Long.parseLong(args[2]));
        DashjClient client = new DashjClient(
            new File(args[0]), Integer.parseInt(args[1]), Integer.parseInt(args[3]), Integer.parseInt(args[4]));
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            JSONObject command = new JSONObject(line);
            JSONObject answer;
            try {
                answer = client.run(command);
            } catch (Exception e) {
                e.printStackTrace();
                answer = new JSONObject().put("error", e.toString());
            }
            System.out.println(answer);
            if (command.getString("command").equals("stop")) {
                break;
            }
        }
        System.exit(0);
    }
}
