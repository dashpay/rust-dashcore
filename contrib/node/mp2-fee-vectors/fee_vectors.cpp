// Records Dash Core's CBlockPolicyEstimator over a seeded stream of calls, for dashd-mempool's
// `fee::vectors_tests`. Built by fee-vectors.sh, which takes src/policy/fees.cpp, fees.h,
// feerate.cpp and their headers from the tag v24.0.2 unchanged and compiles fees.cpp into this
// file below the stand-ins.
//
// Stand-ins, each defining the include guard of the Core header it replaces, so the tag's copy
// is skipped:
//   logging.h                LogPrint and LogPrintf discard their arguments.
//   sync.h                   Mutex is std::mutex, LOCK a std::lock_guard, AssertLockHeld a no-op.
//   kernel/mempool_entry.h   CTxMemPoolEntry with the four getters fees.cpp calls: GetTx().GetHash(),
//                            GetFee(), GetTxSize() and GetHeight().
//   primitives/transaction.h empty (the entry stand-in carries the hash).
//   streams.h                AutoFile over a std::FILE*: read, write, operator<< and >>, IsNull.
//   util/fs.h                fs::path is std::filesystem::path; fsbridge::fopen is std::fopen.
//   util/system.h, random.h  empty (fees.cpp uses nothing from them).
// clientversion.h is the tag's, with CLIENT_VERSION_* set to 24.0.2 on the command line.
//
// A txid is the uint256 whose first 8 bytes are the event's id, little-endian, and the rest zero.
// Every f64 is the lower-case hex of its bit pattern. Output: JSON on stdout with
//   "events": the calls in order:
//     ["tx", id, height, fee, size, valid]          processTransaction(entry, valid)
//     ["block", height, [[id, height, fee, size]]]  processBlock(height, entries)
//     ["remove", id, in_block, ret]                 removeTx(hash, in_block) returned ret
//     ["flush"]                                     FlushUnconfirmed()
//     ["reload"]                                    Write to a file, then Read it into a fresh
//                                                   estimator, which replaces the current one
//     ["check", n]                                  checks[n] describes the estimator here
//   "raw_targets", "raw_thresholds": estimateRawFee's inputs at every check.
//   "checks": per check
//     "raw": [horizon, target, threshold index, feerate, pass[6], fail[6], decay, scale]
//     "smart": [conservative?, target 1..=1008]: [feerate, reason, returnedTarget, pass[6],
//              fail[6], decay, scale], or 0 when equal to the previous target's record
//              (desiredTarget is always the target)
//     "smart_out": estimateSmartFee at targets -5, 0, 1009 and 5000: [target, conservative?,
//              feerate, reason, desiredTarget, returnedTarget, pass[6], fail[6], decay, scale]
//     "highest": HighestTargetTracked per horizon (short, medium, long)
//     "state": Write's fields, parsed back from its bytes.

#include <consensus/amount.h>
#include <span.h>
#include <threadsafety.h>
#include <tinyformat.h>
#include <uint256.h>

#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <ios>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#define BITCOIN_LOGGING_H
namespace BCLog { enum LogFlags : uint32_t { ESTIMATEFEE = (1 << 8) }; }
#define LogPrint(category, ...) do { } while (0)
#define LogPrintf(...) do { } while (0)

#define BITCOIN_SYNC_H
using Mutex = std::mutex;
#define LOCK_CAT2(a, b) a##b
#define LOCK_CAT(a, b) LOCK_CAT2(a, b)
#define LOCK(cs) std::lock_guard<std::mutex> LOCK_CAT(lock_, __LINE__)(cs)
#define AssertLockHeld(cs) do { } while (0)

#define BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_UTIL_SYSTEM_H
#define BITCOIN_RANDOM_H

#define BITCOIN_KERNEL_MEMPOOL_ENTRY_H
struct StandInTx {
    uint256 hash;
    const uint256& GetHash() const { return hash; }
};
struct CTxMemPoolEntry {
    StandInTx tx;
    CAmount nFee;
    size_t nTxSize;
    unsigned int entryHeight;
    const StandInTx& GetTx() const { return tx; }
    const CAmount& GetFee() const { return nFee; }
    size_t GetTxSize() const { return nTxSize; }
    unsigned int GetHeight() const { return entryHeight; }
};

#define BITCOIN_UTIL_FS_H
namespace fs {
using path = std::filesystem::path;
inline std::string PathToString(const path& p) { return p.string(); }
}
namespace fsbridge {
inline std::FILE* fopen(const fs::path& p, const char* mode) { return std::fopen(p.c_str(), mode); }
}

#include <serialize.h>

#define BITCOIN_STREAMS_H
class AutoFile
{
    std::FILE* m_file;

public:
    explicit AutoFile(std::FILE* file) : m_file{file} {}
    ~AutoFile() { if (m_file) std::fclose(m_file); }
    AutoFile(const AutoFile&) = delete;
    AutoFile& operator=(const AutoFile&) = delete;
    bool IsNull() const { return m_file == nullptr; }
    std::FILE* Get() const { return m_file; }
    void read(Span<std::byte> dst)
    {
        if (std::fread(dst.data(), 1, dst.size(), m_file) != dst.size()) throw std::ios_base::failure("AutoFile::read: end of file");
    }
    void write(Span<const std::byte> src)
    {
        if (std::fwrite(src.data(), 1, src.size(), m_file) != src.size()) throw std::ios_base::failure("AutoFile::write: write failed");
    }
    template <typename T>
    AutoFile& operator<<(const T& obj)
    {
        ::Serialize(*this, obj);
        return *this;
    }
    template <typename T>
    AutoFile& operator>>(T&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

#include <policy/fees.cpp>

namespace {

// xorshift64*, for the stream only; the events record every input the estimator sees.
uint64_t g_x = 0x2545f4914f6cdd1dULL;
uint64_t Next()
{
    g_x ^= g_x >> 12;
    g_x ^= g_x << 25;
    g_x ^= g_x >> 27;
    return g_x * 0x2545f4914f6cdd1dULL;
}
uint64_t R(uint64_t n) { return Next() % n; }

uint256 Hash(uint64_t id)
{
    uint256 h;
    for (int i = 0; i < 8; ++i) h.begin()[i] = (id >> (8 * i)) & 0xff;
    return h;
}

std::string H(double v)
{
    uint64_t bits;
    std::memcpy(&bits, &v, 8);
    return strprintf("\"%x\"", bits);
}

struct PoolTx {
    uint64_t id;
    unsigned int height;
    CAmount fee;
    uint32_t size;
    bool sticky = false;
};

const char* g_sep = "";
std::unique_ptr<CBlockPolicyEstimator> g_est;
std::vector<PoolTx> g_pool;
std::vector<std::string> g_checks;
const fs::path g_absent{"/nonexistent/fee_estimates.dat"};

const std::vector<int> RAW_TARGETS{-1, 0, 1, 2, 3, 5, 12, 13, 24, 47, 48, 49, 100, 503, 1007, 1008, 1009};
const std::vector<double> RAW_THRESHOLDS{0.5, 0.6, 0.85, 0.95, 1.0, 1.5};
const FeeEstimateHorizon HORIZONS[3]{FeeEstimateHorizon::SHORT_HALFLIFE, FeeEstimateHorizon::MED_HALFLIFE, FeeEstimateHorizon::LONG_HALFLIFE};

void Event(const std::string& s)
{
    std::printf("%s\n%s", g_sep, s.c_str());
    g_sep = ",";
}

CTxMemPoolEntry Entry(const PoolTx& t) { return CTxMemPoolEntry{{Hash(t.id)}, t.fee, t.size, t.height}; }

void AddTx(const PoolTx& t, bool valid)
{
    Event(strprintf("[\"tx\",%u,%u,%d,%u,%s]", t.id, t.height, t.fee, t.size, valid ? "true" : "false"));
    g_est->processTransaction(Entry(t), valid);
}

void Remove(uint64_t id, bool in_block)
{
    bool ret = g_est->removeTx(Hash(id), in_block);
    Event(strprintf("[\"remove\",%u,%s,%s]", id, in_block ? "true" : "false", ret ? "true" : "false"));
}

void Block(unsigned int height, const std::vector<PoolTx>& txs)
{
    std::vector<CTxMemPoolEntry> owned;
    for (const auto& t : txs) owned.push_back(Entry(t));
    std::vector<const CTxMemPoolEntry*> entries;
    std::string s = strprintf("[\"block\",%u,[", height);
    for (size_t i = 0; i < txs.size(); ++i) {
        entries.push_back(&owned[i]);
        s += strprintf("%s[%u,%u,%d,%u]", i ? "," : "", txs[i].id, txs[i].height, txs[i].fee, txs[i].size);
    }
    Event(s + "]]");
    g_est->processBlock(height, entries);
}

std::string Bucket(const EstimatorBucket& b)
{
    return H(b.start) + "," + H(b.end) + "," + H(b.withinTarget) + "," + H(b.totalConfirmed) + "," + H(b.inMempool) + "," + H(b.leftMempool);
}

std::string Result(const EstimationResult& r)
{
    return Bucket(r.pass) + "," + Bucket(r.fail) + "," + H(r.decay) + "," + strprintf("%u", r.scale);
}

struct Reader {
    std::vector<unsigned char> b;
    size_t pos = 0;
    uint64_t Le(int n)
    {
        assert(pos + n <= b.size());
        uint64_t v = 0;
        for (int i = 0; i < n; ++i) v |= uint64_t(b[pos + i]) << (8 * i);
        pos += n;
        return v;
    }
    uint64_t Compact()
    {
        uint64_t c = Le(1);
        return c < 253 ? c : c == 253 ? Le(2) : c == 254 ? Le(4) : Le(8);
    }
    std::string Doubles()
    {
        std::string s = "[";
        for (uint64_t i = 0, n = Compact(); i < n; ++i) s += strprintf("%s\"%x\"", i ? "," : "", Le(8));
        return s + "]";
    }
    std::string Nested()
    {
        std::string s = "[";
        for (uint64_t i = 0, n = Compact(); i < n; ++i) s += (i ? "," : "") + Doubles();
        return s + "]";
    }
};

std::vector<unsigned char> WriteBytes()
{
    AutoFile f{std::tmpfile()};
    assert(g_est->Write(f));
    std::vector<unsigned char> bytes(std::ftell(f.Get()));
    std::rewind(f.Get());
    assert(std::fread(bytes.data(), 1, bytes.size(), f.Get()) == bytes.size());
    return bytes;
}

std::string State()
{
    Reader r{WriteBytes()};
    std::string s = strprintf("{\"version_required\":%d,", int32_t(r.Le(4)));
    s += strprintf("\"version_that_wrote\":%d,", int32_t(r.Le(4)));
    s += strprintf("\"best_seen_height\":%u,", uint32_t(r.Le(4)));
    s += strprintf("\"historical_first\":%u,", uint32_t(r.Le(4)));
    s += strprintf("\"historical_best\":%u,\"buckets\":", uint32_t(r.Le(4)));
    s += r.Doubles() + ",\"horizons\":[";
    for (int i = 0; i < 3; ++i) {
        s += strprintf("%s{\"decay\":\"%x\",", i ? "," : "", r.Le(8));
        s += strprintf("\"scale\":%u,\"feerate_avg\":", uint32_t(r.Le(4)));
        s += r.Doubles();
        s += ",\"tx_ct_avg\":" + r.Doubles();
        s += ",\"conf_avg\":" + r.Nested();
        s += ",\"fail_avg\":" + r.Nested() + "}";
    }
    assert(r.pos == r.b.size());
    return s + "]}";
}

void Check()
{
    Event(strprintf("[\"check\",%u]", g_checks.size()));
    std::string s = "{\"raw\":[";
    const char* sep = "";
    for (int h = 0; h < 3; ++h) {
        for (int target : RAW_TARGETS) {
            for (size_t t = 0; t < RAW_THRESHOLDS.size(); ++t) {
                EstimationResult r;
                CFeeRate fee = g_est->estimateRawFee(target, RAW_THRESHOLDS[t], HORIZONS[h], &r);
                s += strprintf("%s[%d,%d,%u,%d,%s]", sep, h, target, t, fee.GetFeePerK(), Result(r));
                sep = ",";
            }
        }
    }
    s += "],\"smart\":[";
    for (int conservative = 0; conservative < 2; ++conservative) {
        s += conservative ? ",[" : "[";
        std::string prev;
        for (int target = 1; target <= 1008; ++target) {
            FeeCalculation fc;
            CFeeRate fee = g_est->estimateSmartFee(target, &fc, conservative);
            assert(fc.desiredTarget == target);
            std::string rec = strprintf("[%d,%d,%d,%s]", fee.GetFeePerK(), int(fc.reason), fc.returnedTarget, Result(fc.est));
            s += (target > 1 ? "," : "") + (rec == prev ? std::string("0") : rec);
            prev = rec;
        }
        s += "]";
    }
    s += "],\"smart_out\":[";
    sep = "";
    for (int target : {-5, 0, 1009, 5000}) {
        for (int conservative = 0; conservative < 2; ++conservative) {
            FeeCalculation fc;
            CFeeRate fee = g_est->estimateSmartFee(target, &fc, conservative);
            s += strprintf("%s[%d,%d,%d,%d,%d,%d,%s]", sep, target, conservative, fee.GetFeePerK(), int(fc.reason),
                           fc.desiredTarget, fc.returnedTarget, Result(fc.est));
            sep = ",";
        }
    }
    s += strprintf("],\"highest\":[%u,%u,%u],\"state\":", g_est->HighestTargetTracked(HORIZONS[0]),
                   g_est->HighestTargetTracked(HORIZONS[1]), g_est->HighestTargetTracked(HORIZONS[2]));
    g_checks.push_back(s + State() + "}");
}

void Reload()
{
    Event("[\"reload\"]");
    AutoFile f{std::tmpfile()};
    assert(g_est->Write(f));
    std::rewind(f.Get());
    g_est = std::make_unique<CBlockPolicyEstimator>(g_absent, false);
    assert(g_est->Read(f));
}

PoolTx NewTx(uint64_t id, unsigned int tip)
{
    uint32_t size = 150 + R(9850);
    uint64_t kind = R(100);
    CAmount rate;
    if (kind < 3) {
        rate = 0;
    } else if (kind < 7) {
        rate = 1 + R(999);
    } else if (kind < 10) {
        rate = 10000000 + R(30000000);
    } else {
        rate = CAmount(1000.0 * std::pow(10.0, double(R(4000)) / 1000.0));
    }
    return PoolTx{id, tip, rate * CAmount(size) / 1000 + CAmount(R(3)), size};
}

// Chance in 1000 that a block takes a pool transaction of this feerate.
uint64_t MineChance(const PoolTx& t, bool busy)
{
    CAmount rate = t.size ? t.fee * 1000 / t.size : 0;
    uint64_t c = rate >= 1000000 ? 950 : rate >= 100000 ? 750 : rate >= 20000 ? 450 : rate >= 5000 ? 200 : rate >= 1000 ? 40 : 4;
    return busy ? c / 3 : c;
}

uint64_t g_next_id = 1;
unsigned int g_tip = 0;

void Round(int b, bool quiet)
{
    int n = quiet ? 0 : int(R(13));
    for (int i = 0; i < n; ++i) {
        PoolTx t = NewTx(g_next_id++, g_tip);
        if (g_tip > 0 && R(60) == 0) t.height = g_tip - 1;
        if (R(80) == 0) t.height = g_tip + 1;
        AddTx(t, R(12) != 0);
        g_pool.push_back(t);
    }
    if (b >= 100 && b < 106) {
        PoolTx t = NewTx(g_next_id++, g_tip);
        t.sticky = true;
        AddTx(t, true);
        g_pool.push_back(t);
    }
    if (!g_pool.empty() && R(40) == 0) AddTx(g_pool[R(g_pool.size())], true);
    for (size_t i = 0; i < g_pool.size();) {
        uint64_t r = R(400);
        if (r < 2 && !g_pool[i].sticky) {
            Remove(g_pool[i].id, r == 1);
            g_pool.erase(g_pool.begin() + i);
        } else {
            ++i;
        }
    }
    if (R(25) == 0) Remove(g_next_id + 1000000 + R(1000), false);

    bool stale = b % 211 == 0 && g_tip > 0;
    unsigned int height = stale ? g_tip - R(2) : g_tip + 1 + (b % 97 == 0 ? 2 : 0);
    bool busy = (b / 300) % 2 == 1;
    std::vector<PoolTx> mined;
    std::vector<PoolTx> kept;
    for (const auto& t : g_pool) (R(1000) < MineChance(t, busy) && !t.sticky ? mined : kept).push_back(t);
    std::vector<PoolTx> entries = mined;
    if (!entries.empty() && R(300) == 0) entries[R(entries.size())].height = height;
    Block(height, entries);
    for (const auto& t : mined) Remove(t.id, false);
    g_pool = kept;
    if (!stale) g_tip = height;
}

} // namespace

int main()
{
    g_est = std::make_unique<CBlockPolicyEstimator>(g_absent, false);
    std::printf("{\"tag\":\"v24.0.2\",\"raw_targets\":[");
    for (size_t i = 0; i < RAW_TARGETS.size(); ++i) std::printf("%s%d", i ? "," : "", RAW_TARGETS[i]);
    std::printf("],\"raw_thresholds\":[");
    for (size_t i = 0; i < RAW_THRESHOLDS.size(); ++i) std::printf("%s%s", i ? "," : "", H(RAW_THRESHOLDS[i]).c_str());
    std::printf("],\"events\":[");
    AddTx(PoolTx{g_next_id, 0, 5000, 250}, true);
    Remove(g_next_id++, false);
    for (int b = 1; b <= 2100; ++b) {
        Round(b, b > 1500 && b <= 1600);
        if (b == 3 || b == 150 || b == 1600 || b == 2100) Check();
    }
    g_est->FlushUnconfirmed();
    Event("[\"flush\"]");
    Reload();
    Check();
    g_tip += 7000;
    for (int b = 2101; b <= 2110; ++b) Round(b, false);
    Check();
    std::printf("\n],\"checks\":[");
    for (size_t i = 0; i < g_checks.size(); ++i) std::printf("%s\n%s", i ? "," : "", g_checks[i].c_str());
    std::printf("\n]}\n");
}
