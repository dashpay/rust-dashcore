# ch6a4-mnehf

- tag: v24.0.3 (5e7a58f8620be847c9d79a8951cb735229ebdddb)
- dashd: sha256 640c066fd9719e26fb0db33ada211599f5a65f5a7f29b22d5580d69a4776febd
- script: dash-coreimport/scripts/ch6a4-capture-mnehf.py --core <core> --tag v24.0.3 --dashd <dashd> --work <work> --out rdashd/tests/data/ch6a4-mnehf
- test argv: feature_mnehf.py --configfile=<work>/core/test/config.ini --nocleanup --tmpdir=<work>/ft --timeout-factor=4 --portseed=4242
- node0 command line: -createwalletbackups=0 -datadir=<work>/ft/node0 -debug= -debugexclude=libevent -debugexclude=leveldb -debugexclude=rand -llmqtestinstantsendparams=1:1 -llmqtestparams=1:1 -llmqtestplatformparams=1:1 -loglevel=trace -logsourcelocations= -logthreadnames= -logtimemicros= -maxsigcachesize=1 -mocktime=1417713337 -mocktime=1418923582 -par=2 -parbls=2 -persistmempool=0 -rpcthreads=2 -uacomment=testnode0 -v2transport=0 -vbparams=testdummy:1418923582:1419923582:0:4:4:4:5:1
- node0 conf: -regtest=1; [regtest] -bind=127.0.0.1; [regtest] -dip3params=2:2; [regtest] -discover=0; [regtest] -dnsseed=0; [regtest] -fallbackfee=0.00001; [regtest] -fixedseeds=0; [regtest] -keypool=1; [regtest] -listenonion=0; [regtest] -natpmp=0; [regtest] -peertimeout=999999999; [regtest] -port=16008; [regtest] -printtoconsole=0; [regtest] -rpcdoccheck=1; [regtest] -rpcport=26008; [regtest] -rpcservertimeout=99000; [regtest] -server=1; [regtest] -shrinkdebugfile=0; [regtest] -sporkkey=****; [regtest] -testactivationheight=v20@100; [regtest] -testactivationheight=mn_rr@100; [regtest] -tinyblk=1; [regtest] -unsafesqlitesync=1; [regtest] -upnp=0
- mocktime: 1418923582
- taken: node0/regtest/{blocks,chainstate,evodb,llmq,indexes}, blk and rev files cut at their last record, LevelDB LOG files left out
- tip: 09b6a590c37a5c73c878a0859460b47bbb98d53010611f5bbdc04f9aaee12baf at height 256
