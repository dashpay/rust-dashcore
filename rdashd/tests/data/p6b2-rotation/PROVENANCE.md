# p6b2-rotation

- tag: v24.0.2 (e6dc05c1fe2d82278edebf6e4cc00af2642cdc28)
- dashd: sha256 0c16f8fd2abbfe23edd1fd19f51d0950f439a19c94dc351508b6f397b0712761
- script: dash-coreimport/scripts/p6b2-capture-rotation.py --core <core> --tag v24.0.2 --dashd <dashd> --work <work> --out <out> --portseed 4343
- test argv: feature_llmq_rotation.py --configfile=<work>/core/test/config.ini --nocleanup --tmpdir=<work>/ft --timeout-factor=4 --portseed=4343
- node0 command line: -createwalletbackups=0 -datadir=<work>/ft/node0 -debug= -debugexclude=libevent -debugexclude=leveldb -debugexclude=rand -llmqtestinstantsendparams=4:4 -llmqtestparams=4:4 -llmqtestplatformparams=4:4 -loglevel=trace -logsourcelocations= -logthreadnames= -logtimemicros= -maxsigcachesize=1 -mocktime=1417713337 -mocktime=1417713350 -par=2 -parbls=2 -rpcthreads=2 -uacomment=testnode0 -v2transport=0 -vbparams=testdummy:999999999999:999999999999
- node0 conf: -regtest=1; [regtest] -bind=127.0.0.1; [regtest] -dip3params=2:2; [regtest] -discover=0; [regtest] -dnsseed=0; [regtest] -fallbackfee=0.00001; [regtest] -fixedseeds=0; [regtest] -keypool=1; [regtest] -listenonion=0; [regtest] -natpmp=0; [regtest] -peertimeout=999999999; [regtest] -port=18028; [regtest] -printtoconsole=0; [regtest] -rpcdoccheck=1; [regtest] -rpcport=28028; [regtest] -rpcservertimeout=99000; [regtest] -server=1; [regtest] -shrinkdebugfile=0; [regtest] -sporkkey=****; [regtest] -testactivationheight=v20@300; [regtest] -testactivationheight=mn_rr@300; [regtest] -tinyblk=1; [regtest] -unsafesqlitesync=1; [regtest] -upnp=0
- mocktime: 1417713350
- taken: node0/regtest/{blocks,chainstate,evodb,llmq,indexes}, blk and rev files cut at their last record, LevelDB LOG files left out
- tip: 0f3d7c1cee0c4a4ef9b77b0a31ced6ef281aad7c773dcec11c31db66521084f4 at height 452
- branch: 3e4dff7087edaaab80d059a5d3802dd0c301d67e8d486e4199927aed1fcfe109 at height 444, valid-headers
