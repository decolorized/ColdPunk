// Engine + firmware code without a browser: prints the wallet library's log.
(async()=>{const m=require('monero-ts');const {makeNode}=await import('./fakenode.mjs');const {ed25519}=await import('@noble/curves/ed25519.js');
const L=await import('../src/link.js');const F=await import('../src/monerofile.js');await F.initNative(require('fs').readFileSync('static/cn.wasm'));const {decode}=await import('../src/address.js');
const {execFileSync,spawn}=require('child_process');const D=process.env.DEVSIM;
const [sp,vw]=execFileSync(D,['--keys']).toString().trim().split('\n');
const le=b=>Buffer.from(b,'hex').reduceRight((n,x)=>n*256n+BigInt(x),0n);
const n=makeNode({spendPub:ed25519.Point.BASE.multiply(le(sp)).toBytes(),viewSec:Buffer.from(vw,'hex'),log:console.log});
await new Promise(r=>n.srv.listen(18099,'127.0.0.1',r));
const dev=spawn(D,[],{stdio:['pipe','pipe','inherit']});let acc=[],w8;dev.stdout.on('data',b=>{for(const x of b){if(x){acc.push(x);continue}const p=L.parse(L.cobsDecode(Uint8Array.from(acc)));acc=[];if(p&&p.cmd!==0x90)w8(p);else if(p)console.log('LOG',Buffer.from(p.payload).toString())}});
const call=(c,a,p)=>new Promise(r=>{w8=r;dev.stdin.write(Buffer.concat([L.cobsEncode(L.build(c,a,p)),Buffer.from([0])]))});
const pass=async(f,k)=>{await call(3,254,f);await new Promise(r=>setTimeout(r,300));const r=await call(4,k);if(r.cmd!==0x84)throw Error(Buffer.from(r.payload).toString());return r.payload};
const w0=await m.createWalletFull({networkType:0,password:'x',privateSpendKey:sp});const a=await w0.getPrimaryAddress();
const w=await m.createWalletFull({networkType:0,password:'x',primaryAddress:a,privateViewKey:vw,restoreHeight:0,server:'http://127.0.0.1:18099'});
await w.sync();
const ki=F.openKeyImages(await pass(F.fromHex(await w.exportOutputs(true)),1),vw,decode(a).spend);
await w.importKeyImages(ki.images.map(i=>new m.MoneroKeyImage(i.hex,i.signature)),ki.offset);console.log('ki',ki.images.length,await w.getBalance());
const t=await w.createTxs({accountIndex:0,address:'888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H',amount:1600000000000n,relay:false});
const u=F.fromHex(t[0].getTxSet().getUnsignedTxHex());require('fs').writeFileSync('/tmp/unsigned',u);
const s=await pass(u,3);require('fs').writeFileSync('/tmp/signed',s);
// the same set signed by wallet2 itself, to compare the layouts
await w0.importOutputs(await w.exportOutputs(true));const ref=await w0.signTxs(Buffer.from(u).toString('hex'));require('fs').writeFileSync('/tmp/signed_ref',F.fromHex(ref.getSignedTxHex()));
const imgs=async()=>{const k=new Map((await w.getOutputs()).map(o=>[o.getStealthPublicKey(),o.getKeyImage().getHex()]));return F.outputKeys(F.fromHex(await w.exportOutputs(true)),vw).map(x=>k.get(x))};
await m.LibraryUtils.setLogLevel(+(process.argv[2]||0));
for(const [k,f] of [['wallet2',process.argv[3]?ref.getSignedTxHex():null],['device',F.toHex(F.withKeyImages(s,vw,await imgs()))]])if(f)try{console.log(k,'submit',await w.submitTxs(f),n.sent.length)}catch(e){console.log(k,'ERR',e.message)}
process.exit(0)})().catch(e=>{console.error(e);process.exit(1)})
