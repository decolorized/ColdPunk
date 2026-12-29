import {build} from 'esbuild';import {readFileSync} from 'node:fs';import {festive} from './src/season.js';
const EMPTY=/^(fs|net|tls|http|https|crypto|child_process|web-worker|socks-proxy-agent|#monero-ts\/monero\.js)$/;
export const stub={name:'stub',setup(b){
  b.onResolve({filter:EMPTY},a=>({path:a.path,namespace:'stub'}));
  b.onResolve({filter:/^(assert|path)$/},a=>({path:a.path,namespace:'mini'}));
  b.onLoad({filter:/.*/,namespace:'stub'},()=>({contents:'module.exports={}',loader:'js'}));
  b.onLoad({filter:/.*/,namespace:'mini'},a=>({loader:'js',contents:a.path==='assert'
   ?'const A=(v,m)=>{if(!v)throw new Error(m||"assertion failed")};A.equal=(a,b,m)=>A(a==b,m);A.strictEqual=(a,b,m)=>A(a===b,m);A.notEqual=(a,b,m)=>A(a!=b,m);A.fail=m=>A(false,m);A.deepEqual=(a,b,m)=>A(JSON.stringify(a)===JSON.stringify(b),m);module.exports=A;'
   :'module.exports={normalize:p=>p,join:(...a)=>a.join("/")}'}));}};
const VERSION=JSON.parse(readFileSync('static/manifest.json','utf8')).version;
export async function bundle(entry,out,extra={}){
 const r=await build({entryPoints:[entry],bundle:true,outfile:out,format:'iife',platform:'browser',target:'chrome116',charset:'utf8',legalComments:'none',minify:true,metafile:true,loader:{'.wasm':'binary','.png':'dataurl'},define:{__VERSION__:JSON.stringify(VERSION),'process.env.NODE_ENV':'"production"',global:'globalThis'},plugins:[stub],logLevel:'warning',...extra});
 return Object.values(r.metafile.outputs)[0].bytes;}
import fs from 'node:fs';import {gunzipSync} from 'node:zlib';
fs.rmSync('dist',{recursive:true,force:true});fs.cpSync('static','dist',{recursive:true});
// Chrome never changes the icons of the manifest by itself, so the day of the
// build decides (src/season.js; SEASON=plain or SEASON=new-year to force it).
// Both small sets go along for the toolbar, static/background.js.
const HAT='tools/art/new-year/';
export const newYear=process.env.SEASON?process.env.SEASON==='new-year':festive();
for(const n of [16,32]){fs.copyFileSync(`static/icons/${n}.png`,`dist/icons/plain-${n}.png`);fs.copyFileSync(`${HAT}${n}.png`,`dist/icons/hat-${n}.png`);}
if(newYear)for(const n of [16,32,48,128])fs.copyFileSync(`${HAT}${n}.png`,`dist/icons/${n}.png`);
// monero-ts carries its WASM as gzip + base64 inside the worker script, which
// no archiver can compress again (the archive on the ColdPunk device). Here it
// is a script of its own: a string with one character for each byte. That packs
// almost like the plain file, and a page opened from a folder can load it too,
// see src/platform.js. The worker gets the address of the WASM as its name.
{const s=fs.readFileSync('node_modules/monero-ts/dist/monero.worker.js','latin1');
 const m=[...s.matchAll(/"data:application\/octet-stream;base64,([A-Za-z0-9+/=]{1000,})"/g)];
 if(m.length!==1)throw new Error('monero.worker.js: one embedded WASM expected, found '+m.length);
 let w=Buffer.from(m[0][1],'base64');if(w[0]===0x1f&&w[1]===0x8b)w=gunzipSync(w);
 if(w.readUInt32LE(0)!==0x6d736100)throw new Error('monero.worker.js: not a WASM module');
 const ESC={'\\':'\\\\','"':'\\"','\n':'\\n','\r':'\\r'};
 fs.writeFileSync('dist/monero.wasm.js','moneroWasm="'+w.toString('latin1').replace(/[\\"\n\r]/g,c=>ESC[c])+'"');
 const js=s.replace(m[0][0],()=>'self.name').replace(/\n\/\/# sourceMappingURL=.*\s*$/,'\n');
 fs.writeFileSync('dist/monero.worker.js','function moneroWorker(){'+js+'}\nif(typeof document==="undefined")moneroWorker();\n','latin1');}
fs.copyFileSync('node_modules/monero-ts/LICENSE.txt','dist/monero-ts.LICENSE.txt');
console.log('icons:',newYear?'new year':'plain');
console.log('app.js',await bundle('src/app.js','dist/app.js'));
