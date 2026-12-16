const fs=require('fs'),assert=require('assert'),D=__dirname;
eval(fs.readFileSync(D+'/core.js','utf8').replace(/^const /gm,'var ')+fs.readFileSync(D+'/samples.js','utf8').replace(/^const /gm,'var '));
let n=0;const t=(name,f)=>{try{f();n++;console.log('ok  ',name)}catch(e){console.log('FAIL',name,'\n',e.stack.split('\n').slice(0,6).join('\n'));process.exitCode=1}};
// geometric check: no edge sample point inside a foreign node/label, no boxes overlapping
function bez(d){const P=[];let c;for(const m of d.matchAll(/([MLC])([^MLC]+)/g)){const a=m[2].trim().split(/[ ,]+/).map(Number);if(m[1]=='M')c=a;else if(m[1]=='L'){for(let i=0;i<=10;i++)P.push([c[0]+(a[0]-c[0])*i/10,c[1]+(a[1]-c[1])*i/10]);c=a}else{for(let i=0;i<=20;i++){const t=i/20,u=1-t;P.push([0,1].map(k=>u**3*c[k]+3*u*u*t*a[k]+3*u*t*t*a[2+k]+t**3*a[4+k]))}c=a.slice(4)}}return P}
function geo(G,L){const boxes=[...L.nodes.map(x=>({...x,k:x.id})),...L.edges.filter(e=>e.lab).map(e=>({...e.lab,k:e.id}))];let bad=0;
 for(let i=0;i<boxes.length;i++)for(let j=i+1;j<boxes.length;j++){const a=boxes[i],b=boxes[j];if(a.x<b.x+b.w-.5&&b.x<a.x+a.w-.5&&a.y<b.y+b.h-.5&&b.y<a.y+a.h-.5)bad++}
 for(const e of L.edges)if(!e.loop)for(const [x,y] of bez(e.d))for(const b of boxes)if(b.k!==e.id&&b.k!==e.from&&b.k!==e.to&&x>b.x+1&&x<b.x+b.w-1&&y>b.y+1&&y<b.y+b.h-1)bad++;return bad}
for(const s of SAMPLES)t('sample: '+s.name,()=>{const M=buildModel(s.text);assert.deepEqual(M.warnings,[]);assert(!M.findings.some(f=>f.sev=='broken'),JSON.stringify(M.findings.filter(f=>f.sev=='broken')));
 for(const P of M.policies.values())for(const sp of[false,true]){const G=policyGraph(M,P.id,sp),L=layoutGraph(G.nodes,G.edges);assert.equal(geo(G,L),0,'overlap '+P.id);console.log('    ',P.id,sp?'split':'merged',L.nodes.length+'n',L.edges.length+'e','cross',L.crossings,Math.round(L.x1)+'x'+Math.round(L.y1-L.y0))}
 console.log('     vs',M.virtualsFor([...M.policies.values()].find(p=>!p.isMacro).id).map(x=>[x.v.ip,x.v.port,x.v.ssl].join(' ')));M.findings.forEach(f=>console.log('     ',f.kind,f.id,'-',f.msg));JSON.parse(JSON.stringify(exportModel(M)))});
t('tricky syntax',()=>{const r=parseConfig(String.raw`root@(bigip1)(cfg-sync Standalone)(Active)(/Common)(tmos)# list apm
#TMSH-VERSION: 16.1
# comment with { brace
apm policy policy-item /Common/a {
    caption "has } brace and \"quotes\" #not comment"
    # inner } comment
    rules {
        {
            caption Yes
            expression expr {
                [mcget {session.a}] == 1 &&
                [mcget {session.b}] contains "x"
            }
            next-item /Common/b
        }
        {
            caption esc
            expression "expr { [mcget {session.a}] matches_regex \"^\\d+\\.x$\" }"
        }
    }
}
ltm rule /Common/r {
when X { log "unbalanced quote }
set a \{ 
}
sys dns {
    name-servers { 1.1.1.1 8.8.8.8 }
}
apm policy policy-item /Common/c { caption "One line" color 1 item-type action rules { { caption A expression "expr {1}" next-item /Common/d } { caption fallback next-item /Common/e } } }
`);assert.deepEqual(r.warnings,[]);const k=r.objects;assert.equal(k.length,4);assert.equal(val(k[0].entries,'caption'),'has } brace and "quotes" #not comment');
 const R=sub(k[0].entries,'rules');assert.equal(val(R[0].block,'next-item'),'/Common/b');assert(/&&\s+\[mcget \{session.b\}\] contains "x"\s+\}$/.test(val(R[0].block,'expression')));assert.equal(val(R[1].block,'expression'),String.raw`expr { [mcget {session.a}] matches_regex "^\d+\.x$" }`);
 assert.equal(k[2].kind,'sys dns');const O=sub(k[3].entries,'rules');assert.equal(O.length,2);assert.equal(val(O[0].block,'next-item'),'/Common/d');assert.equal(val(k[3].entries,'caption'),'One line')});
t('recovers from missing brace',()=>{const r=parseConfig('apm aaa ldap a {\n  x 1\n  y {\n    z 2\n  }\napm aaa ldap b {\n  x 1\n}\napm aaa ldap c {\n  x "open\n}\napm aaa ldap d {\n}\n');console.log('     ',r.warnings,r.objects.map(o=>o.name));assert.deepEqual(r.objects.map(o=>o.name),['a','b','d'])});
t('unqualified names, partitions, CRLF, cycles, dangling',()=>{const M=buildModel(`apm policy access-policy p {
  default-ending e
  items {
    s { }
    a { }
    e { }
  }
  start-item s
}
apm policy policy-item s { caption Start item-type entry rules { { caption fallback next-item a } } }
apm policy policy-item a {
  caption A
  rules {
    { 
      caption loop
      next-item a
    }
    {
      caption back
      next-item s
    }
    {
      caption gone
      next-item zzz
    }
  }
}
apm policy policy-item e { caption Deny item-type ending }
apm profile access prof { access-policy p }
ltm virtual v6 {
  destination 2001:db8::10.443
  profiles {
    prof { }
    clientssl { context clientside }
  }
}`.replace(/\n/g,'\r\n').replace(/\r/g,''));const G=policyGraph(M,'/Common/p',false),L=layoutGraph(G.nodes,G.edges);assert.equal(G.nodes.length,4);assert.equal(geo(G,L),0);const v=M.virtualsFor('/Common/p')[0].v;assert.deepEqual([v.ip,v.port,v.ssl[0]],['2001:db8::10','443','/Common/clientssl']);console.log('     ',M.findings.map(f=>f.id+': '+f.msg))});
t('random graphs never overlap',()=>{let s=7;const rnd=k=>(s=(s*16807)%2147483647)%k;for(let g=0;g<60;g++){const N=5+rnd(40),nodes=[...Array(N)].map((_,i)=>({id:'n'+i})),edges=[];for(let i=0;i<N-1;i++)for(let k=0;k<1+rnd(3);k++){const to=rnd(12)?i+1+rnd(Math.min(N-i-1,8)):rnd(N);edges.push({id:i+'#'+k,from:'n'+i,to:'n'+to,label:'L'.repeat(1+rnd(22))})}assert.equal(geo({},layoutGraph(nodes,edges)),0,'graph '+g)}});
t('large config speed',()=>{const big=Array.from({length:120},(_,i)=>SAMPLES[i%3].text.replace(/\/Common\//g,`/P${i}/`)).join('\n');const a=Date.now(),M=buildModel(big),ms=Date.now()-a;console.log('     ',(big.length/1e6).toFixed(1)+'MB',M.objects.length,'objects',ms+'ms');assert(ms<3000)});
console.log(n,'passed');
