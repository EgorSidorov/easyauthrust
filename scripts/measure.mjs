// Synthetic account on --demo only. Warm up before timing the complete HTTP round trip.
import http from 'node:http'
import assert from 'node:assert/strict'
import { session, base } from './demo.mjs'
const {headers,register,send}=session()
await register()
const workers=16
const agent=new http.Agent({keepAlive:true,maxSockets:workers})
function check(){
  return new Promise((ok,fail)=>{
    http.get(base+'/session/check',{headers,agent,timeout:5000},r=>{
      r.resume()
      r.once('end',()=>r.statusCode===204?ok():fail(new Error('Unexpected '+r.statusCode)))
      r.once('error',fail)
    }).once('timeout',function(){this.destroy(new Error('Timeout'))}).once('error',fail)
  })
}
async function run(count){
  const times=[]
  const start=performance.now()
  await Promise.all(Array.from({length:workers},async()=>{
    for(let i=0;i<count;i++){
      const t=performance.now()
      await check()
      times.push(performance.now()-t)
    }
  }))
  const elapsed=performance.now()-start
  times.sort((a,b)=>a-b)
  assert.equal(times.length,count*workers)
  const pct=p=>Number(times[Math.ceil(p*times.length)-1].toFixed(3))
  return {workers,requests:times.length,rps:Math.round(1000*times.length/elapsed),p50_ms:pct(.50),p95_ms:pct(.95),p99_ms:pct(.99)}
}
try{
  await run(100)
  for(let i=0;i<3;i++) console.log(JSON.stringify(await run(1250)))
}finally{
  agent.destroy()
  await send('DELETE','/delete_current_user')
}
