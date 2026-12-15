import { createServer } from 'node:net'
import { randomUUID } from 'node:crypto'
import assert from 'node:assert/strict'
import { session } from './demo.mjs'

const messages=[]
const sockets=new Set()
const mailbox=createServer(socket=>{
  sockets.add(socket)
  socket.on('close',()=>sockets.delete(socket))
  socket.on('error',()=>socket.destroy())
  socket.setTimeout(15000,()=>socket.destroy())
  socket.write('220 localhost SMTP\r\n')
  let pending='',body=false
  socket.on('data',data=>{
    pending+=data.toString()
    if(pending.length>65536) return socket.destroy()
    while(true){
      const sep=body?'\r\n.\r\n':'\r\n'
      const i=pending.indexOf(sep)
      if(i<0)break
      const line=pending.slice(0,i)
      pending=pending.slice(i+sep.length)
      if(body){ messages.push(line);body=false }
      else if(line==='DATA'){body=true;socket.write('354 Continue\r\n');continue}
      else if(line==='QUIT'){socket.end('221 Bye\r\n');return}
      socket.write('250 localhost\r\n')
    }
  })
})
function code(){
  const msg=messages.shift()
  assert.ok(msg,'Expected a local message')
  const s=msg.split('\r\n\r\n').at(-1).replaceAll('=\r\n','')
  const token=/code is ([a-zA-Z0-9]+)/.exec(s)?.[1]
  assert.ok(token,'Expected a code in the body')
  return token
}
await new Promise((ok,fail)=>mailbox.on('error',fail).listen(1025,'127.0.0.1',ok))
try{
  const {send,register,credentials}=session()
  const email=randomUUID()+'@example.test'
  await register(email)
  const first=code()
  await send('POST','/send_validate_email_token')
  const next=code()
  await send('POST','/user_validate_email/'+first,undefined,400)
  await send('POST','/user_validate_email/'+next)
  await send('POST','/user_validate_email/'+next,undefined,400)
  assert.equal((await send('GET','/get_user_details')).emailValidated,true)
  const other=randomUUID()+'@example.test'
  await send('POST','/change_email',{email:other,changeCredentialsAccessForm:{loginPasswordForm:credentials}})
  assert.equal((await send('GET','/get_user_details')).emailValidated,false)
  await send('POST','/user_validate_email/'+code())
  await send('POST','/send_restore_email',{email})
  assert.equal(messages.length,0)
  await send('POST','/send_restore_email',{email:other})
  const token=code()
  assert.equal(await send('POST','/verify_new_login_password',{token}),true)
  credentials.password=randomUUID()
  await send('POST','/restore_login_password',{token,...credentials})
  assert.equal(await send('POST','/verify_new_login_password',{token}),false)
  await send('GET','/get_user_details',undefined,401)
  await send('POST','/authentication',credentials)
  await send('DELETE','/delete_current_user')
  console.log('SMTP, verification, address change, single-use recovery, revocation and deletion passed')
}finally{
  mailbox.close()
  for(const s of sockets)s.destroy()
}
