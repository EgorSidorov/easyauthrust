// Local demo only. Never read a real host, account or key from the environment.
import { randomUUID } from 'node:crypto'
import assert from 'node:assert/strict'
export const base = 'http://127.0.0.1:8080'
export function session(){
  const ident = randomUUID()
  const credentials = {login:ident, password:randomUUID()}
  const headers = {origin:'http://localhost:5173','X-EasyAuth-Request':'1','Content-Type':'application/json'}
  async function send(method, path, data, status=200) {
    const response=await fetch(base+path,{method,headers,body:JSON.stringify(data),redirect:'error',signal:AbortSignal.timeout(12000)})
    assert.equal(response.status,status,method+' '+path.split('/')[1]+' returned '+response.status)
    const cookies=response.headers.getSetCookie()
    if(cookies.length) headers.cookie=cookies.map(x=>x.split(';')[0]).join('; ')
    const csrf=response.headers.get('x-easyauth-csrf')
    if(csrf) headers['X-EasyAuth-CSRF']=csrf
    const text=await response.text()
    return text ? JSON.parse(text) : null
  }
  async function register(email){
    await send('POST','/registration',{userDetailsForm:{nickName:ident,email,language:'en'},loginPasswordForm:credentials},201)
  }
  return {headers,credentials,send,register}
}
