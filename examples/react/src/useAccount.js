import { useEffect, useRef, useState } from 'react'

export const providerName = { google: 'Google', apple: 'Apple', vk: 'VK ID' }

export function useAccount(client, onChange) {
  const [user, setUser] = useState(null)
  const [screen, setScreen] = useState('loading')
  const [providers, setProviders] = useState([])
  const [social, setSocial] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const started = useRef(false)
  function show(next, message = '') {
    setError('')
    setNotice(message)
    setScreen(next)
    if (!['security', 'join'].includes(next)) setSocial(null)
  }
  async function run(action) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await action()
    } catch (e) {
      setError(e.message || 'Please try again.')
      setScreen((previous) => (previous === 'loading' ? 'login' : previous))
    } finally {
      setBusy(false)
    }
  }
  function update(profile, message, next) {
    setUser(profile)
    show(next || (profile ? 'profile' : 'login'), message)
    onChange?.(profile)
  }
  async function reload(message, next) {
    update(await client.current(), message, next)
  }
  async function signIn(login, password) {
    await client.login(login, password)
    await reload()
  }
  async function join(details, credentials) {
    if (social) await client.registerSocial(details, social)
    else await client.register(details, credentials)
    await reload()
  }
  async function start(name, mode = 'login') {
    const { url } = await client.start(name)
    // Only the intent is persisted. Proofs stay in memory.
    sessionStorage.setItem('ea.intent', mode)
    window.location.assign(url)
  }
  async function initialize() {
    const query = new URLSearchParams(location.search)
    const result = query.get('ea')
    if (result) {
      query.delete('ea')
      history.replaceState(null, '', location.pathname + (query.size ? '?' + query : '') + location.hash)
    }
    setProviders(await client.providers())
    if (!result) return reload()
    const mode = sessionStorage.getItem('ea.intent')
    sessionStorage.removeItem('ea.intent')
    if (result !== 'ready' || !mode) return reload('Sign-in was cancelled. Please try again.')
    const { registered, social: proof } = await client.finish()
    if (mode === 'verify') {
      if (!registered) return reload('That provider is not linked.')
      setSocial(proof)
      return reload('Choose a login and password.', 'security')
    }
    if (mode === 'link') {
      if (registered) return reload('This account is already linked.')
      setSocial(proof)
      return reload(
        'Confirm your current sign-in method to link ' + providerName[proof.name] + '.',
        'security',
      )
    }
    if (!registered) {
      setSocial(proof)
      show('join')
      return
    }
    await client.loginSocial(proof)
    await reload()
  }
  useEffect(() => {
    if (!started.current) {
      started.current = true
      run(initialize)
    }
  }, [])
  async function leave() {
    await client.logout()
    update(null)
  }
  return {
    client,
    user,
    screen,
    show,
    run,
    error,
    notice,
    busy,
    providers,
    start,
    social,
    signIn,
    join,
    reload,
    leave,
    update,
  }
}
