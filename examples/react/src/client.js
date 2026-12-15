// Framework-independent. Access and refresh cookies stay HttpOnly.
export class AuthError extends Error {
  constructor(status, problem) {
    super(
      problem?.message ||
        {
          400: 'Check the fields or request a new code.',
          401: 'Sign in again or request a new code.',
          403: 'Check your credentials and try again.',
          429: 'Too many requests. Try again later.',
          503: 'Email is unavailable. Try again later.',
        }[status] ||
        'The request failed. Please try again.',
    )
    this.status = status
    this.reason = problem?.codeReason
  }
}

export class EasyAuth {
  #csrf = ''
  #refreshing
  constructor(base = '/auth') {
    if (!/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(base)) throw new TypeError('Expected a local path')
    this.base = base
  }

  async #send(path, method, data, retry) {
    const headers = new Headers({ 'X-EasyAuth-Request': '1' })
    if (data !== undefined) headers.set('Content-Type', 'application/json')
    if (this.#csrf && method !== 'GET') headers.set('X-EasyAuth-CSRF', this.#csrf)
    const result = await fetch(this.base + path, {
      method,
      headers,
      body: JSON.stringify(data),
      credentials: 'same-origin',
      redirect: 'error',
    })
    if (retry && result.status === 401) {
      await this.refresh()
      return this.#send(path, method, data, false)
    }
    const text = await result.text()
    let content
    try {
      content = JSON.parse(text)
    } catch {
      content = text
    }
    if (!result.ok) throw new AuthError(result.status, content)
    this.#csrf = result.headers.get('X-EasyAuth-CSRF') || this.#csrf
    return content
  }

  refresh() {
    this.#refreshing ??= this.#send('/refresh_token', 'POST').finally(() => {
      this.#refreshing = undefined
    })
    return this.#refreshing
  }
  async current() {
    try {
      return await this.profile()
    } catch (error) {
      if ([401, 403].includes(error.status)) return null
      throw error
    }
  }
  // Returns a native Response. Never replay a mutation on an upstream 401.
  async api(path, options = {}) {
    if (
      path.includes('\\') ||
      !path.startsWith('/api/') ||
      !new URL(path, 'https://example.test').pathname.startsWith('/api/')
    ) {
      throw new TypeError('Expected an /api/ path')
    }
    const send = () => {
      const headers = new Headers(options.headers)
      headers.set('X-EasyAuth-Request', '1')
      if (this.#csrf) headers.set('X-EasyAuth-CSRF', this.#csrf)
      return fetch(path, { ...options, headers, credentials: 'same-origin', redirect: 'error' })
    }
    const response = await send()
    if (response.status !== 401 || !['GET', 'HEAD'].includes((options.method || 'GET').toUpperCase()))
      return response
    await this.refresh()
    return send()
  }
  async logout() {
    await this.#send('/logout', 'POST')
    this.#csrf = ''
  }
  login = (login, password) => this.#send('/authentication', 'POST', { login, password })
  register = (userDetailsForm, loginPasswordForm) =>
    this.#send('/registration', 'POST', { userDetailsForm, loginPasswordForm })
  profile = () => this.#send('/get_user_details', 'GET', undefined, true)
  save = (details) => this.#send('/save_user_details', 'PUT', details, true)
  avatar = () => this.#send('/get_user_avatar', 'GET', undefined, true)
  upload = (base64Image) => this.#send('/upload_user_avatar', 'POST', { base64Image }, true)
  removeAvatar = () => this.#send('/delete_user_avatar', 'DELETE', undefined, true)
  deleteAccount = () => this.#send('/delete_current_user', 'DELETE', undefined, true)
  providers = () => this.#send('/oauth/providers', 'GET')
  start = (provider) => this.#send('/oauth/start/' + encodeURIComponent(provider), 'POST')
  finish = () => this.#send('/oauth/finish', 'POST')
  loginSocial = (social) => this.#send('/authentication_social', 'POST', social)
  registerSocial = (userDetailsForm, socialAuthenticationForm) =>
    this.#send('/registration_social', 'POST', { userDetailsForm, socialAuthenticationForm })
  credentials = () => this.#send('/get_credentials_list', 'GET', undefined, true)
  unlock = (proof) => this.#send('/get_temporary_change_credentials_token', 'POST', proof, true)
  changeLogin = (temporaryToken, newLogin) =>
    this.#send('/change_login', 'POST', { temporaryToken, newLogin })
  changePassword = (temporaryToken, newPassword) =>
    this.#send('/change_password', 'POST', { temporaryToken, newPassword })
  addLogin = (temporaryToken, loginPasswordForm) =>
    this.#send('/add_login_password', 'POST', { temporaryToken, loginPasswordForm })
  deleteLogin = (token) => this.#send('/delete_login_password', 'DELETE', { token })
  link = (temporaryToken, socialAuthenticationForm) =>
    this.#send('/add_social', 'POST', { temporaryToken, socialAuthenticationForm })
  unlink = (temporaryToken, socialName) =>
    this.#send('/delete_social', 'DELETE', { temporaryToken, socialName })
  changeEmail = (email, changeCredentialsAccessForm) =>
    this.#send('/change_email', 'POST', { email, changeCredentialsAccessForm })
  sendCode = () => this.#send('/send_validate_email_token', 'POST', undefined, true)
  verifyEmail = (code) =>
    this.#send('/user_validate_email/' + encodeURIComponent(code.trim()), 'POST', undefined, true)
  recover = (email) => this.#send('/send_restore_email', 'POST', { email })
  verifyCode = (token) => this.#send('/verify_new_login_password', 'POST', { token })
  reset = (token, login, password) =>
    this.#send('/restore_login_password', 'POST', { token, login, password })
}
