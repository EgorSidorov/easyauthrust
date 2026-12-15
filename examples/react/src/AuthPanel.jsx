import React, { useEffect, useState } from 'react'
import {
  ArrowRight,
  ArrowLeft,
  KeyRound,
  UserRound,
  LogOut,
  Mail,
  LockKeyhole,
  Eye,
  EyeOff,
  ShieldCheck,
} from 'lucide-react'
import { useAccount, providerName } from './useAccount.js'
import './panel.css'

function Field({ label, type = 'text', icon: Icon, ...props }) {
  const [visible, setVisible] = useState(false)
  return (
    <label>
      {label}
      <span className="ea-input">
        {Icon && <Icon aria-hidden="true" size={18} />}
        <input required type={visible ? 'text' : type} {...props} />
        {type === 'password' && (
          <button
            className="ea-eye"
            type="button"
            aria-label={visible ? 'Hide password' : 'Show password'}
            onClick={() => setVisible(!visible)}
          >
            {visible ? <EyeOff size={17} /> : <Eye size={17} />}
          </button>
        )}
      </span>
    </label>
  )
}

export function Submit({ children }) {
  return (
    <button type="submit" className="ea-primary">
      {children}
      <ArrowRight size={17} />
    </button>
  )
}

export function Link({ children, onClick }) {
  return (
    <button type="button" className="ea-link" onClick={onClick}>
      {children}
    </button>
  )
}

export function Form({ account: a, submit, children }) {
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        const data = Object.fromEntries(new FormData(event.currentTarget))
        a.run(() => submit(data))
      }}
    >
      <fieldset disabled={a.busy}>{children}</fieldset>
    </form>
  )
}

export function Providers({ account: a }) {
  if (!a.providers.length) return null
  return (
    <div className="ea-providers">
      <span>or continue with</span>
      {a.providers.map((name) => (
        <button type="button" key={name} onClick={() => a.run(() => a.start(name))}>
          {providerName[name]}
        </button>
      ))}
    </div>
  )
}

function SignIn({ a }) {
  return (
    <>
      <div className="ea-symbol">
        <KeyRound size={23} />
      </div>
      <h1>Welcome back</h1>
      <p>Sign in to your account.</p>
      <Form account={a} submit={(d) => a.signIn(d.login, d.password)}>
        <Field
          label="Login"
          name="login"
          autoComplete="username"
          icon={UserRound}
          placeholder="Your username"
        />
        <Field
          label="Password"
          name="password"
          autoComplete="current-password"
          type="password"
          icon={LockKeyhole}
          placeholder="Your password"
        />
        <div className="ea-right">
          <Link onClick={() => a.show('recover')}>Forgot password?</Link>
        </div>
        <Submit>Sign in</Submit>
      </Form>
      <Providers account={a} />
      <div className="ea-foot">
        New here? <Link onClick={() => a.show('join')}>Create account</Link>
      </div>
    </>
  )
}

function Join({ a }) {
  return (
    <>
      <h1>Create account</h1>
      <p>
        {a.social
          ? 'Finish signing up with ' + providerName[a.social.name] + '.'
          : 'Choose your name and sign-in details.'}
      </p>
      <Form
        account={a}
        submit={(d) =>
          a.join({ nickName: d.nickName, email: d.email || null }, { login: d.login, password: d.password })
        }
      >
        <Field label="Display name" name="nickName" maxLength={100} autoComplete="nickname" />
        {!a.social && (
          <>
            <Field label="Login" name="login" autoComplete="username" />
            <Field
              label="Password"
              name="password"
              autoComplete="new-password"
              type="password"
              minLength={12}
              placeholder="At least 12 characters"
            />
          </>
        )}
        <Field
          label="Email (optional)"
          type="email"
          name="email"
          autoComplete="email"
          required={false}
          placeholder="name@example.test"
        />
        <Submit>Create account</Submit>
      </Form>
      <Back a={a} />
    </>
  )
}

function Back({ a }) {
  return (
    <div className="ea-foot">
      <Link onClick={() => a.show(a.user ? 'profile' : 'login')}>
        <ArrowLeft size={15} /> Back to {a.user ? 'profile' : 'sign in'}
      </Link>
    </div>
  )
}

function Recovery({ a }) {
  return a.screen === 'recover' ? (
    <>
      <div className="ea-symbol">
        <Mail size={23} />
      </div>
      <h1>Reset password</h1>
      <p>Enter your verified email to receive a recovery code.</p>
      <Form
        account={a}
        submit={async (d) => {
          await a.client.recover(d.email)
          a.show('reset', 'If the address is verified, a code will arrive shortly.')
        }}
      >
        <Field
          label="Email"
          type="email"
          name="email"
          autoComplete="email"
          placeholder="name@example.test"
        />
        <Submit>Send code</Submit>
      </Form>
      <div className="ea-foot">
        <Link onClick={() => a.show('reset')}>I have a code</Link>
      </div>
      <Back a={a} />
    </>
  ) : (
    <>
      <h1>New password</h1>
      <p>Keep your login or choose a new one.</p>
      <Form
        account={a}
        submit={async (d) => {
          if (!(await a.client.verifyCode(d.code))) throw new Error('Invalid or expired code.')
          await a.client.reset(d.code, d.login, d.password)
          a.show('login', 'Password updated. Sign in again.')
        }}
      >
        <Field label="Recovery code" name="code" autoComplete="one-time-code" />
        <Field label="Login" name="login" autoComplete="username" />
        <Field
          label="New password"
          name="password"
          minLength={12}
          type="password"
          autoComplete="new-password"
        />
        <Submit>Save password</Submit>
      </Form>
      <Back a={a} />
    </>
  )
}

function Profile({ a }) {
  const [avatar, setAvatar] = useState('')
  useEffect(() => {
    a.client
      .avatar()
      .then(setAvatar)
      .catch(() => setAvatar(''))
  }, [a.user.userId])
  return (
    <>
      <div className="ea-profile-title">
        <div className="ea-symbol">
          {avatar ? <img alt="" src={'data:image/png;base64,' + avatar} /> : <UserRound size={25} />}
        </div>
        <div>
          <h1>Your profile</h1>
          <p>{a.user.email || a.user.nickName}</p>
        </div>
      </div>
      <Form
        account={a}
        submit={async ({ nickName, firstName, lastName, image }) => {
          if (image?.size > 1048576) throw new Error('Use an image up to 1 MB.')
          if (image?.size) {
            const data = await new Promise((resolve, reject) => {
              const reader = new FileReader()
              reader.onload = () => resolve(reader.result)
              reader.onerror = reject
              reader.readAsDataURL(image)
            })
            await a.client.upload(data)
            setAvatar(data.split(',')[1])
          }
          await a.client.save({ ...a.user, nickName, firstName, lastName })
          await a.reload('Profile saved.')
        }}
      >
        <Field label="Display name" name="nickName" maxLength={100} defaultValue={a.user.nickName} />
        <div className="ea-row">
          {['firstName', 'lastName'].map((name, i) => (
            <Field
              key={name}
              label={i ? 'Last name' : 'First name'}
              required={false}
              name={name}
              maxLength={100}
              defaultValue={a.user[name] || ''}
            />
          ))}
        </div>
        <details>
          <summary>Change picture</summary>
          <input type="file" name="image" accept="image/png,image/jpeg,image/webp" />
          {avatar && (
            <Link
              onClick={() =>
                a.run(async () => {
                  await a.client.removeAvatar()
                  setAvatar('')
                })
              }
            >
              Remove picture
            </Link>
          )}
        </details>
        <Submit>Save changes</Submit>
      </Form>
      <nav>
        <Link onClick={() => a.show('security')}>
          <ShieldCheck size={17} /> Security
        </Link>
        <Link onClick={() => a.show('email')}>
          <Mail size={17} /> Email
        </Link>
        <Link onClick={() => a.run(a.leave)}>
          <LogOut size={17} /> Sign out
        </Link>
      </nav>
    </>
  )
}

function Email({ a }) {
  return (
    <>
      <h1>Email address</h1>
      <p>
        {a.user.email || 'No email yet.'} {a.user.emailValidated ? ' · Verified' : ''}
      </p>
      {a.user.email && !a.user.emailValidated && (
        <>
          <Form
            account={a}
            submit={async (d) => {
              await a.client.verifyEmail(d.code)
              await a.reload('Email verified.')
            }}
          >
            <Field label="Verification code" name="code" autoComplete="one-time-code" />
            <Submit>Verify email</Submit>
          </Form>
          <div className="ea-foot">
            <Link
              onClick={() =>
                a.run(async () => {
                  await a.client.sendCode()
                  a.show('email', 'Check your inbox.')
                })
              }
            >
              Send a new code
            </Link>
          </div>
        </>
      )}
      <div className="ea-foot">
        <Link onClick={() => a.show('security')}>Change email in security</Link>
      </div>
      <Back a={a} />
    </>
  )
}

function Security({ a }) {
  const [methods, setMethods] = useState(null)
  const [action, setAction] = useState(a.social ? 'link' : 'email')
  useEffect(() => {
    a.run(async () => setMethods(await a.client.credentials()))
  }, [])
  if (!methods) return <Back a={a} />
  const linked = methods.socialNetworks
  const local = methods.loginAndPassword
  async function commit(d) {
    const proof = { loginPasswordForm: { login: d.current, password: d.secret } }
    if (action === 'email') {
      await a.client.changeEmail(d.email, proof)
      return a.reload('Check your inbox.', 'email')
    }
    const { token } = await a.client.unlock(proof)
    if (action === 'link') await a.client.link(token, a.social)
    if (action === 'password') {
      await a.client.changePassword(token, d.password)
      return a.update(null, 'Password changed. Sign in again.')
    }
    if (action === 'login') await a.client.changeLogin(token, d.login)
    if (action === 'remove') await a.client.deleteLogin(token)
    if (action.startsWith('unlink-')) await a.client.unlink(token, action.slice(7))
    await a.reload('Sign-in details updated.')
  }
  return (
    <>
      <h1>Security</h1>
      <p>{[...(local ? ['Password'] : []), ...linked.map((name) => providerName[name])].join(' · ')}</p>
      {local ? (
        <Form account={a} submit={commit}>
          <label>
            Action
            <select value={action} onChange={(event) => setAction(event.target.value)}>
              {a.social && <option value="link">Link {providerName[a.social.name]}</option>}
              <option value="email">Change email</option>
              <option value="password">Change password</option>
              <option value="login">Change login</option>
              {!!linked.length && <option value="remove">Remove password sign-in</option>}
              {linked.map((name) => (
                <option key={name} value={'unlink-' + name}>
                  Disconnect {providerName[name]}
                </option>
              ))}
            </select>
          </label>
          <Field label="Current login" name="current" autoComplete="username" />
          <Field label="Current password" name="secret" type="password" autoComplete="current-password" />
          {action === 'email' && <Field label="New email" type="email" name="email" />}
          {action === 'login' && <Field label="New login" name="login" />}
          {action === 'password' && (
            <Field
              label="New password"
              type="password"
              minLength={12}
              name="password"
              autoComplete="new-password"
            />
          )}
          <Submit>Confirm change</Submit>
        </Form>
      ) : a.social ? (
        <Form
          account={a}
          submit={async (d) => {
            const { token } = await a.client.unlock({ socialAuthenticationForm: a.social })
            await a.client.addLogin(token, { login: d.login, password: d.password })
            await a.reload('Password sign-in enabled.')
          }}
        >
          <Field label="New login" name="login" autoComplete="username" />
          <Field
            label="New password"
            name="password"
            minLength={12}
            type="password"
            autoComplete="new-password"
          />
          <Submit>Add password sign-in</Submit>
        </Form>
      ) : (
        <p>Verify a connected provider to add password sign-in and manage other methods.</p>
      )}
      {!a.social &&
        a.providers
          .filter((name) => local !== linked.includes(name))
          .map((name) => (
            <div key={name} className="ea-foot">
              <Link onClick={() => a.run(() => a.start(name, local ? 'link' : 'verify'))}>
                {local ? 'Link' : 'Verify with'} {providerName[name]}
              </Link>
            </div>
          ))}
      <div className="ea-danger">
        <Link onClick={() => a.show('delete')}>Delete account</Link>
      </div>
      <Back a={a} />
    </>
  )
}

export function PanelBody({ account: a }) {
  switch (a.screen) {
    case 'login':
      return <SignIn a={a} />
    case 'join':
      return <Join a={a} />
    case 'recover':
    case 'reset':
      return <Recovery a={a} />
    case 'profile':
      return <Profile a={a} />
    case 'security':
      return <Security a={a} />
    case 'email':
      return <Email a={a} />
    case 'delete':
      return (
        <>
          <h1>Delete account?</h1>
          <p>This permanently removes your account and its sign-in methods.</p>
          <Form
            account={a}
            submit={async () => {
              await a.client.deleteAccount()
              await a.leave()
            }}
          >
            <Submit>Delete permanently</Submit>
          </Form>
          <Back a={a} />
        </>
      )
    default:
      return <p role="status">Opening your account…</p>
  }
}

export function Messages({ account: a }) {
  return (
    <>
      {a.error && <p role="alert">{a.error}</p>}
      {a.notice && <p role="status">{a.notice}</p>}
    </>
  )
}

export function AuthPanel({ client, onChange }) {
  const account = useAccount(client, onChange)
  return (
    <section className="ea" aria-label="Account" aria-busy={account.busy}>
      <Messages account={account} />
      <PanelBody key={account.screen} account={account} />
    </section>
  )
}
