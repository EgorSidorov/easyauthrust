import React from 'react'
import { ArrowUpRight, Compass, MapPin, MountainSnow, NotebookPen } from 'lucide-react'
import { useAccount } from './useAccount.js'
import { Form, Link, Messages, PanelBody, Providers } from './AuthPanel.jsx'
import './fieldbook.css'

// The host owns the markup and navigation. Email and security reuse the ready-made panels.
export function Fieldbook({ client }) {
  const account = useAccount(client)
  const { user, show, run, screen, join, signIn, leave } = account
  const creating = screen === 'join'
  return (
    <article className="journal">
      <aside className="journal-cover" aria-label="Alpine lake at sunset">
        <div>
          <MountainSnow size={30} /> Fieldbook
        </div>
        <footer>
          <span>
            <MapPin size={16} /> Alder Lake
          </span>
          <span>PLATE 01</span>
        </footer>
      </aside>
      <section className="ea" aria-label="Fieldbook account">
        <Messages account={account} />
        {screen === 'login' || (creating && !account.social) ? (
          <>
            <div className="journal-tag">
              <Compass size={18} /> Field journal
            </div>
            <h1>{creating ? 'Start a journal' : 'Back to the trail'}</h1>
            <p>
              {creating ? 'Create your personal field notebook.' : 'Sign in to revisit your observations.'}
            </p>
            <Form
              account={account}
              submit={(d) =>
                creating
                  ? join({ nickName: d.name }, { login: d.login, password: d.password })
                  : signIn(d.login, d.password)
              }
              key={screen}
            >
              {creating && (
                <label>
                  Field name
                  <input name="name" required maxLength={100} autoComplete="nickname" />
                </label>
              )}
              <label>
                Username
                <input name="login" autoComplete="username" required />
              </label>
              <label>
                Password
                <input
                  type="password"
                  name="password"
                  required
                  minLength={creating ? 12 : undefined}
                  autoComplete={creating ? 'new-password' : 'current-password'}
                  placeholder={creating ? 'At least 12 characters' : ''}
                />
              </label>
              {!creating && (
                <div className="ea-right">
                  <Link onClick={() => show('recover')}>Forgot password?</Link>
                </div>
              )}
              <button type="submit" className="ea-primary">
                {creating ? 'Create journal' : 'Open journal'}
                <ArrowUpRight size={19} />
              </button>
            </Form>
            {!creating && <Providers account={account} />}
            <div className="ea-foot">
              {creating ? 'Already a member? ' : 'New to Fieldbook? '}
              <Link onClick={() => show(creating ? 'login' : 'join')}>
                {creating ? 'Sign in' : 'Join now'}
              </Link>
            </div>
          </>
        ) : screen === 'profile' && user ? (
          <>
            <div className="journal-tag">
              <NotebookPen size={18} /> Observer profile
            </div>
            <h1>{user.nickName}</h1>
            <p>{user.email || 'Your personal field notebook.'}</p>
            <Form
              account={account}
              submit={async (d) => {
                await client.save({ ...user, nickName: d.name })
                await account.reload('Field name saved.')
              }}
            >
              <label>
                Field name
                <input name="name" defaultValue={user.nickName} required maxLength={100} />
              </label>
              <button type="submit" className="ea-primary">
                Save profile <ArrowUpRight size={18} />
              </button>
            </Form>
            <nav>
              <Link onClick={() => show('email')}>Email</Link>
              <Link onClick={() => show('security')}>Security</Link>
              <Link onClick={() => run(leave)}>Sign out</Link>
            </nav>
          </>
        ) : (
          <PanelBody account={account} key={screen} />
        )}
      </section>
    </article>
  )
}
