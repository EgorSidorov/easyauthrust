import React from 'react'
import { createRoot } from 'react-dom/client'
import { Fingerprint } from 'lucide-react'
import { EasyAuth } from './client.js'
import { AuthPanel } from './AuthPanel.jsx'
import { Fieldbook } from './Fieldbook.jsx'
import './demo.css'

const client = new EasyAuth()
const params = new URLSearchParams(location.search)
const custom = params.has('ea')
  ? sessionStorage.getItem('ea.view') === 'field'
  : params.get('view') === 'field'
sessionStorage.setItem('ea.view', custom ? 'field' : 'ready')
if (custom && params.has('ea'))
  history.replaceState(null, '', '/?view=field&ea=' + encodeURIComponent(params.get('ea')))
function Examples() {
  return (
    <div className={custom ? 'demo field' : 'demo'}>
      <header>
        <span>
          <Fingerprint size={25} />
          EasyAuth
        </span>
        <nav aria-label="Examples">
          <a href="/" aria-current={!custom ? 'page' : undefined}>
            React forms
          </a>
          <a href="/?view=field" aria-current={custom ? 'page' : undefined}>
            Custom UI
          </a>
        </nav>
      </header>
      <div className="playground">
        {custom ? <Fieldbook client={client} /> : <AuthPanel client={client} />}
      </div>
    </div>
  )
}
createRoot(document.getElementById('root')).render(<Examples />)
