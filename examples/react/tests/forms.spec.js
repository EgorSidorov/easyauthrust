import { test, expect } from '@playwright/test'
import { randomUUID } from 'node:crypto'

const docs = process.env.CAPTURE_DOCS === '1'
test.use({ deviceScaleFactor: docs ? 2 : 1 })

test('React, Fieldbook and a new tab use the same local account', async ({ page, context }) => {
  const login = 'sample-' + randomUUID()
  const pass = randomUUID()
  const button = (name) => page.getByRole('button', { name, exact: true })
  const field = (name) => page.locator('input[name="' + name + '"]')
  const capture = async (name, selector = '.ea') => {
    if (!docs) return
    await page.mouse.move(1, 1)
    await expect(page.getByRole('alert')).toHaveCount(0)
    for (const field of await page.locator('input[type=password], input[name=code], input[name=login]').all())
      await expect(field).toHaveValue('')
    const element = page.locator(selector)
    await expect(element).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    const path = '../../docs/images/' + name + '.png'
    await element.screenshot({ path, animations: 'disabled', caret: 'hide' })
  }
  await page.goto('/')
  await expect(button('Sign in')).toBeEnabled()
  await capture('login')
  if (docs) {
    // Show the provider buttons without opening an external login page.
    await page.route('**/auth/oauth/providers', route =>
      route.fulfill({ json: ['google', 'apple', 'vk'] }), { times: 1 })
    await page.reload()
    await expect(button('VK ID')).toBeEnabled()
    await capture('providers')
    await page.reload()
    await expect(button('Sign in')).toBeEnabled()
  }
  await button('Forgot password?').click()
  await capture('recovery')
  await button('I have a code').click()
  await capture('reset')
  await button('Back to sign in').click()
  await button('Create account').click()
  await capture('registration')
  if (docs) await field('email').fill('observer@example.test')
  await field('nickName').fill('Rowan')
  await field('login').fill(login)
  await field('password').fill(pass)
  await button('Create account').click()
  await expect(button('Save changes')).toBeVisible()
  if (docs) {
    await field('firstName').fill('Rowan')
    await field('lastName').fill('Reed')
    await button('Save changes').click()
    await expect(page.getByRole('status')).toHaveText('Profile saved.')
    await page.reload()
    await expect(field('lastName')).toHaveValue('Reed')
    await capture('profile')
    await button('Email').click()
    await expect(button('Verify email')).toBeEnabled()
    await capture('email')
    await button('Back to profile').click()
  }
  await button('Security').click()
  await expect(field('current')).toBeEnabled()
  await capture('security')
  if (docs) {
    await page.locator('select').selectOption('password')
    await expect(field('password')).toBeEnabled()
    await capture('password')
    await button('Delete account').click()
    await expect(button('Delete permanently')).toBeEnabled()
    await capture('delete')
  }
  await button('Back to profile').click()
  await field('firstName').fill('Robin')
  await button('Save changes').click()
  await expect(page.getByRole('status')).toHaveText('Profile saved.')
  const tab = await context.newPage()
  await tab.goto('/?view=field')
  await expect(tab.getByRole('heading', { name: 'Rowan' })).toBeVisible()
  await tab.locator('input[name="name"]').fill('Aster')
  await tab.getByRole('button', { name: 'Save profile' }).click()
  await expect(tab.getByRole('heading', { name: 'Aster' })).toBeVisible()
  await tab.close()
  await page.reload()
  await expect(field('nickName')).toHaveValue('Aster')
  await button('Sign out').click()
  await page.getByRole('link', { name: 'Custom UI' }).click()
  await expect(button('Open journal')).toBeEnabled()
  if (docs) {
    await page.setViewportSize({ width: 1080, height: 852 })
    await capture('fieldbook', '.demo')
    await button('Join now').click()
    await expect(button('Create journal')).toBeEnabled()
    await capture('fieldbook-join', '.journal')
    await button('Sign in').click()
    await expect(button('Open journal')).toBeEnabled()
  }
  await page.setViewportSize({ width: 375, height: 812 })
  await expect(page.locator('.journal')).toBeInViewport()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375)
  await capture('mobile-login', '.journal')
  await field('login').fill(login)
  await field('password').fill(pass)
  await button('Open journal').click()
  await expect(button('Save profile')).toBeEnabled()
  await capture('mobile', '.journal')
  await button('Security').click()
  await button('Delete account').click()
  await button('Delete permanently').click()
  await expect(button('Open journal')).toBeEnabled()
})

test('custom registration and password change revoke the previous session', async ({ page }) => {
  await page.goto('/?view=field')
  const button = (name) => page.getByRole('button', { name, exact: true })
  const field = (name) => page.locator('input[name="' + name + '"]')
  const login = 'sample-' + randomUUID()
  const password = randomUUID()
  await button('Join now').click()
  await field('name').fill('Larch')
  await field('login').fill(login)
  await field('password').fill(password)
  await button('Create journal').click()
  await button('Security').click()
  await page.locator('select').selectOption('password')
  await field('current').fill(login)
  await field('secret').fill(password)
  const replacement = randomUUID()
  await field('password').fill(replacement)
  await button('Confirm change').click()
  await expect(button('Open journal')).toBeEnabled()
  await page.reload()
  await expect(button('Open journal')).toBeEnabled()
  await field('login').fill(login)
  await field('password').fill(replacement)
  await button('Open journal').click()
  await button('Security').click()
  await button('Delete account').click()
  await button('Delete permanently').click()
  await expect(button('Open journal')).toBeEnabled()
})

test('OAuth return sends a local proof exactly once, then restores the profile', async ({ page }) => {
  let finished = 0
  let loggedIn = false
  let seen
  const proof = { name: 'google', socialMethod: 'oauth', token: randomUUID() }
  await page.route('**/auth/**', (route) => {
    const path = new URL(route.request().url()).pathname
    const reply = (json) => route.fulfill({ json })
    switch (path) {
      case '/auth/oauth/providers':
        return reply(['google'])
      case '/auth/oauth/start/google':
        return reply({ url: '/?ea=ready' })
      case '/auth/oauth/finish':
        finished++
        return reply({ registered: true, social: proof })
      case '/auth/authentication_social':
        seen = route.request().postDataJSON()
        loggedIn = true
        return reply({})
      case '/auth/get_user_details':
        if (loggedIn) return reply({ nickName: 'Sample', userId: 'example' })
        return route.fulfill({ status: 401 })
      default:
        return route.fulfill({ status: 403 })
    }
  })
  await page.goto('/?view=field')
  await page.getByRole('button', { name: 'Google' }).click()
  await expect(page.getByRole('heading', { name: 'Sample' })).toBeVisible()
  expect(seen).toEqual(proof)
  expect(finished).toBe(1)
  expect(page.url()).not.toContain('ea=')
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(
    proof.token,
  )
})
