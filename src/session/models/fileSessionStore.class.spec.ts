import csrf from '@dr.pogodin/csurf'
import { createMock } from '@golevelup/ts-jest';
import express from 'express'
import { Passport } from 'passport'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { AUTH } from '../../auth/auth.constants'
import { OAuth2 } from '../../auth/oauth2/models/oauth2.class'
import type { MySessionData } from '../../auth/models/sessionData.interface'
import { SESSION } from '../session.constants'
import { FileSessionStore, fileStore } from './fileSessionStore.class'
import { FileSessionMetadata } from './sessionMetadata.interface'

describe('getStore()', () => {
    it('should create a file store', () => {
        const fileSessionMetadata = createMock<FileSessionMetadata>()
        fileSessionMetadata.fileStoreOptions = {
            filePath: '/tmp/mock-session-store.json',
        };
        expect(fileStore.getStore(fileSessionMetadata)).toBeDefined()
    })
})

function configureFileStore(filePath: string, deadline: number) {
    const options: FileSessionMetadata = {
        cookie: { httpOnly: true, secure: false },
        name: 'test-file-session',
        resave: false,
        saveUninitialized: false,
        secret: 'test-session-secret',
        getAuthenticatedSessionExpiry: () => deadline,
        fileStoreOptions: { filePath },
    }
    return new FileSessionStore().configure(options)
}

it('keeps an anonymous form and its CSRF token when file-backed logout retention ends', async () => {
    const filePath = await mkdtemp(join(tmpdir(), 'exui-file-session-'))
    const deadline = Date.parse('2026-07-15T23:00:00Z')
    const logoutExpiresAt = deadline + SESSION.EXPIRED_LOGOUT_RETENTION_MS
    const now = jest.spyOn(Date, 'now').mockReturnValue(logoutExpiresAt - 1)
    const pendingSignIn = { key: 'openid', expiresAt: logoutExpiresAt + 60_000 }
    const formDraft = 'saved draft'
    const app = express()
    app.use(configureFileStore(filePath, deadline))
    app.use(csrf({ value: req => req.get('csrf-token') ?? '' }))
    app.get('/form', (req, res) => {
        Object.assign(req.session, {
            authenticatedSessionExpiresAt: deadline,
            expiredSessionLogoutTokens: { accessToken: 'old-access' },
            pendingSignIn,
            openid: { state: 'pending-sign-in' },
            formDraft,
        })
        res.json({ token: req.csrfToken(), sessionID: req.sessionID })
    })
    app.post('/form', (req, res) => {
        const session = req.session as MySessionData
        res.json({
            sessionID: req.sessionID,
            formDraft: session.formDraft,
            pendingSignIn: session.pendingSignIn,
            state: session.openid?.state,
            logoutTokens: session.expiredSessionLogoutTokens,
            authenticatedSessionExpiresAt: session.authenticatedSessionExpiresAt,
        })
    })

    const server = app.listen(0, '127.0.0.1')
    try {
        await once(server, 'listening')
        const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/form`
        const form = await fetch(url)
        const cookie = form.headers.get('set-cookie')!.split(';')[0]
        const { token, sessionID } = await form.json() as { token: string, sessionID: string }

        now.mockReturnValue(logoutExpiresAt)
        const submit = await fetch(url, { method: 'POST', headers: { cookie, 'csrf-token': token } })

        expect(submit.status).toBe(200)
        expect(await submit.json()).toEqual({ sessionID, formDraft, pendingSignIn, state: 'pending-sign-in' })
    } finally {
        await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
        await rm(filePath, { recursive: true, force: true })
        now.mockRestore()
    }
})

it.each([AUTH.ROUTE.DEFAULT_AUTH_ROUTE, AUTH.ROUTE.KEEPALIVE_ROUTE])('expires serialized Passport user ID zero on %s', async route => {
    const filePath = await mkdtemp(join(tmpdir(), 'exui-file-session-'))
    const deadline = Date.now() + 60_000
    const now = jest.spyOn(Date, 'now').mockReturnValue(deadline - 1)
    const app = express()
    const passport = new Passport()
    passport.serializeUser((_user, done) => done(null, 0))
    passport.deserializeUser((id: number, done) => done(null, { id }))
    app.use(configureFileStore(filePath, deadline))
    app.use(passport.initialize())
    app.use(passport.session())
    app.get('/login', (req, res, next) => {
        req.logIn({ id: 0 }, error => {
            if (error) return next(error)
            req.session.authenticatedSessionExpiresAt = deadline
            res.sendStatus(204)
        })
    })
    app.get(route, new OAuth2().authRouteHandler)
    const server = app.listen(0, '127.0.0.1')
    try {
        await once(server, 'listening')
        const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
        const login = await fetch(`${baseUrl}/login`)
        expect(login.status).toBe(204)
        const headers = { cookie: login.headers.get('set-cookie')!.split(';')[0] }
        const status = () => fetch(baseUrl + route, { headers }).then(response => response.json())

        expect(await status()).toBe(true)
        now.mockReturnValue(deadline)
        expect(await status()).toBe(false)
    } finally {
        await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
        await rm(filePath, { recursive: true, force: true })
        now.mockRestore()
    }
})
