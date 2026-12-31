import express, { ErrorRequestHandler, Router } from 'express'
import session from 'express-session'
import { Passport } from 'passport'
import { Server } from 'http'
import { AddressInfo } from 'net'
import { AUTH } from '../auth.constants'
import { http, XuiLogger } from '../../common'
import { SessionStore } from '../../session/models/sessionStore.class'
import { SESSION } from '../../session/session.constants'
import type { MySessionData } from './sessionData.interface'
import { Strategy } from './strategy.class'

class TestStrategy extends Strategy {
    constructor(logger: XuiLogger) {
        super('test', Router({ mergeParams: true }), logger)
    }
}

const getMockLogger = (): XuiLogger => {
    return {
        log: jest.fn(),
        info: jest.fn(),
        warn: jest.fn(),
        error: jest.fn(),
    }
}

test('initialiseStrategy should not log authentication secrets', async () => {
    const logger = getMockLogger()
    const strategy = new TestStrategy(logger)
    const options = {
        clientID: 'client-id',
        clientSecret: 'very-secret',
        routeCredential: {
            userName: 'user@xui',
            password: 'super-secret-password',
        },
    }

    await strategy.initialiseStrategy(options)

    expect(logger.log).toHaveBeenCalledTimes(2)
    const loggedOptions = (logger.log as jest.Mock).mock.calls[1][0]
    expect(loggedOptions).toContain('[REDACTED]')
    expect(loggedOptions).not.toContain('very-secret')
    expect(loggedOptions).not.toContain('super-secret-password')
})

test('redactingLogReplacer should redact nested sensitive keys and retain non-sensitive values', () => {
    const logger = getMockLogger()
    const strategy = new TestStrategy(logger)
    const options = {
        clientSecret: 'very-secret',
        tokenURL: 'http://idam/token',
        nested: {
            client_secret: 'another-secret',
            refreshToken: 'refresh-token-value',
            list: [{ serviceAuthorization: 's2s-token' }],
        },
    }

    const serialized = JSON.stringify(options, (strategy as any).redactingLogReplacer)

    expect(serialized).toContain('"clientSecret":"[REDACTED]"')
    expect(serialized).toContain('"client_secret":"[REDACTED]"')
    expect(serialized).toContain('"refreshToken":"[REDACTED]"')
    expect(serialized).toContain('"serviceAuthorization":"[REDACTED]"')
    expect(serialized).toContain('"tokenURL":"[REDACTED]"')
})

test('getSSOLogoutUrl should include required end session parameters using the id token', async () => {
    const logger = getMockLogger()
    const strategy = new TestStrategy(logger)
    await strategy.initialiseStrategy({
        ssoLogoutURL: 'http://idam.test/o/endSession',
    })

    const ssoLogoutUrl = strategy.getSSOLogoutUrl('http://service.test', 'id-token-value') as string
    const parsedUrl = new URL(ssoLogoutUrl)

    expect(`${parsedUrl.origin}${parsedUrl.pathname}`).toEqual('http://idam.test/o/endSession')
    expect(parsedUrl.searchParams.get('post_logout_redirect_uri')).toEqual('http://service.test')
    expect(parsedUrl.searchParams.get('id_token_hint')).toEqual('id-token-value')
    expect(parsedUrl.searchParams.get('id_token_hint')).not.toEqual('access-token-value')
})

test('getSSOLogoutUrl should not build an end session URL without an id token', async () => {
    const logger = getMockLogger()
    const strategy = new TestStrategy(logger)
    await strategy.initialiseStrategy({
        ssoLogoutURL: 'http://idam.test/o/endSession',
    })

    expect(strategy.getSSOLogoutUrl('http://service.test')).toBeUndefined()
})

describe('login session fixation protection', () => {
    let server: Server
    let baseUrl: string
    let store: session.MemoryStore

    beforeEach(async () => {
        const app = express()
        const passport = new Passport()
        const strategy = new TestStrategy(getMockLogger())
        const user = { userinfo: { uid: 'test-user', roles: ['caseworker'] } }
        store = new session.MemoryStore()

        passport.serializeUser((authenticatedUser, done) => done(null, authenticatedUser))
        passport.deserializeUser((authenticatedUser: Express.User, done) => done(null, authenticatedUser))
        app.use(session({ secret: 'session-fixation-regression-test', resave: false, saveUninitialized: false, store }))
        app.use(passport.initialize())
        app.use(passport.session())
        app.get('/anonymous', (req, res) => {
            Object.assign(req.session, { anonymousMarker: 'untrusted-session-data' })
            res.json({ sessionID: req.sessionID })
        })
        strategy.on(AUTH.EVENT.AUTHENTICATE_SUCCESS, (req, res) => {
            res.json({ sessionID: req.sessionID, anonymousMarker: req.session.anonymousMarker })
        })
        app.get('/login', (req, res, next) => strategy.verifyLogin(req, user, next, res))
        app.get('/private', (req, res) => {
            res.sendStatus(req.isAuthenticated() ? 200 : 401)
        })

        await new Promise<void>((resolve, reject) => {
            server = app.listen(0, '127.0.0.1', (error?: Error) => error ? reject(error) : resolve())
        })
        baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    })

    afterEach(async () => {
        await new Promise<void>((resolve, reject) => {
            server.close((error) => error ? reject(error) : resolve())
            server.closeAllConnections()
        })
    })

    test.each([false, true])('rotates the session and rejects the old cookie on login (reauthentication: %s)', async (reauthenticate) => {
        const anonymousResponse = await fetch(`${baseUrl}/anonymous`)
        let previousSession = await anonymousResponse.json() as { sessionID: string }
        let previousCookie = anonymousResponse.headers.get('set-cookie')!.split(';')[0]

        if (reauthenticate) {
            const firstLogin = await fetch(`${baseUrl}/login`, { headers: { cookie: previousCookie } })
            expect(firstLogin.status).toBe(200)
            previousSession = await firstLogin.json() as { sessionID: string }
            previousCookie = firstLogin.headers.get('set-cookie')!.split(';')[0]
            const authenticatedResponse = await fetch(`${baseUrl}/private`, { headers: { cookie: previousCookie } })
            expect(authenticatedResponse.status).toBe(200)
        }

        const loginResponse = await fetch(`${baseUrl}/login`, { headers: { cookie: previousCookie } })
        expect(loginResponse.status).toBe(200)
        const authenticatedSession = await loginResponse.json() as { sessionID: string, anonymousMarker?: string }
        const authenticatedCookie = loginResponse.headers.get('set-cookie')!.split(';')[0]

        expect(authenticatedSession.sessionID).not.toBe(previousSession.sessionID)
        expect(authenticatedCookie).not.toBe(previousCookie)
        expect(authenticatedSession.anonymousMarker).toBeUndefined()
        const previousStoredSession = await new Promise<session.SessionData | null | undefined>((resolve, reject) => {
            store.get(previousSession.sessionID, (error, storedSession) => error ? reject(error) : resolve(storedSession))
        })
        expect(previousStoredSession).toBeFalsy()

        const replayResponse = await fetch(`${baseUrl}/private`, { headers: { cookie: previousCookie } })
        expect(replayResponse.status).toBe(401)
        const authenticatedResponse = await fetch(`${baseUrl}/private`, { headers: { cookie: authenticatedCookie } })
        expect(authenticatedResponse.status).toBe(200)
    })
})

describe('authenticated session expiry', () => {
    const duringKeepAlive = jest.fn()
    const signInTime = Date.parse('2026-07-15T12:00:00Z')
    const deadline = Date.parse('2026-07-15T23:00:00Z')
    const getExpiry = jest.fn((signedInAt: number) => signedInAt < deadline ? deadline : deadline + 86_400_000)
    const user = {
        userinfo: { uid: 'test-user', roles: ['caseworker'] },
        tokenset: { accessToken: 'test-access-token', refreshToken: 'test-refresh-token', idToken: 'test-id-token' },
    }

    class TestSessionStore extends SessionStore {
        private readonly store = new session.MemoryStore()

        constructor() {
            super('test', Router(), getMockLogger())
        }

        public getStore(): session.Store {
            return this.store
        }
    }

    let server: Server
    let baseUrl: string
    let now: jest.SpyInstance<number>

    beforeAll(async () => {
        const app = express()
        const strategy = new TestStrategy(getMockLogger())
        strategy.keepAliveHandler = (req, _res, next) => {
            if (req.path === AUTH.ROUTE.KEEPALIVE_ROUTE && req.isAuthenticated()) {
                duringKeepAlive()
            }
            next()
        }
        strategy.loginHandler = async (req, res) => {
            const pending = req.session as MySessionData
            pending.testAuthorizationState = 'pending-state'
            expect(pending.authenticatedSessionExpiresAt).toBeUndefined()
            expect(req.isAuthenticated()).toBe(false)
            res.redirect('https://idam.test/authorize?state=pending-state')
        }
        strategy.callbackHandler = async (req, res, next) => {
            const pending = req.session as MySessionData
            if (pending.testAuthorizationState !== req.query.state) {
                res.sendStatus(400)
                return
            }
            strategy.verifyLogin(req, user, next, res)
        }
        const store = new TestSessionStore()
        app.use(store.configure({
            cookie: { httpOnly: true, secure: false },
            name: 'test-session',
            resave: false,
            saveUninitialized: false,
            secret: 'test-only',
            getAuthenticatedSessionExpiry: getExpiry,
        }))
        strategy.on(AUTH.EVENT.AUTHENTICATE_SUCCESS, (_req, res) => res.sendStatus(204))
        app.use(strategy.configure({
            authorizationURL: 'https://idam.test/login',
            callbackURL: AUTH.ROUTE.OAUTH_CALLBACK,
            clientID: 'test-app',
            clientSecret: 'test-only',
            discoveryEndpoint: 'https://idam.test/.well-known/openid-configuration',
            issuerURL: 'https://idam.test',
            logoutURL: 'https://idam.test',
            ssoLogoutURL: 'https://idam.test/o/endSession',
            responseTypes: ['code'],
            scope: 'openid profile',
            tokenEndpointAuthMethod: 'client_secret_post',
            tokenURL: 'https://idam.test/token',
            useCSRF: false,
            useRoutes: true,
        }))
        app.get('/test-login', (req, res, next) => strategy.verifyLogin(req, user, next, res))
        app.get('/test-legacy-login', (req, res) => {
            const stored = req.session as MySessionData
            stored.passport = { user }
            res.sendStatus(204)
        })
        app.post('/protected', strategy.authenticate, (req, res) => {
            const stored = req.session as MySessionData
            stored.testState = 'updated'
            res.json({ expiresAt: stored.authenticatedSessionExpiresAt })
        })
        const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
            res.status(500).json({ message: error.message })
        }
        app.use(errorHandler)

        await new Promise<void>((resolve, reject) => {
            server = app.listen(0, '127.0.0.1', (error) => error ? reject(error) : resolve())
        })
        baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    })

    beforeEach(() => {
        duringKeepAlive.mockReset()
        now = jest.spyOn(Date, 'now').mockReturnValue(signInTime)
    })

    afterAll(async () => {
        if (!server?.listening) {
            return
        }
        await new Promise<void>((resolve, reject) => {
            server.close((error) => error ? reject(error) : resolve())
            server.closeAllConnections()
        })
    })

    async function signIn(path = '/test-login'): Promise<HeadersInit> {
        const response = await fetch(`${baseUrl}${path}`)
        expect(response.status).toBe(204)
        return { cookie: response.headers.get('set-cookie')!.split(';')[0] }
    }

    it('ends an active session when its maximum age is reached', async () => {
        const headers = await signIn()
        now.mockReturnValue(deadline - 1)
        const active = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(active.status).toBe(200)
        expect(await active.json()).toBe(true)

        now.mockReturnValue(deadline)
        const expired = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(expired.status).toBe(200)
        expect(await expired.json()).toBe(false)
        expect(duringKeepAlive).toHaveBeenCalledTimes(1)
        const protectedResponse = await fetch(`${baseUrl}/protected`, { headers, method: 'POST' })
        expect(protectedResponse.status).toBe(401)
    })

    it('keeps active users signed in before the deadline without moving it on writes', async () => {
        const headers = await signIn()
        now.mockReturnValue(deadline - 600_000)
        const saved = await fetch(`${baseUrl}/protected`, { headers, method: 'POST' })
        expect(saved.status).toBe(200)
        expect(await saved.json()).toEqual({ expiresAt: deadline })

        now.mockReturnValue(deadline - 1)
        const keepAlive = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(await keepAlive.json()).toBe(true)
    })

    it('ends the session when idle logout arrives before the absolute deadline', async () => {
        const revoke = jest.spyOn(http, 'delete').mockResolvedValue({})
        const headers = await signIn()
        now.mockReturnValue(signInTime + 50 * 60 * 1000)
        const logout = await fetch(`${baseUrl}${AUTH.ROUTE.LOGOUT}`, { headers, redirect: 'manual' })
        expect(logout.status).toBe(302)
        expect(new URL(logout.headers.get('location')!).pathname).toBe('/o/endSession')
        expect(revoke).toHaveBeenCalledTimes(2)
        const keepAlive = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(await keepAlive.json()).toBe(false)
    })

    it('preserves IdAM sign-out after expiry when revoking an old token fails', async () => {
        const revoke = jest.spyOn(http, 'delete').mockResolvedValue({})
        revoke.mockClear()
        revoke.mockRejectedValueOnce(new Error('Already revoked'))
        const headers = await signIn()
        now.mockReturnValue(deadline)
        const expired = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(await expired.json()).toBe(false)
        expect(expired.headers.has('set-cookie')).toBe(false)

        const logout = await fetch(`${baseUrl}${AUTH.ROUTE.LOGOUT}`, { headers, redirect: 'manual' })
        expect(logout.status).toBe(302)
        const idamRedirect = new URL(logout.headers.get('location')!)
        expect(idamRedirect.pathname).toBe('/o/endSession')
        expect(idamRedirect.searchParams.get('id_token_hint')).toBe('test-id-token')
        expect(revoke).toHaveBeenCalledTimes(2)
        expect(revoke.mock.calls.map(([url]) => url)).toEqual([
            'https://idam.test/session/test-access-token',
            'https://idam.test/session/test-refresh-token',
        ])
    })

    it('stops using the expired session credentials when the logout retention ends', async () => {
        const revoke = jest.spyOn(http, 'delete').mockResolvedValue({})
        revoke.mockClear()
        const headers = await signIn()
        now.mockReturnValue(deadline)
        await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })

        now.mockReturnValue(deadline + SESSION.EXPIRED_LOGOUT_RETENTION_MS)
        const logout = await fetch(`${baseUrl}${AUTH.ROUTE.LOGOUT}`, { headers, redirect: 'manual' })
        expect(logout.headers.get('location')).toBe(AUTH.ROUTE.DEFAULT_REDIRECT)
        expect(revoke).not.toHaveBeenCalled()
    })

    it('completes a new sign-in started before midnight using a separate pending session', async () => {
        const oldSession = await signIn()
        now.mockReturnValue(deadline - 1)
        const login = await fetch(`${baseUrl}${AUTH.ROUTE.LOGIN}`, { headers: oldSession, redirect: 'manual' })
        expect(login.status).toBe(302)
        const pendingCookie = login.headers.get('set-cookie')!.split(';')[0]
        expect({ cookie: pendingCookie }).not.toEqual(oldSession)

        now.mockReturnValue(deadline)
        const callbackUrl = `${baseUrl}${AUTH.ROUTE.OAUTH_CALLBACK}?state=pending-state`
        const callback = await fetch(callbackUrl, { headers: { cookie: pendingCookie } })
        expect(callback.status).toBe(204)
        const headers = { cookie: callback.headers.get('set-cookie')!.split(';')[0] }
        const authenticated = await fetch(`${baseUrl}/protected`, { headers, method: 'POST' })
        expect(await authenticated.json()).toEqual({ expiresAt: deadline + 86_400_000 })
    })

    it('forwards errors thrown by the expiry policy during sign-in', async () => {
        getExpiry.mockImplementationOnce(() => { throw new Error('Test expiry policy failed') })
        const login = await fetch(`${baseUrl}/test-login`)
        expect(login.status).toBe(500)
        expect(await login.json()).toEqual({ message: 'Test expiry policy failed' })
        const cookie = login.headers.get('set-cookie')?.split(';')[0]
        const status = await fetch(`${baseUrl}${AUTH.ROUTE.DEFAULT_AUTH_ROUTE}`, { headers: cookie ? { cookie } : undefined })
        expect(await status.json()).toBe(false)
    })

    it('ends a session when a keep-alive request crosses the deadline during authentication', async () => {
        const headers = await signIn()
        now.mockReturnValue(deadline - 1)
        duringKeepAlive.mockImplementationOnce(() => now.mockReturnValue(deadline))
        const keepAlive = await fetch(`${baseUrl}${AUTH.ROUTE.KEEPALIVE_ROUTE}`, { headers })
        expect(duringKeepAlive).toHaveBeenCalledTimes(1)
        expect(await keepAlive.json()).toBe(false)
    })

    it('requires a new sign-in for authenticated sessions created before the policy', async () => {
        const headers = await signIn('/test-legacy-login')
        const status = await fetch(`${baseUrl}${AUTH.ROUTE.DEFAULT_AUTH_ROUTE}`, { headers })
        expect(await status.json()).toBe(false)
    })

    it('gives a fresh login at the cutoff a new deadline', async () => {
        now.mockReturnValue(deadline)
        const headers = await signIn()
        const response = await fetch(`${baseUrl}/protected`, { headers, method: 'POST' })
        expect(response.status).toBe(200)
        expect(await response.json()).toEqual({ expiresAt: deadline + 86_400_000 })
    })
})
