import { RedisSessionStore } from './redisSessionStore.class'
import { enforceAuthenticatedSessionExpiry } from './sessionStore.class'
import { createMock } from '@golevelup/ts-jest';
import { logoutTokensRefreshed, pendingSignInChanged, RedisSessionMetadata, type SessionExpiryRequest, SessionMetadata } from './sessionMetadata.interface'
import * as redis from 'redis'
import { RedisClientType } from 'redis'
import express, { Router, type Request, type Response } from 'express'
import { once } from 'node:events'
import type { AddressInfo } from 'node:net'
import { OAuth2 } from '../../auth/oauth2/models/oauth2.class'
import { AUTH } from '../../auth/auth.constants'
import session, { Store } from 'express-session'
import { RedisStore } from 'connect-redis'
import { SESSION } from '../session.constants'
import { XuiLogger } from '../../common'

describe('getStore()', () => {
    const flushPromises = () => new Promise(process.nextTick)

    it('should create and connect the redis client with the redisCloudUrl.', () => {
        const MOCK_REDIS_CLOUD_URL = 'redis://i.am.a.redis.cloud.url'
        const MOCK_REDIS_KEY_PREFIX = 'mockRedisKeyPrefix'
        const MOCK_REDIS_TTL = 123

        const redisSessionMetadata = createMock<RedisSessionMetadata>({ getAuthenticatedSessionExpiry: undefined })

        redisSessionMetadata.redisStoreOptions.redisCloudUrl = MOCK_REDIS_CLOUD_URL
        redisSessionMetadata.redisStoreOptions.redisKeyPrefix = MOCK_REDIS_KEY_PREFIX
        redisSessionMetadata.redisStoreOptions.redisTtl = MOCK_REDIS_TTL

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)
        const mockRouter = createMock<Router>()
        const redisSessionStore = new RedisSessionStore(mockRouter)
        const store = redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith({ url: MOCK_REDIS_CLOUD_URL })
        expect(mockRedisStore.connect).toHaveBeenCalled()
        expect(store.prefix).toEqual(MOCK_REDIS_KEY_PREFIX)
        expect(store.ttl).toEqual(MOCK_REDIS_TTL)
    })

    it('should normalize legacy tls query URLs to rediss for redis v6.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>()

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'redis://:secret@i.am.a.redis.cloud.url:6380?tls=true',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith(
            expect.objectContaining({
                url: expect.stringMatching(/^rediss:\/\//),
            }),
        )
    })

    it('should convert username-only URL credentials to password auth.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>()

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'redis://access-key@i.am.a.redis.cloud.url:6380?tls=true',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith(
            expect.objectContaining({
                url: expect.stringMatching(/^rediss:\/\/:access-key@i\.am\.a\.redis\.cloud\.url:6380\/?$/),
            }),
        )
    })

    it('should keep rediss URLs unchanged.', () => {
        const REDISS_URL = 'rediss://:secret@i.am.a.redis.cloud.url:6380'
        const redisSessionMetadata = createMock<RedisSessionMetadata>()

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: REDISS_URL,
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith({ url: REDISS_URL })
    })

    it('should parse legacy Azure redis connection strings.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>()

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'xui-redis.redis.cache.windows.net:6380,password=secret,ssl=true,abortConnect=false',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith({
            socket: {
                host: 'xui-redis.redis.cache.windows.net',
                port: 6380,
                tls: true,
            },
            username: 'default',
            password: 'secret',
        })
    })

    it('should use provided username from legacy Azure redis connection strings.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>()

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'xui-redis.redis.cache.windows.net:6380,user=my-user,password=secret,ssl=true',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        const spyOnRedisCreateClient = jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        redisSessionStore.getStore(redisSessionMetadata)

        expect(spyOnRedisCreateClient).toHaveBeenCalledWith({
            socket: {
                host: 'xui-redis.redis.cache.windows.net',
                port: 6380,
                tls: true,
            },
            username: 'my-user',
            password: 'secret',
        })
    })

    it('should leave ttl undefined when redisTtl is not configured.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>({ getAuthenticatedSessionExpiry: undefined })

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'redis://i.am.a.redis.cloud.url',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: undefined as unknown as RedisSessionMetadata['redisStoreOptions']['redisTtl'],
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)
        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        const store = redisSessionStore.getStore(redisSessionMetadata)

        expect(store.ttl).toEqual(86400)
    })

    it('should leave ttl undefined when redisTtl is invalid.', () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>({ getAuthenticatedSessionExpiry: undefined })

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'redis://i.am.a.redis.cloud.url',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 'not-a-number',
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockResolvedValue(undefined),
        })
        jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)
        const redisSessionStore = new RedisSessionStore(createMock<Router>())
        const store = redisSessionStore.getStore(redisSessionMetadata)

        expect(store.ttl).toEqual(86400)
    })

    function expiryStore(expiresAt: number, redisTtl = 3600) {
        const transaction = {
            set: jest.fn().mockReturnThis(),
            pExpireAt: jest.fn().mockReturnThis(),
            del: jest.fn().mockReturnThis(),
            exec: jest.fn().mockResolvedValue([]),
        }
        const redisClient = {
            connect: jest.fn().mockResolvedValue(undefined),
            on: jest.fn(),
            set: jest.fn().mockResolvedValue('OK'),
            del: jest.fn().mockResolvedValue(1),
            pExpireAt: jest.fn().mockResolvedValue(1),
            mGet: jest.fn(),
            get: jest.fn(),
            multi: jest.fn().mockReturnValue(transaction),
        }
        jest.spyOn(redis, 'createClient').mockReturnValue(redisClient as unknown as ReturnType<typeof redis.createClient>)
        const store = new RedisSessionStore().getStore({
            cookie: { httpOnly: true, secure: false },
            name: 'test-session',
            resave: false,
            saveUninitialized: false,
            secret: 'test-only',
            getAuthenticatedSessionExpiry: () => expiresAt,
            redisStoreOptions: { redisKeyPrefix: 'test:', redisCloudUrl: 'redis://localhost:6379', redisTtl },
        })
        return { store, redisClient, transaction }
    }

    it('loads an active session and pending sign-in in one read without fetching retained logout tokens', async () => {
        const { store, redisClient } = expiryStore(4000)
        const active = { cookie: {}, passport: { user: { tokenset: { accessToken: 'active-token' } } } }
        const pending = { pendingSignIn: { key: 'openid', expiresAt: 15000 }, openid: { state: 'pending' } }
        const pendingKey = 'xui:session-companions:test:{test:active}:signin'
        const records = new Map([['test:active', JSON.stringify(active)], [pendingKey, JSON.stringify(pending)]])
        redisClient.mGet.mockImplementation(async (keys: string[]) => keys.map(key => records.get(key) ?? null))

        expect(await store.get('active')).toEqual({ ...pending, ...active })
        expect(redisClient.mGet).toHaveBeenCalledTimes(1)
        expect(redisClient.mGet).toHaveBeenCalledWith(['test:active', pendingKey])
    })

    it('caps authenticated writes and touches at the deadline and stores logout tokens separately', async () => {
        const now = jest.spyOn(Date, 'now').mockReturnValue(1000)
        const expiresAt = 4001
        const { store, redisClient, transaction } = expiryStore(expiresAt)
        const cookie = new session.Cookie()
        const tokenset = { accessToken: 'access-token', refreshToken: 'refresh-token', idToken: 'id-token' }
        const sessionData = {
            cookie,
            authenticatedSessionExpiresAt: expiresAt,
            passport: { user: { tokenset, userinfo: { uid: 'test-user' } } },
            applicationState: 'private-to-the-authenticated-session',
        }

        await store.set('anonymous', { cookie })
        expect(redisClient.set).toHaveBeenLastCalledWith('test:anonymous', expect.any(String), { expiration: { type: 'EX', value: 3600 } })
        await store.set('active', sessionData)
        expect(transaction.set).toHaveBeenCalledWith('test:active', JSON.stringify(sessionData), {
            expiration: { type: 'PX', value: expiresAt - 1000 },
        })
        const logoutKey = 'xui:session-companions:test:{test:active}:logout'
        const logoutData = { cookie, authenticatedSessionExpiresAt: expiresAt, expiredSessionLogoutTokens: tokenset }
        const logoutExpiresAt = expiresAt + SESSION.EXPIRED_LOGOUT_RETENTION_MS
        expect(transaction.set).toHaveBeenCalledWith(logoutKey, JSON.stringify(logoutData), {
            expiration: { type: 'PX', value: logoutExpiresAt - 1000 },
            condition: 'NX',
        })
        expect(transaction.pExpireAt).toHaveBeenCalledWith('test:active', expiresAt)
        expect(transaction.pExpireAt).toHaveBeenCalledWith(logoutKey, logoutExpiresAt)
        expect(transaction.exec).toHaveBeenCalledTimes(1)

        transaction.pExpireAt.mockClear()
        now.mockReturnValue(expiresAt - 1)
        await store.touch('active', sessionData)
        expect(transaction.pExpireAt).toHaveBeenCalledWith('test:active', expiresAt)
        expect(transaction.pExpireAt).toHaveBeenCalledWith(logoutKey, logoutExpiresAt)

        now.mockReturnValue(expiresAt)
        redisClient.mGet.mockResolvedValueOnce([null, null]).mockResolvedValueOnce([JSON.stringify(logoutData), null, null])
        expect(await store.get('active')).toEqual(JSON.parse(JSON.stringify(logoutData)))
        transaction.set.mockClear()
        await store.set('active', sessionData)
        expect(transaction.del).toHaveBeenCalledWith('test:active')
        expect(transaction.set).not.toHaveBeenCalled()

        now.mockReturnValue(logoutExpiresAt)
        transaction.set.mockClear()
        await store.set('active', logoutData)
        expect(transaction.set).not.toHaveBeenCalled()
        expect(transaction.del).not.toHaveBeenCalledWith(logoutKey)
    })

    it('persists newly issued CSRF state separately and keeps it after the logout record expires', async () => {
        const expiresAt = 4000
        const now = jest.spyOn(Date, 'now').mockReturnValue(expiresAt)
        const { store, redisClient, transaction } = expiryStore(expiresAt)
        const cookie = new session.Cookie()
        const logout = { cookie, authenticatedSessionExpiresAt: expiresAt, expiredSessionLogoutTokens: { idToken: 'stale-id' } }
        redisClient.mGet.mockResolvedValueOnce([null, null]).mockResolvedValueOnce([JSON.stringify(logout), null, null])
        const anonymous = Object.assign(await store.get('expired'), { csrfSecret: 'new-secret' })
        transaction.exec.mockResolvedValueOnce([1, 'OK'])

        await store.set('expired', anonymous)

        const anonymousKey = 'xui:session-companions:test:{test:expired}:anonymous'
        expect(transaction.set).toHaveBeenCalledTimes(1)
        const [key, data, options] = transaction.set.mock.calls[0]
        expect(key).toBe(anonymousKey)
        expect(JSON.parse(data)).toEqual({ cookie: JSON.parse(JSON.stringify(cookie)), csrfSecret: 'new-secret' })
        expect(options.condition).toBe('NX')

        await store.set('expired', Object.assign(anonymous, { draft: 'second save' }))
        expect(transaction.set).toHaveBeenLastCalledWith(anonymousKey, expect.stringContaining('second save'), expect.objectContaining({ condition: 'XX' }))

        now.mockReturnValue(expiresAt + SESSION.EXPIRED_LOGOUT_RETENTION_MS)
        redisClient.mGet.mockResolvedValueOnce([null, null]).mockResolvedValueOnce([null, null, data])
        const restored = await new Promise<session.SessionData | undefined>((resolve, reject) => {
            store.load('expired', (error, loaded) => error ? reject(error) : resolve(loaded))
        })
        expect(restored).toMatchObject({ csrfSecret: 'new-secret' })
        await store.set('expired', Object.assign(restored!, { draft: 'updated form' }))
        expect(transaction.set).toHaveBeenLastCalledWith(anonymousKey, expect.stringContaining('updated form'), expect.objectContaining({ condition: 'XX' }))
        await store.touch('expired', restored!)
        expect(redisClient.pExpireAt).toHaveBeenCalledWith(anonymousKey, Date.now() + 3600_000)
    })

    it.each(['no anonymous record', 'a concurrently saved CSRF secret'])(
        'accepts both CSRF cookies when keep-alive and authentication status overlap with %s', async (scenario) => {
            const expiresAt = Date.now() - 1
            const { store, redisClient, transaction } = expiryStore(expiresAt)
            const records = new Map<string, string>()
            redisClient.get.mockImplementation(async (key: string) => records.get(key) ?? null)
            let reads = 0
            let releaseReads!: () => void
            const bothRead = new Promise<void>(resolve => { releaseReads = resolve })
            redisClient.mGet.mockImplementation(async (keys: string[]) => {
                const snapshot = keys.map(key => records.get(key) ?? null)
                const anonymousKey = keys.find(key => key.endsWith(':anonymous'))
                if (anonymousKey && ++reads <= 2) {
                    if (reads === 2) {
                        if (scenario === 'a concurrently saved CSRF secret') {
                            records.set(anonymousKey, JSON.stringify({ cookie: new session.Cookie(), csrfSecret: 'already-issued' }))
                        }
                        releaseReads()
                    }
                    await bothRead
                }
                return snapshot
            })
            transaction.set.mockImplementation((key: string, value: string, { condition }: { condition?: string }) => {
                const allowed = condition === 'NX' ? !records.has(key) : condition !== 'XX' || records.has(key)
                if (allowed) {
                    records.set(key, value)
                }
                transaction.exec.mockResolvedValueOnce([0, allowed ? 'OK' : null])
                return transaction
            })

            const app = express()
            const sessionStore = new RedisSessionStore()
            jest.spyOn(sessionStore, 'getClassStore').mockReturnValue(store)
            app.use(sessionStore.configure({
                cookie: { httpOnly: true, secure: false }, name: 'test-session', secret: 'test-only',
                resave: false, saveUninitialized: false, getAuthenticatedSessionExpiry: () => expiresAt,
            }))
            app.get('/seed', (req, res) => {
                Object.assign(req.session, { draft: 'initial session' })
                records.set(`xui:session-companions:test:{test:${req.sessionID}}:logout`, JSON.stringify({
                    cookie: new session.Cookie(), authenticatedSessionExpiresAt: expiresAt, expiredSessionLogoutTokens: { idToken: 'old-id' },
                }))
                res.sendStatus(204)
            })
            const router = Router()
            const strategy = new OAuth2(router)
            strategy.initializePassport()
            strategy.initialiseCSRF()
            router.get([AUTH.ROUTE.KEEPALIVE_ROUTE, AUTH.ROUTE.DEFAULT_AUTH_ROUTE], strategy.authRouteHandler)
            router.post('/form', (_req, res) => res.sendStatus(204))
            app.use(router)

            const server = app.listen(0, '127.0.0.1')
            try {
                await once(server, 'listening')
                const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
                async function newSessionCookie() {
                    const response = await fetch(`${baseUrl}/seed`)
                    return response.headers.get('set-cookie')!.split(';')[0]
                }
                const cookie = await newSessionCookie()
                const otherSessionCookie = await newSessionCookie()
                const responses = await Promise.all([AUTH.ROUTE.KEEPALIVE_ROUTE, AUTH.ROUTE.DEFAULT_AUTH_ROUTE]
                    .map(route => fetch(baseUrl + route, { headers: { cookie } })))
                for (const response of responses) {
                    expect(await response.json()).toBe(false)
                    const tokenCookie = response.headers.getSetCookie().find(header => header.startsWith('XSRF-TOKEN='))!
                    const token = decodeURIComponent(tokenCookie.split(';')[0].slice('XSRF-TOKEN='.length))
                    const submit = (sessionCookie: string) => fetch(`${baseUrl}/form`, {
                        method: 'POST', headers: { cookie: sessionCookie, 'x-xsrf-token': token },
                    })
                    expect((await submit(cookie)).status).toBe(204)
                    expect((await submit(otherSessionCookie)).status).toBe(401)
                }
            } finally {
                await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
            }
        })

    it('prevents a request crossing the deadline from replacing anonymous form state or its idle expiry', async () => {
        const expiresAt = 4000
        const now = jest.spyOn(Date, 'now').mockReturnValue(expiresAt - 1)
        const { store, redisClient, transaction } = expiryStore(expiresAt)
        const active = {
            cookie: new session.Cookie(),
            authenticatedSessionExpiresAt: expiresAt,
            passport: { user: { tokenset: { idToken: 'old-id' } } },
        }
        redisClient.mGet.mockResolvedValueOnce([JSON.stringify(active), null])
        const request = Object.assign(createMock<Request>({ sessionID: 'overlap' }), { getAuthenticatedSessionExpiry: () => expiresAt })
        store.createSession(request, await store.get('overlap'))

        now.mockReturnValue(expiresAt)
        enforceAuthenticatedSessionExpiry(request, createMock<Response>(), jest.fn())
        Object.assign(request.session, { csrfSecret: 'late-request-secret' })
        // Redis rejects NX because another request already saved the public form and its CSRF secret.
        transaction.exec.mockResolvedValue([0, null])
        await store.set('overlap', request.session)
        await store.set('overlap', request.session)
        await store.touch('overlap', request.session)

        const anonymousKey = 'xui:session-companions:test:{test:overlap}:anonymous'
        expect(transaction.set).toHaveBeenCalledTimes(2)
        for (const [key, data, options] of transaction.set.mock.calls) {
            expect(key).toBe(anonymousKey)
            expect(JSON.parse(data).csrfSecret).toBe('late-request-secret')
            expect(options).toEqual({ condition: 'NX', expiration: { type: 'PX', value: 3600_000 } })
        }
        expect(transaction.pExpireAt).not.toHaveBeenCalled()
        expect(redisClient.pExpireAt).not.toHaveBeenCalled()
    })

    it('updates retained tokens for a late refresh and ignores a later save of the old snapshot', async () => {
        const expiresAt = 4000
        jest.spyOn(Date, 'now').mockReturnValue(expiresAt)
        const { store, redisClient, transaction } = expiryStore(expiresAt)
        const oldRecord = {
            cookie: new session.Cookie(),
            authenticatedSessionExpiresAt: expiresAt,
            expiredSessionLogoutTokens: { refreshToken: 'old-refresh' },
        }
        redisClient.mGet.mockResolvedValueOnce([null, null]).mockResolvedValueOnce([JSON.stringify(oldRecord), null, null])
        const request = createMock<Request>({ sessionID: 'rotated' })
        store.createSession(request, await store.get('rotated'))
        const stale = Object.assign(request.session, { csrfSecret: 'new-secret' })
        const rotated = { ...oldRecord, expiredSessionLogoutTokens: { refreshToken: 'new-refresh' } }

        await store.set('rotated', { ...rotated, [logoutTokensRefreshed]: true })
        await store.set('rotated', stale)

        const logoutKey = 'xui:session-companions:test:{test:rotated}:logout'
        const logoutWrites = transaction.set.mock.calls.filter(([key]) => key === logoutKey)
        expect(logoutWrites).toEqual([[logoutKey, JSON.stringify(rotated), {
            expiration: { type: 'PX', value: SESSION.EXPIRED_LOGOUT_RETENTION_MS },
            condition: 'XX',
        }]])
        expect(transaction.del).not.toHaveBeenCalledWith(logoutKey)
    })

    it('keeps the sliding Redis timeout when it ends before the authentication deadline', async () => {
        jest.spyOn(Date, 'now').mockReturnValue(1000)
        const expiresAt = 9000
        const { store, transaction } = expiryStore(expiresAt, 2)
        const data = {
            cookie: new session.Cookie(),
            authenticatedSessionExpiresAt: expiresAt,
            passport: { user: { tokenset: { idToken: 'id-token' } } },
        }

        await store.set('idle', data)
        const logoutKey = 'xui:session-companions:test:{test:idle}:logout'
        expect(transaction.pExpireAt).toHaveBeenCalledWith('test:idle', 3000)
        expect(transaction.pExpireAt).toHaveBeenCalledWith(logoutKey, 3000)
        transaction.pExpireAt.mockClear()
        await store.touch('idle', data)
        expect(transaction.pExpireAt).toHaveBeenCalledWith('test:idle', 3000)
        expect(transaction.pExpireAt).toHaveBeenCalledWith(logoutKey, 3000)
    })

    it('stores pending sign-in state with its own expiry and restores it after the authenticated record expires', async () => {
        const now = jest.spyOn(Date, 'now').mockReturnValue(1000)
        const expiresAt = 4001
        const { store, redisClient, transaction } = expiryStore(expiresAt)
        const cookie = new session.Cookie()
        const pendingSignIn = { key: 'openid', expiresAt: 15_000 }
        const openid = { state: 'state', nonce: 'nonce', code_verifier: 'verifier' }
        const callbackURL = 'https://service.test/oauth2/callback'
        const sessionData = {
            cookie,
            authenticatedSessionExpiresAt: expiresAt,
            passport: { user: { tokenset: { idToken: 'id-token' } } },
            pendingSignIn,
            openid,
            callbackURL,
            [pendingSignInChanged]: true,
        }

        await store.set('reauth', sessionData)

        const pendingKey = 'xui:session-companions:test:{test:reauth}:signin'
        const pendingData = { cookie, pendingSignIn, callbackURL, openid }
        expect(transaction.set).toHaveBeenCalledWith(pendingKey, JSON.stringify(pendingData), {
            expiration: { type: 'PX', value: pendingSignIn.expiresAt - 1000 },
        })
        expect(transaction.pExpireAt).toHaveBeenCalledWith(pendingKey, pendingSignIn.expiresAt)
        const [, activeJson] = transaction.set.mock.calls[0]
        expect(JSON.parse(activeJson)).not.toHaveProperty('openid')
        expect(JSON.parse(activeJson)).not.toHaveProperty('pendingSignIn')

        now.mockReturnValue(expiresAt)
        redisClient.mGet.mockResolvedValueOnce([null, null]).mockResolvedValueOnce([null, JSON.stringify(pendingData), null])
        const restored = await store.get('reauth')
        expect(restored).toEqual(JSON.parse(JSON.stringify(pendingData)))
        const request = createMock<SessionExpiryRequest>({
            sessionID: 'reauth', getAuthenticatedSessionExpiry: () => expiresAt, hadExpiredAuthenticatedSession: false,
        })
        store.createSession(request, restored)
        enforceAuthenticatedSessionExpiry(request, createMock<Response>(), jest.fn())
        expect(request.hadExpiredAuthenticatedSession).toBeFalsy()

        await store.destroy('reauth')
        expect(redisClient.del).toHaveBeenCalledWith([
            'test:reauth', 'xui:session-companions:test:{test:reauth}:logout', pendingKey, 'xui:session-companions:test:{test:reauth}:anonymous',
        ])
    })

    it('should log and emit redis client errors when connect rejects.', async () => {
        const redisSessionMetadata = createMock<RedisSessionMetadata>()
        const error = new Error('Unable to connect to redis')

        redisSessionMetadata.redisStoreOptions = {
            redisCloudUrl: 'redis://i.am.a.redis.cloud.url',
            redisKeyPrefix: 'mockRedisKeyPrefix',
            redisTtl: 123,
        }

        const mockRedisStore = createMock<RedisClientType>({
            connect: jest.fn().mockRejectedValue(error),
        })
        jest
            .spyOn(redis, 'createClient')
            .mockReturnValue(mockRedisStore as unknown as ReturnType<typeof redis.createClient>)

        const logger = createMock<XuiLogger>()
        const redisSessionStore = new RedisSessionStore(createMock<Router>(), logger)
        const spyEmitEvent = jest.spyOn(redisSessionStore, 'emitEvent')

        redisSessionStore.getStore(redisSessionMetadata)
        await flushPromises()

        expect(logger.error).toHaveBeenCalledWith(error)
        expect(spyEmitEvent).toHaveBeenCalledWith(SESSION.EVENT.REDIS_CLIENT_ERROR, error)
    })

    describe('Redis client event listeners', () => {
        let redisClient: RedisClientType
        let spyOnRedisClientOnEvent: any

        beforeEach(() => {
            const REDIS_CLIENT_LISTENER = 'on'

            redisClient = createMock<RedisClientType>()

            spyOnRedisClientOnEvent = jest.spyOn(redisClient, REDIS_CLIENT_LISTENER)
        })

        it("should listen for redisClient on 'ready' event.", () => {
            const REDIS_CLIENT_READY_EVENT = 'ready'

            const mockRouter = createMock<Router>()
            const redisSessionStore = new RedisSessionStore(mockRouter)
            redisSessionStore.redisClientReadyListener(redisClient)

            expect(spyOnRedisClientOnEvent).toHaveBeenCalledWith(REDIS_CLIENT_READY_EVENT, expect.any(Function))
        })

        it("should emit and log when redisClient receives the 'ready' event.", () => {
            const mockRouter = createMock<Router>()
            const logger = createMock<XuiLogger>()
            const redisSessionStore = new RedisSessionStore(mockRouter, logger)
            const spyEmitEvent = jest.spyOn(redisSessionStore, 'emitEvent')

            redisSessionStore.redisClientReadyListener(redisClient)
            const readyListener = spyOnRedisClientOnEvent.mock.calls[0][1]
            readyListener()

            expect(spyEmitEvent).toHaveBeenCalledWith(SESSION.EVENT.REDIS_CLIENT_READY, redisClient)
            expect(logger.info).toHaveBeenCalledWith('redis client connected successfully')
            expect(logger.info).toHaveBeenCalledWith('redisClient is ', redisClient)
        })

        it("should listen for redisClient on 'error' event.", () => {
            const REDIS_CLIENT_ERROR_EVENT = 'error'
            const mockRouter = createMock<Router>()
            const redisSessionStore = new RedisSessionStore(mockRouter)
            redisSessionStore.redisClientErrorListener(redisClient)

            expect(spyOnRedisClientOnEvent).toHaveBeenCalledWith(REDIS_CLIENT_ERROR_EVENT, expect.any(Function))
        })

        it("should log and emit when redisClient receives the 'error' event.", () => {
            const error = new Error('Redis client failed')
            const mockRouter = createMock<Router>()
            const logger = createMock<XuiLogger>()
            const redisSessionStore = new RedisSessionStore(mockRouter, logger)
            const spyEmitEvent = jest.spyOn(redisSessionStore, 'emitEvent')

            redisSessionStore.redisClientErrorListener(redisClient)
            const errorListener = spyOnRedisClientOnEvent.mock.calls[0][1]
            errorListener(error)

            expect(logger.error).toHaveBeenCalledWith(error)
            expect(logger.info).toHaveBeenCalledWith('redisClient is ', redisClient)
            expect(spyEmitEvent).toHaveBeenCalledWith(SESSION.EVENT.REDIS_CLIENT_ERROR, error)
        })
    })
})

test('sessionStore configure', () => {
    const mockRouter = createMock<Router>()
    const spyUse = jest.spyOn(mockRouter, 'use')
    const sessionStore = new RedisSessionStore(mockRouter)
    const options = {} as SessionMetadata
    const spyClassStore = jest.spyOn(sessionStore, 'getClassStore').mockReturnValue({} as Store)
    const spySessionOptions = jest.spyOn(sessionStore, 'mapSessionOptions').mockReturnValue({} as any)

    sessionStore.configure(options)

    expect(spyClassStore).toHaveBeenCalled()
    expect(spySessionOptions).toHaveBeenCalled()
    expect(spyUse).toHaveBeenCalled()
})

test('sessionStore getClassStore error', () => {
    const mockRouter = createMock<Router>()
    const sessionStore = new RedisSessionStore(mockRouter)
    expect(() => {
        sessionStore.getClassStore(null as unknown as SessionMetadata)
    }).toThrow('Store Options are missing')
})

test('sessionStore getClassStore', () => {
    const storeMock = createMock<RedisStore>()
    const mockSessionMetadata = createMock<SessionMetadata>()
    const mockRouter = createMock<Router>()
    const sessionStore = new RedisSessionStore(mockRouter)
    const spyGetStore = jest.spyOn(sessionStore, 'getStore').mockReturnValue(storeMock)
    sessionStore.getClassStore(mockSessionMetadata)
    expect(spyGetStore).toHaveBeenCalled()
})

test('sessionStore mapSessionOptions', () => {
    const options = {
        cookie: {
            httpOnly: false,
            maxAge: 123,
            secure: false,
        },
        name: 'name',
        resave: false,
        saveUninitialized: true,
        secret: 'secret',
    }
    const mockStore = createMock<session.Store>()
    const mockRouter = createMock<Router>()
    const redisSessionStore = new RedisSessionStore(mockRouter)
    const result = redisSessionStore.mapSessionOptions(options, mockStore)

    expect(result.cookie).toEqual(options.cookie)
    expect(result.name).toEqual(options.name)
    expect(result.resave).toEqual(options.resave)
    expect(result.saveUninitialized).toEqual(options.saveUninitialized)
    expect(result.secret).toEqual(options.secret)
    expect(result.store).toEqual(mockStore)
})

test('emitEvent with no subscribers', () => {
    const mockRouter = createMock<Router>()
    const redisSessionStore = new RedisSessionStore(mockRouter)

    const spyEmit = jest.spyOn(redisSessionStore, 'emit')
    const spy = jest.spyOn(redisSessionStore, 'listenerCount').mockReturnValue(0)
    redisSessionStore.emitEvent('eventName', {})
    expect(spy).toHaveBeenCalled()
    expect(spyEmit).not.toHaveBeenCalled()
})

test('emitEvent with subscribers', () => {
    const mockRouter = createMock<Router>()
    const redisSessionStore = new RedisSessionStore(mockRouter)

    const spyEmit = jest.spyOn(redisSessionStore, 'emit')
    const spy = jest.spyOn(redisSessionStore, 'listenerCount').mockReturnValue(1)
    redisSessionStore.emitEvent('eventName', {})
    expect(spy).toHaveBeenCalled()
    expect(spyEmit).toHaveBeenCalled()
})
