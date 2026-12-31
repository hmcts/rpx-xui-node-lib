import { createHmac } from 'node:crypto'
import { SESSION } from '../session.constants'
import { anonymousAfterExpiry, logoutTokensInitialized, logoutTokensRefreshed, pendingSignInChanged, type RedisSessionMetadata } from './sessionMetadata.interface'
import { RedisStore } from 'connect-redis'
import { createClient, RedisClientType } from 'redis'
import { getPendingSignInSession, getSessionLogoutTokens, hasSerializedUser, SessionStore } from './sessionStore.class'
import { Router, type Request } from 'express'
import type { Session, SessionData } from 'express-session'
import { getLogger, XuiLogger } from '../../common'

const DEFAULT_TTL_SECONDS = 86400
type RedisCallback<T = void> = (error?: unknown, data?: T) => void

function completeRedisOperation<T>(operation: Promise<T>, callback?: RedisCallback<T>): Promise<T | void> {
    return callback ? operation.then(data => callback(null, data), error => callback(error)) : operation
}

function parseSession(record: string | null): SessionData | null {
    return record ? JSON.parse(record) as SessionData : null
}

class ExpiringRedisStore extends RedisStore {
    private readonly companionPrefix: string

    readonly #sessionSecret: string

    constructor(private readonly connection: RedisClientType, prefix: string, private readonly slidingTtl: number, sessionSecret: string) {
        super({ client: connection, prefix, ttl: slidingTtl })
        this.#sessionSecret = sessionSecret
        this.companionPrefix = `xui:session-companions:${this.prefix}`
    }

    private keys(sid: string): [string, string, string, string] {
        const sessionKey = `${this.prefix}${sid}`
        // Keep the records for this session in the same Redis hash slot.
        const companionKey = `${this.companionPrefix}{${sessionKey}}`
        return [sessionKey, `${companionKey}:logout`, `${companionKey}:signin`, `${companionKey}:anonymous`]
    }

    private slidingExpiry(session: SessionData, now: number): number {
        return session.cookie?.expires ? new Date(session.cookie.expires).getTime() : now + this.slidingTtl * 1000
    }

    public override get(sid: string, callback?: RedisCallback<SessionData | null>): Promise<SessionData | null | void> {
        const [sessionKey, logoutKey, pendingKey, anonymousKey] = this.keys(sid)
        const operation = this.connection.mGet([sessionKey, pendingKey]).then(async ([activeRecord, pendingRecord]) => {
            const active = parseSession(activeRecord)
            if (active) {
                return { ...parseSession(pendingRecord), ...active }
            }
            // Read the companions together so a concurrent sign-in change is reflected in this snapshot.
            const companions = await this.connection.mGet([logoutKey, pendingKey, anonymousKey])
            const [logout, pending, anonymous] = companions.map(parseSession)
            const stored = anonymous ?? logout ?? pending
            if (!stored) {
                return null
            }
            return Object.defineProperty({ ...pending, ...logout, ...stored }, anonymousAfterExpiry, {
                value: anonymous ? 'loaded' : 'new',
                writable: true,
            })
        })
        return completeRedisOperation(operation, callback)
    }

    public async prepareAnonymousCsrf(sid: string, session: SessionData): Promise<void> {
        if (session[anonymousAfterExpiry] === 'new') {
            // A request crossing the deadline may find an anonymous record created since it loaded.
            const [, , , anonymousKey] = this.keys(sid)
            const stored = parseSession(await this.connection.get(anonymousKey))
            if (stored?.csrfSecret) {
                session.csrfSecret = stored.csrfSecret
                return
            }
        }
        // Concurrent initializers must agree before either response saves the anonymous record.
        session.csrfSecret = createHmac('sha256', this.#sessionSecret).update('xui:anonymous-csrf:').update(sid).digest('base64url')
    }

    public override createSession(req: Request, data: SessionData): Session & SessionData {
        super.createSession(req, data)
        if (data[anonymousAfterExpiry]) {
            req.session[anonymousAfterExpiry] = data[anonymousAfterExpiry]
        }
        return req.session
    }

    public override set(sid: string, session: SessionData, callback?: RedisCallback): Promise<void> {
        if (session.authenticatedSessionExpiresAt === undefined && !session.pendingSignIn && !session[anonymousAfterExpiry]) {
            return super.set(sid, session, callback)
        }
        return completeRedisOperation(this.writeSession(sid, session), callback)
    }

    private logoutRecord(session: SessionData, now: number, slidingExpiry: number): {
        data: SessionData
        deadline: number
        condition?: 'NX' | 'XX'
    } | undefined {
        const expiresAt = session.authenticatedSessionExpiresAt
        const tokens = getSessionLogoutTokens(session)
        if (expiresAt === undefined || !tokens) {
            return undefined
        }

        const deadline = Math.min(expiresAt + SESSION.EXPIRED_LOGOUT_RETENTION_MS, slidingExpiry)
        const beforeExpiry = now < expiresAt
        const refreshed = session[logoutTokensRefreshed]
        if (deadline <= now || !(beforeExpiry || refreshed || session[logoutTokensInitialized])) {
            return undefined
        }

        // An ordinary save can seed the record, while only a token refresh can replace it.
        const refreshCondition = beforeExpiry ? undefined : 'XX'
        return {
            data: {
                cookie: session.cookie,
                authenticatedSessionExpiresAt: expiresAt,
                expiredSessionLogoutTokens: tokens,
            },
            deadline,
            condition: refreshed ? refreshCondition : 'NX',
        }
    }

    private async writeSession(sid: string, session: SessionData): Promise<void> {
        const expiresAt = session.authenticatedSessionExpiresAt
        const pendingSignIn = session.pendingSignIn
        const now = Date.now()
        const slidingExpiry = this.slidingExpiry(session, now)
        const [sessionKey, logoutKey, pendingKey, anonymousKey] = this.keys(sid)
        const transaction = this.connection.multi()
        const write = (key: string, data: SessionData, deadline: number, condition?: 'NX' | 'XX'): void => {
            transaction.set(key, JSON.stringify(data), {
                expiration: { type: 'PX', value: Math.ceil(deadline - now) },
                ...(condition && { condition }),
            })
            // The first request to initialize a legacy logout record sets its retention window.
            if (key !== logoutKey || !session[logoutTokensInitialized]) {
                transaction.pExpireAt(key, Math.ceil(deadline))
            }
        }

        const data: SessionData & Record<string, unknown> = { ...session }
        delete data.pendingSignIn
        delete data.expiredSessionLogoutTokens
        if (pendingSignIn) {
            delete data[pendingSignIn.key]
            delete data.callbackURL
        }

        const authenticatedExpiry = Math.min(expiresAt ?? now, slidingExpiry)
        if (authenticatedExpiry > now) {
            write(sessionKey, data, authenticatedExpiry)
        } else {
            transaction.del(sessionKey)
        }

        const logout = this.logoutRecord(session, now, slidingExpiry)
        if (logout) {
            write(logoutKey, logout.data, logout.deadline, logout.condition)
        }

        if (session[pendingSignInChanged]) {
            const pending = getPendingSignInSession(session, now)
            if (pending?.pendingSignIn) {
                write(pendingKey, pending, pending.pendingSignIn.expiresAt)
            } else {
                transaction.del(pendingKey)
            }
        }
        const anonymous = session[anonymousAfterExpiry]
        if (anonymous && !hasSerializedUser(session) && authenticatedExpiry <= now && slidingExpiry > now) {
            delete data.passport
            delete data.authenticatedSessionExpiresAt
            const results = await transaction.set(anonymousKey, JSON.stringify(data), {
                condition: anonymous === 'new' ? 'NX' : 'XX',
                expiration: { type: 'PX', value: Math.ceil(slidingExpiry - now) },
            }).exec<'typed'>()
            // Only the request that created or loaded this record may update it on a later save.
            if (results.pop() === 'OK') {
                session[anonymousAfterExpiry] = 'loaded'
            }
            return
        }
        await transaction.exec()
    }

    public override touch(sid: string, session: SessionData, callback?: RedisCallback): Promise<void> {
        const [sessionKey, logoutKey, , anonymousKey] = this.keys(sid)
        const now = Date.now()
        const slidingExpiry = this.slidingExpiry(session, now)
        if (session[anonymousAfterExpiry]) {
            const operation = session[anonymousAfterExpiry] === 'loaded'
                ? this.connection.pExpireAt(anonymousKey, Math.ceil(slidingExpiry))
                : Promise.resolve()
            return completeRedisOperation(operation.then(() => undefined), callback)
        }

        const expiresAt = session.authenticatedSessionExpiresAt
        if (expiresAt === undefined) {
            return super.touch(sid, session, callback)
        }
        if (expiresAt <= now) {
            return completeRedisOperation(Promise.resolve(), callback)
        }
        const operation = this.connection.multi()
            .pExpireAt(sessionKey, Math.ceil(Math.min(expiresAt, slidingExpiry)))
            .pExpireAt(logoutKey, Math.ceil(Math.min(expiresAt + SESSION.EXPIRED_LOGOUT_RETENTION_MS, slidingExpiry)))
            .exec()
        return completeRedisOperation(operation.then(() => undefined), callback)
    }

    public override destroy(sid: string, callback?: RedisCallback): Promise<void> {
        return completeRedisOperation(this.connection.del(this.keys(sid)).then(() => undefined), callback)
    }

    public override clear(callback?: RedisCallback): Promise<void> {
        const companions = new RedisStore({ client: this.connection, prefix: this.companionPrefix })
        const operation = Promise.all([super.clear(), companions.clear()])
        return completeRedisOperation(operation.then(() => undefined), callback)
    }
}

export class RedisSessionStore extends SessionStore {
    protected redisClient!: RedisClientType

    constructor(router = Router({ mergeParams: true }), logger: XuiLogger = getLogger('session:redis')) {
        super(SESSION.REDIS_STORE_NAME, router, logger)
    }

    public getStore = (options: RedisSessionMetadata): RedisStore => {
        const ttl = this.parseTtl(options.redisStoreOptions.redisTtl)
        const redisClientConfig = this.getRedisClientConfig(options.redisStoreOptions.redisCloudUrl)

        this.redisClient = createClient(redisClientConfig)

        this.redisClientReadyListener(this.redisClient)
        this.redisClientErrorListener(this.redisClient)

        this.redisClient.connect().catch((error: Error) => {
            this.logger.error(error)
            this.emitEvent(SESSION.EVENT.REDIS_CLIENT_ERROR, error)
        })

        const prefix = options.redisStoreOptions.redisKeyPrefix
        return options.getAuthenticatedSessionExpiry
            ? new ExpiringRedisStore(this.redisClient, prefix, ttl ?? DEFAULT_TTL_SECONDS, options.secret)
            : new RedisStore({ client: this.redisClient, prefix, ttl })
    }

    // TODO: This should be a pure function. Remove side effecting on redisClient,
    // listenerCount, emit and logger, when you have Redis setup on a local machine,
    // ( to check that it still works )
    public redisClientReadyListener = (redisClient: RedisClientType) => {
        redisClient.on('ready', () => {
            this.emitEvent(SESSION.EVENT.REDIS_CLIENT_READY, redisClient)
            this.logger.info('redis client connected successfully')
            this.logger.info('redisClient is ', redisClient)
        })
    }

    public redisClientErrorListener = (redisClient: RedisClientType) => {
        redisClient.on('error', (error: any) => {
            this.logger.error(error)
            this.logger.info('redisClient is ', redisClient)
            this.emitEvent(SESSION.EVENT.REDIS_CLIENT_ERROR, error)
        })
    }

    public emitEvent = (eventName: string, eventObject: any) => {
        if (this.listenerCount(SESSION.EVENT.REDIS_CLIENT_READY)) {
            this.emit(eventName, eventObject)
        }
    }

    // Keep compatibility with legacy Azure-style URLs: redis://...?...&tls=true
    // redis@6 expects TLS via rediss:// or socket.tls.
    public normalizeRedisUrl = (redisCloudUrl: string): string => {
        try {
            const parsedRedisUrl = new URL(redisCloudUrl)
            const hasUsernameOnlyCredentials = parsedRedisUrl.username !== '' && parsedRedisUrl.password === ''
            const tlsEnabledViaQuery = parsedRedisUrl.searchParams.get('tls')?.toLowerCase() === 'true'

            // Some environments provide redis://<access-key>@host:port (without ':').
            // Redis v6 expects password auth, so rewrite to redis://:password@host:port.
            if (hasUsernameOnlyCredentials) {
                parsedRedisUrl.password = decodeURIComponent(parsedRedisUrl.username)
                parsedRedisUrl.username = ''
            }

            if (tlsEnabledViaQuery && parsedRedisUrl.protocol === 'redis:') {
                parsedRedisUrl.protocol = 'rediss:'
                parsedRedisUrl.searchParams.delete('tls')
            }

            return parsedRedisUrl.toString()
        } catch {
            // Preserve previous behavior if URL parsing fails.
            return redisCloudUrl
        }
    }

    // RedisStore defaults to 86400s when ttl is undefined.
    public parseTtl = (redisTtl: number | string | undefined): number | undefined => {
        if (redisTtl === undefined || redisTtl === null || redisTtl === '') {
            return undefined
        }

        const parsedTtl = Number(redisTtl)
        return Number.isFinite(parsedTtl) && parsedTtl > 0 ? parsedTtl : undefined
    }

    // Supports both URL-style values and legacy Azure cache strings:
    // host:port,password=...,ssl=true,abortConnect=false
    public getRedisClientConfig = (redisCloudUrl: string) => {
        const normalizedRedisUrl = this.normalizeRedisUrl(redisCloudUrl)
        if (/^rediss?:\/\//i.test(normalizedRedisUrl)) {
            return { url: normalizedRedisUrl }
        }

        const [hostPort, ...connectionParts] = redisCloudUrl.split(',').map((part) => part.trim())
        const [host, portValue] = hostPort.split(':')
        const port = Number(portValue)

        if (!host || !Number.isFinite(port)) {
            return { url: normalizedRedisUrl }
        }

        const parsedParts = connectionParts.reduce<Record<string, string>>((accumulator, part) => {
            const [key, ...valueParts] = part.split('=')
            if (!key || valueParts.length === 0) {
                return accumulator
            }

            accumulator[key.trim().toLowerCase()] = valueParts.join('=').trim()
            return accumulator
        }, {})

        const tlsEnabled = parsedParts.ssl?.toLowerCase() === 'true' || parsedParts.tls?.toLowerCase() === 'true'

        return {
            socket: {
                host,
                port,
                ...(tlsEnabled ? { tls: true as const } : {}),
            },
            ...(parsedParts.password ? { username: parsedParts.user ?? parsedParts.username ?? 'default' } : {}),
            password: parsedParts.password,
        }
    }
}

export const redisStore = new RedisSessionStore()
