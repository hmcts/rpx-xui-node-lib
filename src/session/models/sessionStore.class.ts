import { NextFunction, RequestHandler, Response, Router } from 'express'
import * as events from 'events'
import { anonymousAfterExpiry, logoutTokensInitialized, type SessionExpiryRequest, type SessionLogoutTokens, type SessionMetadata } from './sessionMetadata.interface'
import session from 'express-session'
import { SESSION } from '../session.constants'
import { getLogger, XuiLogger } from '../../common'
import type { MySessionData } from '../../auth/models/sessionData.interface'

export function getSessionLogoutTokens(session?: session.SessionData): SessionLogoutTokens | undefined {
    const tokens = session?.expiredSessionLogoutTokens ?? (session as MySessionData | undefined)?.passport?.user?.tokenset
    const { accessToken, refreshToken, idToken } = tokens ?? {}
    return accessToken || refreshToken || idToken ? { accessToken, refreshToken, idToken } : undefined
}

export function hasSerializedUser(data?: session.SessionData): boolean {
    const user = (data as MySessionData | undefined)?.passport?.user
    // Passport also accepts zero as a serialized user ID.
    return Boolean(user) || user === 0
}

export function isAuthenticatedSessionExpired(req: SessionExpiryRequest): boolean {
    const session = req.session as MySessionData
    if (!req.getAuthenticatedSessionExpiry || !hasSerializedUser(session)) {
        return false
    }

    const expiresAt = session.authenticatedSessionExpiresAt
    return typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || Date.now() >= expiresAt
}

export function getPendingSignInSession(session: session.SessionData, now: number): (session.SessionData & Record<string, unknown>) | undefined {
    const stored = session as MySessionData
    const pendingSignIn = stored.pendingSignIn
    if (!pendingSignIn || pendingSignIn.expiresAt <= now || !stored[pendingSignIn.key]) {
        return undefined
    }

    return {
        cookie: stored.cookie,
        pendingSignIn,
        callbackURL: stored.callbackURL,
        [pendingSignIn.key]: stored[pendingSignIn.key],
    }
}

export function enforceAuthenticatedSessionExpiry(req: SessionExpiryRequest, _res: Response, next: NextFunction): void {
    const session = req.session as MySessionData
    if (!req.getAuthenticatedSessionExpiry || !session) {
        return next()
    }

    const now = Date.now()
    const pendingSignIn = session.pendingSignIn
    if (pendingSignIn && pendingSignIn.expiresAt <= now) {
        delete session[pendingSignIn.key]
        delete session.pendingSignIn
    }

    const expiresAt = session.authenticatedSessionExpiresAt
    const hasDeadline = typeof expiresAt === 'number' && Number.isFinite(expiresAt)
    const deadline = hasDeadline ? expiresAt : now
    const withinLogoutWindow = now < deadline + SESSION.EXPIRED_LOGOUT_RETENTION_MS
    const authenticatedSessionExpired = isAuthenticatedSessionExpired(req)
    // Record expiry before regeneration or cleanup removes the evidence needed for this request.
    req.hadExpiredAuthenticatedSession ||= authenticatedSessionExpired || Boolean(session.expiredSessionLogoutTokens)
    if (!authenticatedSessionExpired && session.expiredSessionLogoutTokens && !withinLogoutWindow) {
        req.user = undefined
        delete session.authenticatedSessionExpiresAt
        delete session.expiredSessionLogoutTokens
    }
    if (!authenticatedSessionExpired) {
        return next()
    }

    req.user = undefined
    const logoutTokens = withinLogoutWindow ? getSessionLogoutTokens(session) : undefined
    const pending = getPendingSignInSession(session, now)
    if (!logoutTokens && !pending) {
        session.regenerate(next)
        return
    }

    // Keep only the data needed by sign-out and a pending authorization request.
    for (const key of Object.keys(session)) {
        if (key !== 'cookie') {
            delete session[key]
        }
    }
    Object.assign(session, pending)
    session[anonymousAfterExpiry] = 'new'
    if (logoutTokens) {
        session.authenticatedSessionExpiresAt = deadline
        session.expiredSessionLogoutTokens = logoutTokens
        session[logoutTokensInitialized] = !hasDeadline
    }
    next()
}

// TODO : This is hard to mock and test as it doesn't have
// an exported default, and when one is added the compiler
// complains that its constructor needs storename, as it's used
// in the constructor.
// This needs to be refactored so that storeName is not passed
// in via const?
export abstract class SessionStore extends events.EventEmitter {
    protected readonly logger: XuiLogger
    protected readonly router: Router
    public readonly storeName: string

    protected constructor(storeName: string, router: Router, logger: XuiLogger = getLogger('session:store')) {
        super()
        this.storeName = storeName
        this.router = router
        this.logger = logger
    }

    public abstract getStore(options: SessionMetadata): session.Store

    public configure = (options: SessionMetadata): RequestHandler => {
        const store = this.getClassStore(options)
        const sessionOptions = this.mapSessionOptions(options, store)
        this.router.use(session(sessionOptions))
        const { getAuthenticatedSessionExpiry } = options
        if (getAuthenticatedSessionExpiry) {
            this.router.use((req: SessionExpiryRequest, res, next) => {
                req.getAuthenticatedSessionExpiry = getAuthenticatedSessionExpiry
                enforceAuthenticatedSessionExpiry(req, res, next)
            })
        }
        return this.router
    }

    public getClassStore = (options: SessionMetadata): session.Store => {
        if (options) {
            return this.getStore(options)
        }
        throw new Error('Store Options are missing')
    }

    public mapSessionOptions = (options: SessionMetadata, store: session.Store): any => {
        return {
            cookie: options.cookie,
            name: options.name,
            resave: options.resave,
            saveUninitialized: options.saveUninitialized,
            secret: options.secret,
            store,
        }
    }

    /**
     * Get all the events that this strategy emits
     * @return string[]
     */
    public getEvents = (): string[] => {
        return Object.values<string>(SESSION.EVENT)
    }
}
