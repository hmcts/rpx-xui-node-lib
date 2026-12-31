import type { Request } from 'express'
import type { SessionData } from 'express-session'

export interface SessionLogoutTokens {
    accessToken?: string
    refreshToken?: string
    idToken?: string
}

export const pendingSignInChanged = Symbol('pendingSignInChanged')
export const anonymousAfterExpiry = Symbol('anonymousAfterExpiry')
export const logoutTokensInitialized = Symbol('logoutTokensInitialized')
export const logoutTokensRefreshed = Symbol('logoutTokensRefreshed')

declare module 'express-session' {
    interface SessionData {
        csrfSecret?: string
        authenticatedSessionExpiresAt?: number
        expiredSessionLogoutTokens?: SessionLogoutTokens
        pendingSignIn?: { key: string, expiresAt: number }
        [pendingSignInChanged]?: boolean
        [anonymousAfterExpiry]?: 'new' | 'loaded'
        [logoutTokensInitialized]?: boolean
        [logoutTokensRefreshed]?: boolean
    }
}

export interface SessionMetadata {
    cookie: {
        httpOnly: boolean
        maxAge?: number
        secure: boolean
    }
    name: string
    resave: boolean
    saveUninitialized: boolean
    secret: string
    /** Optional deadline for a new authenticated session, expressed as milliseconds since the Unix epoch. */
    getAuthenticatedSessionExpiry?: (signedInAt: number) => number
}

export interface SessionExpiryRequest extends Request {
    hadExpiredAuthenticatedSession?: boolean
    sessionStore: Request['sessionStore'] & {
        prepareAnonymousCsrf?: (sid: string, session: SessionData) => Promise<void>
    }
    getAuthenticatedSessionExpiry?: NonNullable<SessionMetadata['getAuthenticatedSessionExpiry']>
}

export interface FileSessionMetadata extends SessionMetadata {
    fileStoreOptions: {
        filePath: string
    }
}

export interface RedisSessionMetadata extends SessionMetadata {
    redisStoreOptions: {
        redisKeyPrefix: string
        redisCloudUrl: string
        redisTtl: number | string
    }
}
