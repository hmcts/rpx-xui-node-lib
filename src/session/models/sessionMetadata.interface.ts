import type { Request } from 'express'

declare module 'express-session' {
    interface SessionData {
        authenticatedSessionExpiresAt?: number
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
    getAuthenticatedSessionExpiry?: SessionMetadata['getAuthenticatedSessionExpiry']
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
