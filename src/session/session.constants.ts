export const SESSION = {
    EVENT: {
        REDIS_CLIENT_ERROR: 'redisStore.ClientError',
        REDIS_CLIENT_READY: 'redisStore.ClientReady',
    },
    REDIS_STORE_NAME: 'redisStore',
    FILE_STORE_NAME: 'fileStore',
    EXPIRED_LOGOUT_RETENTION_MS: 15 * 60 * 1000,
    PENDING_SIGN_IN_TTL_MS: 15 * 60 * 1000,
}
