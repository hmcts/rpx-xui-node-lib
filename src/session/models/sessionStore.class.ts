import { NextFunction, RequestHandler, Response, Router } from 'express'
import * as events from 'events'
import { SessionExpiryRequest, SessionMetadata } from './sessionMetadata.interface'
import session from 'express-session'
import { SESSION } from '../session.constants'
import { getLogger, XuiLogger } from '../../common'
import type { MySessionData } from '../../auth/models/sessionData.interface'

export function enforceAuthenticatedSessionExpiry(req: SessionExpiryRequest, _res: Response, next: NextFunction): void {
    const session = req.session as MySessionData
    if (!req.getAuthenticatedSessionExpiry || !session?.passport?.user) {
        return next()
    }

    const expiresAt = session.authenticatedSessionExpiresAt
    if (typeof expiresAt === 'number' && Number.isFinite(expiresAt) && Date.now() < expiresAt) {
        return next()
    }

    // An authenticated session without a deadline predates the policy and needs a new sign-in.
    req.user = undefined
    session.regenerate(next)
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
