import * as events from 'events'
import type { AxiosError } from 'axios'
import { CookieOptions, NextFunction, Request, RequestHandler, Response, Router } from 'express'
import passport, { LogOutOptions } from 'passport'
import { AUTH } from '../auth.constants'
import { arrayPatternMatch, http, XuiLogger, getLogger } from '../../common'
import { AuthOptions } from './authOptions.interface'
import Joi from 'joi'
import * as URL from 'url'
import { generators } from 'openid-client'
import csrf from '@dr.pogodin/csurf'
import { MySessionData } from './sessionData.interface'
import { jwtDecode } from 'jwt-decode'
import { enforceAuthenticatedSessionExpiry, getSessionLogoutTokens, hasSerializedUser, isAuthenticatedSessionExpired } from '../../session/models/sessionStore.class'
import { anonymousAfterExpiry, pendingSignInChanged, type SessionExpiryRequest, type SessionLogoutTokens } from '../../session/models/sessionMetadata.interface'
import { SESSION } from '../../session/session.constants'

function calculateSignInDeadline(req?: SessionExpiryRequest): number | undefined {
    if (!req?.getAuthenticatedSessionExpiry) {
        return undefined
    }
    const signedInAt = Date.now()
    let expiresAt: number
    try {
        expiresAt = req.getAuthenticatedSessionExpiry(signedInAt)
    } catch (error) {
        throw error instanceof Error ? error : new Error('Could not calculate authenticated session expiry')
    }
    if (!Number.isFinite(expiresAt) || expiresAt <= signedInAt) {
        throw new Error('Invalid authenticated session expiry')
    }
    return expiresAt
}

export abstract class Strategy extends events.EventEmitter {
    protected static readonly REDACTED_LOG_VALUE = '[REDACTED]'
    private static readonly SENSITIVE_LOG_KEY_PATTERN = /(clientSecret|client_secret|password|token|authorization)/i

    public readonly strategyName: string

    protected readonly router: Router

    protected readonly logger: XuiLogger

    protected options: AuthOptions = {
        authorizationURL: '',
        tokenURL: '',
        clientID: '',
        clientSecret: '',
        callbackURL: '',
        scope: '',
        logoutURL: '',
        useRoutes: true,
        sessionKey: '',
        //openID options
        discoveryEndpoint: '',
        issuerURL: '',
        responseTypes: [''],
        tokenEndpointAuthMethod: '',
        allowRolesRegex: '.',
        useCSRF: true,
        routeCredential: undefined,
        serviceOverride: false,
    }

    protected constructor(strategyName: string, router: Router, logger: XuiLogger = getLogger('auth:strategy')) {
        super()
        this.strategyName = strategyName
        this.router = router
        this.logger = logger
    }

    public validateOptions(options: any): boolean {
        const schema = Joi.object({
            authorizationURL: Joi.string().required(),
            tokenURL: Joi.string().required(),
            clientID: Joi.string().required(),
            clientSecret: Joi.string().required(),
            callbackURL: Joi.string().required(),
            discoveryEndpoint: Joi.string(),
            issuerURL: Joi.string(),
            logoutURL: Joi.string().required(),
            scope: Joi.string().required(),
            scopeSeparator: Joi.any(),
            sessionKey: Joi.any(),
            useRoutes: Joi.bool(),
            skipUserProfile: Joi.any(),
            responseTypes: Joi.array(),
            tokenEndpointAuthMethod: Joi.string(),
            pkce: Joi.any(),
            proxy: Joi.any(),
            store: Joi.any(),
            state: Joi.any(),
            customHeaders: Joi.any(),
            allowRolesRegex: Joi.string(),
            useCSRF: Joi.bool(),
            serviceOverride: Joi.bool(),
            routeCredential: Joi.any(),
            ssoLogoutURL: Joi.string(),
        })
        const { error } = schema.validate(options)
        if (error) {
            throw error
        }
        return true
    }

    protected redactingLogReplacer = (key: string, value: any): any => {
        if (key && Strategy.SENSITIVE_LOG_KEY_PATTERN.test(key)) {
            return Strategy.REDACTED_LOG_VALUE
        }
        return value
    }

    /* istanbul ignore next */
    public initialiseStrategy = async (options: any): Promise<void> => {
        this.options = options
        this.logger.log('initialising strategy, options:')
        this.logger.log(JSON.stringify(options, this.redactingLogReplacer))
    }

    private saveStateInSession(reqSession: MySessionData, state?: string): { promise: Promise<boolean>, state: string } {
        if (!state) {
            state = generators.state()
            this.logger.log(`state not found, generating new state ${state}`)
        }
        const p = new Promise<boolean>((resolve) => {
            if (reqSession && this.options?.sessionKey) {
                // add the state to the current session object, this will then contain both nonce and state
                reqSession[this.options?.sessionKey] = { ...reqSession[this.options.sessionKey], state }
                this.logger.log(`saving state ${state} in session`)
                reqSession.save(() => {
                    this.logger.log(`state ${state} saved in session`)
                    resolve(true)
                })
            } else {
                this.logger.log('sessionKey not available state not saved')
                resolve(false)
            }
        })
        return { promise: p, state: state}
    }

    protected getLoginHint(req: Request): string | undefined {
        return typeof req.query?.login_hint === 'string' ? req.query.login_hint : undefined
    }

    /**
     * The login route handler will attempt to setup security state param and redirect user if not authenticated
     * @param req Request
     * @param res Response
     * @param next NextFunction
     */
    /* istanbul ignore next */
    public loginHandler = async (req: SessionExpiryRequest, res: Response, next: NextFunction): Promise<RequestHandler | void> => {
        this.logger.log('Base loginHandler Hit')
        this.preparePendingSignIn(req)
        const reqSession = req.session as MySessionData
        const { promise, state } = this.saveStateInSession(reqSession)
        /* istanbul ignore next */
        try {
            /* istanbul ignore next */
            await promise
            /* istanbul ignore next */
            this.logger.log('calling passport authenticate with state ' + state)
            const loginHint = this.getLoginHint(req)
            /* istanbul ignore next */
            return passport.authenticate(
                this.strategyName,
                {
                    redirect_uri: reqSession?.callbackURL,
                    state,
                    ...(loginHint ? { login_hint: loginHint } : {}),
                    keepSessionInfo: false,
                } as any,
                (error: any, user: any, info: any) => {
                    /* istanbul ignore next */
                    if (error) {
                        this.logger.error(
                            'passport authenticate error ',
                            JSON.stringify(error, this.redactingLogReplacer),
                        )
                    }
                    /* istanbul ignore next */
                    if (info) {
                        this.logger.info('passport authenticate info', JSON.stringify(info, this.redactingLogReplacer))
                    }
                    /* istanbul ignore next */
                    if (!user) {
                        const message = 'No user details returned by the authentication service, redirecting to login'
                        this.logger.log(message)
                    } else {
                        this.logger.log('User details from passport.authenticate ' + user.userInfo?.email)
                    }
                },
            )(req, res, next)
            /* istanbul ignore next */
        } catch (error) {
            this.logger.error('Exception in passport.authenticate', error, this.strategyName)
            next(error)
        }
    }

    /* istanbul ignore next */
   public setCallbackURL = (req: Request, _res: Response, next: NextFunction): void => {
        const reqSession = req.session as MySessionData

        // Always ensure callbackURL is set to a non-empty string
        const hasValidSessionCallback =
            typeof reqSession.callbackURL === 'string' &&
            reqSession.callbackURL.trim().length > 0

        const hasValidOptionCallback =
            typeof this.options.callbackURL === 'string' &&
            this.options.callbackURL.trim().length > 0

        if (!hasValidSessionCallback) {
            req.app.set('trust proxy', true)

            const pathname = hasValidOptionCallback ? this.options.callbackURL.trim() : req.originalUrl

            reqSession.callbackURL = URL.format({
                protocol: req.protocol,
                host: req.get('host'),
                pathname,
            })
        }
        
        // 🔍 Log current config and session key status
        this.logger.log(`setCallbackURL, options.callbackurl: ${this.options.callbackURL}`)

        if (this.options.sessionKey) {
            const sessionKey = this.options.sessionKey
            this.logger.log(`sessionKey: ${sessionKey}`)
            this.logger.log(`state from session = ${reqSession[sessionKey]?.state}`)
        } else {
            this.logger.log('sessionKey not set')
        }

        next()
    }

    private async revokeLogoutTokens(req: SessionExpiryRequest, tokens: SessionLogoutTokens): Promise<boolean> {
        const auth = this.getAuthorization(this.options.clientID, this.options.clientSecret)
        let revoked = true
        for (const token of [tokens.accessToken, tokens.refreshToken]) {
            if (!token) {
                continue
            }
            try {
                await http.delete(this.urlFromToken(this.options.logoutURL, token), { headers: { Authorization: auth } })
            } catch (error) {
                if (!req.getAuthenticatedSessionExpiry && !req.session.expiredSessionLogoutTokens) {
                    throw error
                }
                // IdAM can also reject the caller's credentials. A status code alone does not establish revocation.
                const response = (error as AxiosError<{ error?: string }> | undefined)?.response
                if (!response || ![400, 401, 403].includes(response.status) || response.data?.error !== 'invalid_token') {
                    revoked = false
                }
            }
        }
        return revoked
    }

    /* istanbul ignore next */
    public logout = async (req: SessionExpiryRequest, res: Response, next: NextFunction): Promise<void> => {
        try {
            this.logger.log('logout start')
            const tokens = getSessionLogoutTokens(req.session)
            if (!tokens) {
                res.status(401).redirect(AUTH.ROUTE.DEFAULT_REDIRECT)
                return
            }
            const revoked = await this.revokeLogoutTokens(req, tokens)
            if (!revoked) {
                this.logger.warn('IdAM token revocation failed during sign-out')
                res.status(502).send({ message: 'Unable to complete sign-out. Please try again.' })
                return
            }

            //passport provides this method on request object
            req.logout({ keepSessionInfo: false }, async (err) => {
                if (err) {
                    console.error(err)
                    return next(err)
                }
                await this.destroySession(req)
                /* istanbul ignore next */
                if (req.query.noredirect) {
                    res.status(200).send({ message: 'You have been logged out!' })
                    return Promise.resolve()
                }
                const redirectUrl = URL.format({
                    protocol: req.protocol,
                    host: req.get('host'),
                })
                const finalSSOLogoutUrl = this.getSSOLogoutUrl(redirectUrl, tokens.idToken)

                const redirect = finalSSOLogoutUrl ? finalSSOLogoutUrl : AUTH.ROUTE.LOGIN

                this.logger.log('redirecting to => ', redirect)
                // 401 is when no accessToken
                res.redirect(redirect as string)

                /* istanbul ignore next */
            })
            
        } catch (e) {
            this.logger.error('error => ', e)
            res.status(401).redirect(AUTH.ROUTE.DEFAULT_REDIRECT)
        }
        this.logger.log('logout end')
    }

    public getSSOLogoutUrl = (redirectUrl: string, idToken?: string): string | undefined => {
        if (!this.options.ssoLogoutURL || !idToken) {
            return undefined
        }

        const params = new URLSearchParams({
            id_token_hint: idToken,
            post_logout_redirect_uri: redirectUrl,
        })

        return `${this.options.ssoLogoutURL}?${params.toString()}`
    }

    /* istanbul ignore next */
    public authRouteHandler = (req: Request, res: Response): Response => {
        return res.send(req.isAuthenticated())
    }

    /* istanbul ignore next */
    public destroySession = async (req: Request): Promise<any> => {
        return new Promise((resolve, reject) => {
            req.session?.destroy((err) => {
                if (err) {
                    reject(err)
                }
                this.logger.log('session destroyed')
                resolve(true)
            })
        })
    }

    /* istanbul ignore next */
    public accessDenied = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
        req.logout({ keepSessionInfo: false }, async (err) => {
            if (err) {
                console.error(err)
                return next(err)
            }
            try {
                await this.destroySession(req)
                res.redirect(AUTH.ROUTE.ACCESS_DENIED)
            } catch (error) {
                next(error)
            }
        })
    }

    /* istanbul ignore next */
    public keepAliveHandler = (_req: Request, _res: Response, next: NextFunction): void | Promise<void> => {
        next()
    }

    protected getAuthorizationSessionKey(): string {
        return this.options.sessionKey || `oauth2:${URL.parse(this.options.authorizationURL).hostname}`
    }

    protected preparePendingSignIn(req: SessionExpiryRequest): void {
        const session = req.session as MySessionData
        if (!req.getAuthenticatedSessionExpiry || session?.[pendingSignInChanged]) {
            return
        }
        if (hasSerializedUser(session) || session?.expiredSessionLogoutTokens || session?.pendingSignIn) {
            session.pendingSignIn = {
                key: this.getAuthorizationSessionKey(),
                expiresAt: Date.now() + SESSION.PENDING_SIGN_IN_TTL_MS,
            }
            session[pendingSignInChanged] = true
        }
    }

    private readonly startSignIn: RequestHandler = (req: SessionExpiryRequest, _res, next) => {
        this.preparePendingSignIn(req)
        next()
    }

    /* istanbul ignore next */
    public configure = (options: AuthOptions): RequestHandler => {
        const configuredOptions = { ...this.options, ...options }
        this.validateOptions(configuredOptions)
        this.options = configuredOptions

        this.serializeUser()
        this.deserializeUser()
        ;(async () => {
            await this.initialiseStrategy(this.options)
        })()
        // ensure trust proxy is always enabled before any other middleware executes
        this.initializeTrustProxy()
        this.initializePassport()
        this.initializeSession()
        this.initializeKeepAlive()
        this.initialiseCSRF()

        if (options.useRoutes) {
            this.router.get(AUTH.ROUTE.DEFAULT_AUTH_ROUTE, this.authRouteHandler)
            this.router.get(AUTH.ROUTE.KEEPALIVE_ROUTE, this.authRouteHandler)
            this.router.get(AUTH.ROUTE.LOGIN, this.startSignIn, this.setCallbackURL, this.loginHandler)
            this.router.get(AUTH.ROUTE.OAUTH_CALLBACK, this.callbackHandler)
            this.router.get(AUTH.ROUTE.LOGOUT, this.logout)
        }
        this.addHeaders()
        this.emit(`${this.strategyName}.bootstrap.success`)
        return this.router
    }

    /* istanbul ignore next */
    public callbackHandler = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
        this.logger.log('in callbackHandler for url ' + req.url)
        const reqSession = req.session as MySessionData
        const qstate = typeof req.query.state == 'string' ? req.query.state : undefined
        const INVALID_STATE_ERROR = 'Invalid authorization request state.'
        if (!qstate) {
            this.logger.log('Missing callback state in authorization response, rejecting request')
            res.locals = res.locals || {}
            res.locals.message = INVALID_STATE_ERROR
            this.emit(AUTH.EVENT.AUTHENTICATE_FAILURE, req, res, next)
            res.redirect(AUTH.ROUTE.EXPIRED_LOGIN_LINK)
            return
        }
        reqSession[pendingSignInChanged] = Boolean(reqSession.pendingSignIn)
        if (this.options.sessionKey) {
            const sessionKey = this.options.sessionKey
            this.logger.log(`sessionKey: ${sessionKey}`)
            this.logger.log(`state from session = ${reqSession[sessionKey]?.state}`)
        } else {
            this.logger.log('sessionKey not set')
        }
        const LOGIN_BOOKMARK_ERROR = 'LoginBookmarkUsed :'
        const emitAuthenticationFailure = (logMessages: string[]): void => {
            this.logger.log(`inside emitAuthenticationFailure, message count ${logMessages.length}`)
            if (!logMessages.length) return
            this.logger.log(`emitAuthenticationFailure logMessages ${logMessages.join('\n')}`)
            res.locals.message = logMessages.join('\n')
            this.emit(AUTH.EVENT.AUTHENTICATE_FAILURE, req, res, next)
        }

        const redirectWithFailure = (errorMessages: string[], INVALID_STATE_ERROR: string, uri: string) => {
            errorMessages.push(INVALID_STATE_ERROR)
            emitAuthenticationFailure(errorMessages)
            return res.redirect(uri)
        }
        this.logger.log(`calling passport authenticate with ${this.strategyName} strategy`)
        passport.authenticate(
            this.strategyName,
            {
                redirect_uri: reqSession?.callbackURL,
                keepSessionInfo: false,
                failureMessage: true,
            } as any,
            (error: any, user: any, info: any) => {
                if (info) {
                    this.logger.log(`in passport authenticate callback info: ${info}`)
                }
                let errorMessages: string[] = []
                if (this.options?.sessionKey) {
                    const sessState = reqSession[this.options.sessionKey]?.state
                    this.logger.log(
                        `in passport authenticate callback, strategy ${this.strategyName}, state ${sessState}`,
                    )
                }
                if (error) {
                    this.logger.log(`in passport authenticate error: ${error}`)
                    switch (error.name) {
                        case 'TimeoutError':
                            const timeoutErrorMessage = `${error.name}: timeout awaiting ${error.url} for ${error.gotOptions.gotTimeout.request}ms`
                            errorMessages.push(timeoutErrorMessage)
                            this.logger.error(error)
                            break
                        default:
                            errorMessages.push(error)
                            this.logger.error(error)
                            break
                    }
                }
                if (!user) {
                    const MISMATCH_NONCE = 'nonce mismatch'
                    const MISMATCH_STATE = 'state mismatch'
                    if (info?.message === INVALID_STATE_ERROR) {
                        if (!qstate) { // if state is not in query, then we can ignore
                            this.logger.log('Invalid state error, redirecting to default')
                            return res.redirect(AUTH.ROUTE.DEFAULT_REDIRECT)
                        } else {
                            errorMessages.push(LOGIN_BOOKMARK_ERROR)
                            return redirectWithFailure(errorMessages, INVALID_STATE_ERROR, AUTH.ROUTE.EXPIRED_LOGIN_LINK)
                        }
                    } else if (info?.message.includes(MISMATCH_NONCE) || info?.message.includes(MISMATCH_STATE)) {
                        errorMessages.push(LOGIN_BOOKMARK_ERROR)
                        return redirectWithFailure(errorMessages, info.message, AUTH.ROUTE.EXPIRED_LOGIN_LINK)
                    } else if (
                        error?.message.includes('did not find expected authorization request details in session')
                    ) {
                        errorMessages = [LOGIN_BOOKMARK_ERROR]
                        return redirectWithFailure(errorMessages, error.message, AUTH.ROUTE.EXPIRED_LOGIN_LINK)
                    } else {
                        const message = 'No user details returned by the authentication service, redirecting to login'
                        this.logger.log(message)
                        return redirectWithFailure(errorMessages, message, AUTH.ROUTE.LOGIN)
                    }
                } else {
                    this.logger.log('User id from passport.authenticate ' + user?.userInfo?.id)
                }
                emitAuthenticationFailure(errorMessages)
                this.verifyLogin(req, user, next, res)
            },
        )(req, res, next)
    }

    /* istanbul ignore next */
    public isTokenExpired = (token: string): boolean => {
        const jwtData = jwtDecode<any>(token)
        return this.jwTokenExpired(jwtData)
    }

    /* istanbul ignore next */
    public authenticate = (
        req: SessionExpiryRequest,
        _res: Response,
        next: NextFunction,
    ): void | Response<any, Record<string, any>> => {
        if (req.isUnauthenticated() || !req?.session?.passport?.user?.userinfo || isAuthenticatedSessionExpired(req)) {
            this.logger.log('unauthenticated')
            return _res.status(401).send({ message: 'Unauthorized' })
        }
        next()
    }

    /* istanbul ignore next */
    public makeAuthorization = (passport: any) => `Bearer ${passport.user.tokenset.accessToken}`

    /* istanbul ignore next */
    public setHeaders = async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
        const reqSession = req.session as MySessionData

        if (reqSession?.passport?.user) {
            if (this.isRouteCredentialNeeded(req.path, this.options)) {
                await this.setCredentialToken(req)
            } else {
                req.headers['user-roles'] = reqSession.passport.user.userinfo.roles.join()
                req.headers.Authorization = this.makeAuthorization(reqSession.passport)
            }
        } else if (this.isRouteCredentialNeeded(req.path, this.options)) {
            await this.setCredentialToken(req)
        }
        next()
    }

    /* istanbul ignore next */
    public isRouteCredentialNeeded = (url: string, options: AuthOptions): boolean | undefined => {
        return options.routeCredential && options.routeCredential.routes && options.routeCredential.routes.includes(url)
    }

    /* istanbul ignore next */
    public setCredentialToken = async (req: Request) => {
        let routeCredentialToken
        const cachedToken = req.app.get('routeCredentialToken')
        if (cachedToken && cachedToken.access_token && !this.isTokenExpired(cachedToken.access_token)) {
            routeCredentialToken = cachedToken
        } else {
            routeCredentialToken = await this.generateToken()
            req.app.set('routeCredentialToken', routeCredentialToken)
        }
        if (routeCredentialToken && routeCredentialToken.access_token) {
            req.headers.Authorization = `Bearer ${routeCredentialToken.access_token}`
        }
    }

    /* istanbul ignore next */
    public generateToken = async (): Promise<any | undefined> => {
        const url = this.getUrlFromOptions(this.options)
        try {
            const axiosConfig = {
                headers: { 'content-type': 'application/x-www-form-urlencoded' },
            }

            const body = this.getRequestBody(this.options)
            const response = await http.post(url, body, axiosConfig)
            return response.data
        } catch (error) {
            this.logger.error('error generating authentication token => ', error)
        }
    }

    private async establishSignIn(req: SessionExpiryRequest, user: Express.User): Promise<void> {
        const previousSession = req.session
        const previousUser = req.user
        const store = req.sessionStore as Request['sessionStore'] & { generate(request: Request): void }
        const deadline = calculateSignInDeadline(req)
        // Keep the previous session available until Passport has saved the replacement.
        store.generate(req)

        try {
            if (deadline !== undefined) {
                // Passport regenerates this temporary session before calling the application's serializer.
                const regenerate = req.session.regenerate.bind(req.session)
                req.session.regenerate = done => regenerate(error => {
                    if (!error) {
                        req.session.authenticatedSessionExpiresAt = deadline
                    }
                    done(error)
                })
            }
            await new Promise<void>((resolve, reject) => req.logIn(user, error => error ? reject(error) : resolve()))
            if (deadline !== undefined && Date.now() >= deadline) {
                throw new Error('Authenticated session expired during sign-in')
            }
            await new Promise<void>((resolve, reject) => store.destroy(previousSession.id, error => error ? reject(error) : resolve()))
        } catch (error) {
            const failedSessionId = req.sessionID
            req.session = previousSession
            req.sessionID = previousSession.id
            req.user = previousUser
            await new Promise<void>(resolve => store.destroy(failedSessionId, () => resolve()))
            throw error
        }
    }

    private reportAccessDenied(req: Request, res: Response, next: NextFunction, user: any, roles: string[]): void {
        const allowRolesRegex = this.options.allowRolesRegex
        this.logger.info(JSON.stringify(user.userInfo))
        this.logger.error(`User has no application access, as they do not have a role that matches ${allowRolesRegex}.`)
        this.emit(AUTH.EVENT.AUTHENTICATE_ACCESS_DENIED, req, res, next, { allowRolesRegex, roles, userinfo: user.userinfo })
    }

    /* istanbul ignore next */
    public verifyLogin = (req: SessionExpiryRequest, user: any, next: NextFunction, res: Response): void => {
        const roles = user.userinfo.roles
        const allowRolesRegex = this.options.allowRolesRegex
        const accessDenied = allowRolesRegex && !arrayPatternMatch(roles, allowRolesRegex)
        const pendingSignIn = req.session?.pendingSignIn
        if (pendingSignIn && accessDenied) {
            this.reportAccessDenied(req, res, next, user, roles)
            res.redirect(AUTH.ROUTE.ACCESS_DENIED)
            return
        }

        const onLogin = (error?: unknown) => {
            if (error) {
                this.logger.error('verifyLogin error', error)
                return next(error)
            }
            if (accessDenied) {
                this.reportAccessDenied(req, res, next, user, roles)
                return this.accessDenied(req, res, next)
            }
            if (!this.listenerCount(AUTH.EVENT.AUTHENTICATE_SUCCESS)) {
                this.logger.log(
                    `redirecting, no listener count: ${AUTH.EVENT.AUTHENTICATE_SUCCESS}, user: ${user.email}`,
                )
                res.redirect(AUTH.ROUTE.DEFAULT_REDIRECT)
            } else {
                req.isRefresh = false
                this.emit(AUTH.EVENT.AUTHENTICATE_SUCCESS, req, res, next)
            }
        }

        if (pendingSignIn || req.getAuthenticatedSessionExpiry) {
            void this.establishSignIn(req, user).then(() => onLogin()).catch(onLogin)
            return
        }
        req.logIn(user, onLogin)
    }

    /* istanbul ignore next */
    public initializePassport = (): void => {
        this.router.use(passport.initialize())
    }

    /* istanbul ignore next */
    public initializeSession = (): void => {
        this.router.use(passport.session())
    }

    /* istanbul ignore next */
    public initializeKeepAlive = (): void => {
        this.router.use(this.keepAliveHandler, enforceAuthenticatedSessionExpiry)
    }

    /* istanbul ignore next */
    public initializeTrustProxy = (): void => {
        this.router.use((req, _res, next) => {
            if (req.app.get('trust proxy') !== true) {
                req.app.set('trust proxy', true)
                this.logger.log('trust proxy enabled')
            }
            next()
        })
    }

    /**
     * helper method to store csrf token into session
     */
    /* istanbul ignore next */
    public initialiseCSRF = (): void => {
        if (this.options.useCSRF) {
            this.logger.log('initialising CSRF middleware')

            const csrfProtection = csrf({
                value: this.getCSRFValue,
            })
            // cookie options added via EXUI-986, fortify issues
            const cookieOptions: CookieOptions = {
                sameSite: 'strict',
                secure: true,
            }
            /* istanbul ignore next */
            this.router.use(
                async (req: SessionExpiryRequest, _res, next) => {
                    if (req.session?.[anonymousAfterExpiry] && !req.session.csrfSecret) {
                        await req.sessionStore.prepareAnonymousCsrf?.(req.sessionID, req.session)
                    }
                    next()
                },
                csrfProtection,
                (error: { code?: string }, req: SessionExpiryRequest, res: Response, next: NextFunction) => {
                    if (error.code === 'EBADCSRFTOKEN' && req.hadExpiredAuthenticatedSession && req.isUnauthenticated()) {
                        return this.authenticate(req, res, next)
                    }
                    next(error)
                },
                (req, res, next) => {
                    res.cookie('XSRF-TOKEN', req.csrfToken(), cookieOptions)
                    next()
                },
            )
        }
    }

    /**
     * retrieve the csrf token value, lastly from sent cookies
     * @param req
     * @return string
     */
    /* istanbul ignore next */
    public getCSRFValue = (req: Request): string => {
        return (
            (req.body && req.body._csrf) ||
            (req.query && req.query._csrf) ||
            req.headers['csrf-token'] ||
            req.headers['xsrf-token'] ||
            req.headers['x-csrf-token'] ||
            req.headers['x-xsrf-token'] ||
            req.cookies?.['XSRF-TOKEN']
        )
    }

    /* istanbul ignore next */
    public addHeaders = (): void => {
        this.router.use(this.setHeaders)
    }

    /* istanbul ignore next */
    public serializeUser = (): void => {
        passport.serializeUser((req: SessionExpiryRequest, user, done) => {
            try {
                // Direct req.logIn callers can also use the library serializer.
                const deadline = req?.session?.authenticatedSessionExpiresAt ?? calculateSignInDeadline(req)
                if (deadline !== undefined) {
                    req.session.authenticatedSessionExpiresAt = deadline
                }
            } catch (error) {
                return done(error)
            }
            this.logger.log(`${this.strategyName} serializeUser`)
            this.emitIfListenersExist(AUTH.EVENT.SERIALIZE_USER, user, done)
        })
    }

    /* istanbul ignore next */
    public deserializeUser = (): void => {
        passport.deserializeUser((id, done) => {
            this.emitIfListenersExist(AUTH.EVENT.DESERIALIZE_USER, id, done)
        })
    }

    /* istanbul ignore next */
    public jwTokenExpired = (jwtData: any): boolean => {
        const expires = new Date(jwtData.exp * 1000).getTime()
        const now = new Date().getTime()
        return expires < now
    }

    /**
     * Get session URL
     * @return {string}
     */
    /* istanbul ignore next */
    public urlFromToken = (url: string | undefined, token: any): string => {
        return `${url}/session/${token}`
    }

    /**
     * Get authorization from ClientID and secret
     * @return {string}
     */
    /* istanbul ignore next */
    public getAuthorization = (clientID: string, clientSecret: string, encoding: BufferEncoding = 'base64'): string => {
        return `Basic ${Buffer.from(`${clientID}:${clientSecret}`).toString(encoding)}`
    }

    /**
     * Get all the events that this strategy emits
     * @return {string[]} - ['auth.authenticate.success']
     */
    /* istanbul ignore next */
    public getEvents = (): string[] => {
        return Object.values<string>(AUTH.EVENT)
    }

    /**
     * emit Events if any subscriptions available
     */
    /* istanbul ignore next */
    public emitIfListenersExist = (
        eventName: string,
        eventObject: unknown,
        done: (err: any, id?: any) => void,
    ): void => {
        if (!this.listenerCount(eventName)) {
            done(null, eventObject)
        } else {
            this.emit(eventName, eventObject, done)
        }
    }

    /* istanbul ignore next */
    public getRequestBody = (options: AuthOptions): string => {
        if (options.routeCredential) {
            const userName = options.routeCredential.userName
            const userPassword = encodeURIComponent(options.routeCredential.password)
            const scope = options.routeCredential?.scope
            const clientSecret = options.clientSecret
            const idamClient = options.clientID
            return `grant_type=password&password=${userPassword}&username=${userName}&scope=${scope}&client_id=${idamClient}&client_secret=${clientSecret}`
        }
        const msg = 'options.routeCredential missing values'
        throw new Error(msg)
    }

    /* istanbul ignore next */
    public getUrlFromOptions = (options: AuthOptions): string => {
        if (options.routeCredential) {
            return `${options.logoutURL}/o/token`
        }
        const msg = 'missing routeCredential in options'
        this.logger.error('msg')
        throw new Error(msg)
    }
}
