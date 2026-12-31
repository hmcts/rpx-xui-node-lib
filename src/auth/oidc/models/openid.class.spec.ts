 

import { oidc, OpenID } from './openid.class'
import passport from 'passport'
import express, { NextFunction, Request, response, Response, Router } from 'express'
import { AUTH } from '../../auth.constants'
import { Client, Issuer, Strategy, TokenSet, UserinfoResponse } from 'openid-client'
import { createMock } from '@golevelup/ts-jest';
import { OpenIDMetadata } from './OpenIDMetadata.interface'
import { VERIFY_ERROR_MESSAGE_NO_ACCESS_ROLES } from '../../messaging.constants'
import { http, XuiLogger } from '../../../common'
import { AuthOptions } from '../../models'
import { MySessionData } from '../../models/sessionData.interface'
import { createMockPassportRequest } from '../../../common/models/test/passportRequest.mock'
import { logoutTokensInitialized, logoutTokensRefreshed, type SessionExpiryRequest } from '../../../session/models/sessionMetadata.interface'

const mockRequestRequired = {
    authorizationURL: '',
    tokenURL: '',
    clientID: '',
    clientSecret: '',
    callbackURL: '',
}

const options = {
    authorizationURL: 'http://localhost/someAuthorizationURL',
    tokenURL: 'http://localhost/1234',
    clientID: 'clientID12',
    clientSecret: 'secret123',
    discoveryEndpoint: 'http://localhost/someEndpoint',
    issuerURL: 'http://localhost/issuer_url',
    logoutURL: 'http://localhost/testUrl',
    callbackURL: 'http://localhost/callback',
    responseTypes: ['none'],
    scope: 'some scope',
    sessionKey: 'key',
    tokenEndpointAuthMethod: 'client_secret_basic',
    useRoutes: true,
    routeCredential: {
        userName: 'username@email.com',
        password: 'password123',
        routes: ['route1'],
        scope: 'scope1 scope2',
    },
}

test('OIDC Auth', () => {
    expect(oidc).toBeDefined()
})

test('OIDC configure strategy', () => {
    const spy = jest.spyOn(passport, 'use')
    const strategy = {} as Strategy<any, any>
    oidc.useStrategy('name', strategy)
    expect(spy).toHaveBeenCalledWith('name', strategy)
})

test('OIDC configure serializeUser', () => {
    const spy = jest.spyOn(passport, 'serializeUser')
    oidc.serializeUser()
    expect(spy).toHaveBeenCalled()
})

test('OIDC configure deserializeUser', () => {
    const spy = jest.spyOn(passport, 'deserializeUser')
    oidc.deserializeUser()
    expect(spy).toHaveBeenCalled()
})

test('OIDC loginHandler', async () => {
    const spy = jest.spyOn(passport, 'authenticate')
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    const mockResponse = {} as Response
    const next = jest.fn()

    await oidc.loginHandler(mockRequest, mockResponse, next)
    expect(spy).toHaveBeenCalled()
})

test('OIDC loginHandler with session', async () => {
    const mockRouter = createMock<Router>()
    options.sessionKey = 'test'
    const logger = {
        log: jest.fn(),
        error: jest.fn(),
        info: jest.fn(),
    } as unknown as XuiLogger
    const openId = new OpenID(mockRouter, logger)
    jest.spyOn(openId, 'validateOptions')
    jest.spyOn(openId, 'serializeUser')
    jest.spyOn(openId, 'deserializeUser')
    jest.spyOn(openId, 'initializePassport')
    jest.spyOn(openId, 'initializeSession')
    jest.spyOn(openId, 'initialiseStrategy').mockResolvedValue()
    jest.spyOn(openId, 'initialiseCSRF')
    options.useRoutes = true
    openId.configure(options)

    const spy = jest.spyOn(passport, 'authenticate')
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
        session: {
            save: (callback: any): void => callback(),
        },
    } as unknown as Request
    const mockResponse = {} as Response
    const next = jest.fn()

    await openId.loginHandler(mockRequest, mockResponse, next)
    expect(spy).toHaveBeenCalled()
})

test('OIDC loginHandler saves pending reauthentication on custom routes', async () => {
    const openId = new OpenID(createMock<Router>(), createMock<XuiLogger>())
    jest.spyOn(openId, 'initialiseStrategy').mockResolvedValue()
    const sessionKey = 'custom-oidc'
    openId.configure({ ...options, sessionKey, useRoutes: false })
    jest.spyOn(passport, 'authenticate').mockReturnValue(jest.fn())
    const deadline = Date.now() + 1000
    const user = { userinfo: { uid: 'caseworker' } }
    const save = jest.fn((callback: () => void) => {
        expect(request.session.pendingSignIn).toEqual({ key: sessionKey, expiresAt: expect.any(Number) })
        expect(request.session.pendingSignIn!.expiresAt).toBeGreaterThan(deadline)
        expect(request.session.passport.user).toBe(user)
        callback()
    })
    const request = {
        getAuthenticatedSessionExpiry: () => deadline,
        session: { authenticatedSessionExpiresAt: deadline, passport: { user }, save },
    } as unknown as SessionExpiryRequest

    await openId.loginHandler(request, {} as Response, jest.fn())

    expect(save).toHaveBeenCalledTimes(1)
})

test('OIDC loginHandler passes single-string login_hint with generated state', async () => {
    const mockRouter = createMock<Router>()
    const logger = {
        log: jest.fn(),
        error: jest.fn(),
        info: jest.fn(),
        warn: jest.fn(),
    } as unknown as XuiLogger
    const openId = new OpenID(mockRouter, logger)
    ;(openId as any).options = { sessionKey: 'test' }
    const spy = jest.spyOn(passport, 'authenticate').mockImplementation(() => jest.fn())
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
        query: { login_hint: 'ejudiciary-aad' },
        session: {
            callbackURL: 'http://localhost/callback',
            save: (callback: any): void => callback(),
        },
    } as unknown as Request
    const mockResponse = {} as Response
    const next = jest.fn()

    await openId.loginHandler(mockRequest, mockResponse, next)

    expect(spy).toHaveBeenCalledWith(
        openId.strategyName,
        expect.objectContaining({
            redirect_uri: 'http://localhost/callback',
            login_hint: 'ejudiciary-aad',
            state: expect.any(String),
            nonce: expect.any(String),
        }),
        expect.any(Function),
    )
    expect((mockRequest.session as any).test.state).toEqual(expect.any(String))
})

test('OIDC loginHandler ignores non-string login_hint values', async () => {
    const mockRouter = createMock<Router>()
    const logger = {
        log: jest.fn(),
        error: jest.fn(),
        info: jest.fn(),
        warn: jest.fn(),
    } as unknown as XuiLogger
    const openId = new OpenID(mockRouter, logger)
    ;(openId as any).options = { sessionKey: 'test' }
    const spy = jest.spyOn(passport, 'authenticate').mockImplementation(() => jest.fn())
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
        query: { login_hint: ['ejudiciary-aad'] },
        session: {
            callbackURL: 'http://localhost/callback',
            save: (callback: any): void => callback(),
        },
    } as unknown as Request
    const mockResponse = {} as Response
    const next = jest.fn()

    await openId.loginHandler(mockRequest, mockResponse, next)

    const authenticateOptions = spy.mock.calls[spy.mock.calls.length - 1][1] as Record<string, unknown>
    expect(authenticateOptions).not.toHaveProperty('login_hint')
})

test('OIDC jwTokenExpired', () => {
    const now = Date.UTC(2026, 0, 1)
    jest.useFakeTimers({ now })
    try {
        const nowSeconds = now / 1000
        expect(oidc.jwTokenExpired({ exp: nowSeconds - 1 })).toBe(true)
        expect(oidc.jwTokenExpired({ exp: nowSeconds })).toBe(false)
    } finally {
        jest.useRealTimers()
    }
})

test('OIDC configure initializePassport', () => {
    const spy = jest.spyOn(passport, 'initialize')
    oidc.initializePassport()
    expect(spy).toHaveBeenCalled()
})

test('OIDC configure initializeSession', () => {
    const spy = jest.spyOn(passport, 'session')
    oidc.initializeSession()
    expect(spy).toHaveBeenCalled()
})

test('OIDC OptionsMapper', () => {
    const options = {
        authorizationURL: '',
        tokenURL: '',
        clientID: 'clientId',
        clientSecret: 'Clientsecret',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'logouturl',
        callbackURL: 'http://localhost/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
    }
    const openIdOptions = oidc.getOpenIDOptions(options, { issuer: options.issuerURL })

    expect(openIdOptions.client_id).toEqual(options.clientID)
    expect(openIdOptions.client_secret).toEqual(options.clientSecret)
    expect(openIdOptions.discovery_endpoint).toEqual(options.discoveryEndpoint)
    expect(openIdOptions.issuer_url).toEqual(options.issuerURL)
    expect(openIdOptions.logout_url).toEqual(options.logoutURL)
    expect(openIdOptions.response_types).toEqual(options.responseTypes)
    expect(openIdOptions.scope).toEqual(options.scope)
    expect(openIdOptions.sessionKey).toEqual(options.sessionKey)
    expect(openIdOptions.token_endpoint_auth_method).toEqual(options.tokenEndpointAuthMethod)
    expect(openIdOptions.useRoutes).toEqual(options.useRoutes)
})

test('test validateOptions', () => {
    const options = {
        authorizationURL: '',
        tokenURL: '454',
        clientID: 'clientId',
        clientSecret: 'Clientsecret',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'logouturl',
        callbackURL: 'redirect_uri',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
    }
    expect(() => {
        oidc.validateOptions(options)
    }).toThrow('authorizationURL')

    //positive case
    options.authorizationURL = 'something'
    const isValid = oidc.validateOptions(options)
    expect(isValid).toBeTruthy()
})

test('OIDC verifyLogin error Path', () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    mockRequest.logIn = (user: any, optionsOrDone: any, maybeDone?: (err: any) => void) => {
        if (typeof optionsOrDone === 'function') {
            optionsOrDone({})
        } else if (maybeDone) {
            maybeDone({})
        }
    }
    const mockResponse = {} as Response
    const next = jest.fn()
    const user = {
        userinfo: {
            roles: ['test', 'admin'],
        },
    }

    oidc.verifyLogin(mockRequest, user, next, mockResponse)
    expect(next).toHaveBeenCalledWith({})
})

test('OIDC verifyLogin happy Path with no subscription', () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    mockRequest.csrfToken = jest.fn()
    mockRequest.logIn = (user: any, optionsOrDone: any, maybeDone?: (err: any) => void) => {
        if (typeof optionsOrDone === 'function') {
            optionsOrDone()
        } else if (maybeDone) {
            maybeDone({})
        }
    }
    const mockResponse = {} as Response
    const mockRedirect = jest.fn()
    mockResponse.cookie = jest.fn()
    mockResponse.redirect = mockRedirect
    const next = jest.fn()
    const user = {
        userinfo: {
            roles: ['test', 'admin'],
        },
    }
    oidc.verifyLogin(mockRequest, user, next, mockResponse)
    expect(next).not.toHaveBeenCalledWith({})
    expect(mockRedirect).toHaveBeenCalledWith(AUTH.ROUTE.DEFAULT_REDIRECT)
})

test('OIDC verifyLogin happy Path with subscription', () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    mockRequest.csrfToken = jest.fn()
    mockRequest.logIn = (user: any, optionsOrDone: any, maybeDone?: (err: any) => void) => {
        if (typeof optionsOrDone === 'function') {
            optionsOrDone()
        } else if (maybeDone) {
            maybeDone({})
        }
    }
    const mockResponse = {} as Response
    mockResponse.cookie = jest.fn()
    mockResponse.redirect = jest.fn()
    const next = jest.fn()
    const user = {
        userinfo: {
            roles: ['test', 'admin'],
        },
    }

    oidc.addListener(AUTH.EVENT.AUTHENTICATE_SUCCESS, (req) => {
        expect(req.isRefresh).toBeFalsy()
    })
    oidc.verifyLogin(mockRequest, user, next, mockResponse)
    expect(next).not.toHaveBeenCalledWith({})
    oidc.removeAllListeners()
})

test('OIDC verifyLogin clears session and redirects to access denied when roles do not match', async () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
        session: {
            destroy: jest.fn((callback) => callback()),
        },
    } as unknown as Request
    mockRequest.logIn = (user: any, optionsOrDone: any, maybeDone?: (err?: any) => void) => {
        if (typeof optionsOrDone === 'function') {
            optionsOrDone()
        } else if (maybeDone) {
            maybeDone()
        }
    }
    ;(mockRequest as any).logout = jest.fn((_options, callback) => callback())
    const mockResponse = {} as Response
    mockResponse.redirect = jest.fn()
    const next = jest.fn()
    const logoutSpy = jest.spyOn(oidc, 'logout')
    const accessDeniedEventSpy = jest.fn()
    const user = {
        userinfo: {
            roles: ['citizen'],
        },
    }
    ;(oidc as any).options.allowRolesRegex = 'caseworker'
    oidc.on(AUTH.EVENT.AUTHENTICATE_ACCESS_DENIED, accessDeniedEventSpy)

    oidc.verifyLogin(mockRequest, user, next, mockResponse)
    await new Promise<void>((resolve) => setImmediate(resolve))

    expect(accessDeniedEventSpy).toHaveBeenCalledWith(mockRequest, mockResponse, next, {
        allowRolesRegex: 'caseworker',
        roles: ['citizen'],
        userinfo: user.userinfo,
    })
    expect((mockRequest as any).logout).toHaveBeenCalledWith({ keepSessionInfo: false }, expect.any(Function))
    expect(mockRequest.session?.destroy).toHaveBeenCalled()
    expect(mockResponse.redirect).toHaveBeenCalledWith(AUTH.ROUTE.ACCESS_DENIED)
    expect(logoutSpy).not.toHaveBeenCalled()
    oidc.removeListener(AUTH.EVENT.AUTHENTICATE_ACCESS_DENIED, accessDeniedEventSpy)
    ;(oidc as any).options.allowRolesRegex = '.'
})

test('OIDC discoverIssuer', async () => {
    const spy = jest.spyOn(Issuer, 'discover').mockImplementation(() => Promise.resolve({} as Issuer<Client>))
    await oidc.discoverIssuer()
    expect(spy).toHaveBeenCalled()
})

test('OIDC discover', async () => {
    const issuer = {}
    const spy = jest.spyOn(oidc, 'discoverIssuer').mockImplementation(() => Promise.resolve({ metadata: issuer }))

    await oidc.discover()
    expect(spy).toHaveBeenCalled()
})

test('OIDC authenticate when authenticated but session and client not initialised', () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    // @ts-expect-error it's a mock
    mockRequest.isUnauthenticated = () => false
    const statusFn = (n: number) => {
        mockResponse.statusCode = n
        return mockResponse
    }
    const mockResponse = { status: statusFn } as Response
    mockResponse.send = jest.fn((_a: string) => {
        return mockResponse
    })
    const mockRedirect = jest.fn()
    mockResponse.redirect = mockRedirect

    const next = jest.fn()
    oidc.authenticate(mockRequest, mockResponse, next)
    expect(mockResponse.send).toHaveBeenCalled()
})

xtest('OIDC authenticate when authenticated but session and client initialised', async () => {
    const mockRequest = createMockPassportRequest('user')
    const mockResponse = {} as Response
    const mockRedirect = jest.fn()
    mockResponse.redirect = mockRedirect

    const session = createMock<MySessionData>()
    session.passport = {
        user: {
            tokenset: {
                accessToken: 'token-access',
            },
            userinfo: {
                roles: ['role1', 'role2'],
            },
        },
    }
    mockRequest.session = session
    mockRequest.headers = {}
    const statusFn = (n: number) => {
        mockResponse.statusCode = n
        return mockResponse
    }
    mockResponse.status = statusFn
    mockResponse.send = jest.fn((_a: string) => {
        return mockResponse
    })
    const mockClient = createMock<Client>()
    const spyOnClient = jest.spyOn(oidc, 'getClient').mockReturnValue(mockClient)
    const spyOnisTokenExpired = jest.spyOn(oidc, 'isTokenExpired').mockReturnValue(false)
    const spyOnAuthorization = jest.spyOn(oidc, 'makeAuthorization').mockReturnValue('Auth')
    const next = jest.fn()
    await oidc.authenticate(mockRequest, mockResponse, next)
    // expect(mockRedirect).toHaveBeenCalledWith(AUTH.ROUTE.LOGIN)
    expect(spyOnClient).toHaveBeenCalled()
    expect(spyOnisTokenExpired).toHaveBeenCalled()
    expect(spyOnAuthorization).toHaveBeenCalled()
    expect(mockRequest.headers.Authorization).toEqual('Auth')
    expect(next).toHaveBeenCalled()
})

xtest('OIDC initialiseStrategy', async () => {
    const spyGetOptions = jest.spyOn(oidc, 'getOpenIDOptions')
    const spyGetNewStrategy = jest
        .spyOn(oidc, 'createNewStrategy')
        .mockImplementation(() => Promise.resolve({} as Strategy<any, any>))
    const spyUseStrategy = jest.spyOn(oidc, 'useStrategy')

    const options = {
        authorizationURL: '',
        tokenURL: '',
        clientID: 'clientId',
        clientSecret: 'Clientsecret',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'logouturl',
        callbackURL: 'redirect_uri',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
    }

    await oidc.initialiseStrategy(options)
    expect(spyGetOptions).toHaveBeenCalled()
    expect(spyGetNewStrategy).toHaveBeenCalled()
    expect(spyUseStrategy).toHaveBeenCalled()
})

xtest('test createNewStrategy', async () => {
    const options = {
        authorizationURL: 'http://oauth/authorize',
        tokenURL: '',
        clientID: 'clientId',
        clientSecret: 'Clientsecret',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'logouturl',
        callbackURL: 'http://oauth/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
    }
    const spyDiscover = jest.spyOn(oidc, 'discover').mockImplementation(() => Promise.resolve({} as Issuer<any>))
    const spyGetClient = jest.spyOn(oidc, 'getClientFromIssuer').mockReturnValue({} as Client)
    const spyOnStrategy = jest.spyOn(oidc, 'getNewStrategy').mockReturnValue({} as Strategy<any, Client>)
    await oidc.createNewStrategy(options)

    expect(spyDiscover).toHaveBeenCalled()
    expect(spyGetClient).toHaveBeenCalled()
    expect(spyOnStrategy).toHaveBeenCalled()
})

xtest('verify() Should return a no access roles messages if the User has no roles.', async () => {
    const tokenSet = createMock<TokenSet>()
    const userinfo = createMock<UserinfoResponse>()

    const doneFunction = jest.fn((_err, _user, _message) => {})

    oidc.verify(tokenSet, userinfo, doneFunction)

    expect(doneFunction).toHaveBeenCalledWith(null, false, { message: VERIFY_ERROR_MESSAGE_NO_ACCESS_ROLES })
})

xtest('verify() Should return the user token set if a User has roles.', async () => {
    const tokenSet = createMock<TokenSet>()
    const userinfo = createMock<UserinfoResponse>()

    userinfo.roles = ['pui-case-manager']
    tokenSet.access_token = 'access_token'
    tokenSet.refresh_token = 'refresh_token'
    tokenSet.id_token = 'id_token'

    const userTokenSet = {
        accessToken: tokenSet.access_token,
        refreshToken: tokenSet.refresh_token,
        idToken: tokenSet.id_token,
    }

    const doneFunction = jest.fn((_err, _user, _message) => {})

    oidc.verify(tokenSet, userinfo, doneFunction)

    expect(doneFunction).toHaveBeenCalledWith(null, { tokenset: userTokenSet, userinfo })
})

xtest('Should return an object from getClientFromIssuer()', async () => {
    const issuer = createMock<Issuer<Client>>()
    const options = createMock<OpenIDMetadata>()

    expect(oidc.getClientFromIssuer(issuer, options)).toBeDefined()
})

xtest('makeAuthorization() Should make an authorisation string', async () => {
    const passport = {
        user: {
            tokenset: {
                accessToken: 'accessToken',
            },
        },
    }

    const expectedAuthorisation = `Bearer ${passport.user.tokenset.accessToken}`

    expect(oidc.makeAuthorization(passport)).toEqual(expectedAuthorisation)
})

xtest('strategy logout', async () => {
    const session = createMock<MySessionData>()
    const mockRequest = createMock<Request>()
    const mockNextFunction = createMock<NextFunction>()
    session.passport = {
        user: {
            tokenset: {
                accessToken: 'access t',
                refreshToken: 'refresh34',
            },
            userinfo: {
                roles: ['role1'],
            },
        },
    }
    mockRequest.session = session
    const mockResponse = {
        status: () => ({
            redirect: jest.fn(),
        }),
    } as unknown as Response
    mockResponse.redirect = jest.fn()
    const spyhttp = jest.spyOn(http, 'delete').mockImplementation(() => Promise.resolve({} as any))
    const spySessionDestroy = jest.spyOn(oidc, 'destroySession').mockImplementation(() => Promise.resolve({} as any))
    await oidc.logout(mockRequest, mockResponse, mockNextFunction)
    expect(spyhttp).toHaveBeenCalled()
    expect(spySessionDestroy).toHaveBeenCalled()
})

xtest('urlFromToken ', () => {
    const url = oidc.urlFromToken('http://localhost', 'token1')
    expect(url).toEqual('http://localhost/session/token1')
})

xtest('getAuthorization', () => {
    let auth = oidc.getAuthorization('clientID', 'secret', 'base64')
    let buffer = Buffer.from('clientID:secret').toString('base64')
    expect(auth).toEqual(`Basic ${buffer}`)

    auth = oidc.getAuthorization('clientID', 'secret')
    buffer = Buffer.from('clientID:secret').toString('base64')
    expect(auth).toEqual(`Basic ${buffer}`)
})

xtest('getEvents ', () => {
    const events = oidc.getEvents()
    expect(events).toEqual([
        'auth.authenticate.success',
        'auth.serializeUser',
        'auth.deserializeUser',
        'auth.authenticate.failure',
    ])
})

xtest('emitIfListenersExist with no listeners', () => {
    const done = jest.fn()
    jest.spyOn(oidc, 'listenerCount').mockReturnValue(0)
    oidc.emitIfListenersExist('eventName', 'id', done)
    expect(done).toHaveBeenCalledWith(null, 'id')
})

xtest('emitIfListenersExist with listeners', () => {
    jest.spyOn(oidc, 'listenerCount').mockReturnValue(1)
    const spyEmit = jest.spyOn(oidc, 'emit')
    const done = jest.fn()
    oidc.emitIfListenersExist('eventName', 'id', done)
    expect(spyEmit).toHaveBeenCalledWith('eventName', 'id', done)
})

xtest('configure with useRoutes', () => {
    const mockRouter = createMock<Router>()
    const logger = {
        log: jest.fn(),
        error: jest.fn(),
        info: jest.fn(),
    } as unknown as XuiLogger
    const openId = new OpenID(mockRouter, logger)
    const spyOnValidateOptions = jest.spyOn(openId, 'validateOptions')
    const spyOnSer = jest.spyOn(openId, 'serializeUser')
    const spyOnDeSer = jest.spyOn(openId, 'deserializeUser')
    const spyOnPass = jest.spyOn(openId, 'initializePassport')
    const spyOnSes = jest.spyOn(openId, 'initializeSession')
    jest.spyOn(openId, 'initialiseStrategy').mockResolvedValue()
    options.useRoutes = true
    openId.configure(options)
    expect(spyOnValidateOptions).toHaveBeenCalled()
    expect(spyOnSer).toHaveBeenCalled()
    expect(spyOnDeSer).toHaveBeenCalled()
    expect(spyOnPass).toHaveBeenCalled()
    expect(spyOnSes).toHaveBeenCalled()
    expect(mockRouter.get).toHaveBeenCalledTimes(5)
})

xtest('configure without useRoutes', () => {
    const mockRouter = createMock<Router>()
    const logger = {
        log: jest.fn(),
        error: jest.fn(),
        info: jest.fn(),
    } as unknown as XuiLogger
    const openId = new OpenID(mockRouter, logger)
    const spyOnValidateOptions = jest.spyOn(openId, 'validateOptions')
    const spyOnSer = jest.spyOn(openId, 'serializeUser')
    const spyOnDeSer = jest.spyOn(openId, 'deserializeUser')
    const spyOnPass = jest.spyOn(openId, 'initializePassport')
    const spyOnSes = jest.spyOn(openId, 'initializeSession')
    jest.spyOn(openId, 'initialiseStrategy').mockResolvedValue()

    options.useRoutes = false
    openId.configure(options)
    expect(spyOnValidateOptions).toHaveBeenCalled()
    expect(spyOnSer).toHaveBeenCalled()
    expect(spyOnDeSer).toHaveBeenCalled()
    expect(spyOnPass).toHaveBeenCalled()
    expect(spyOnSes).toHaveBeenCalled()
    expect(mockRouter.get).not.toHaveBeenCalled()
})

xtest('getClient', () => {
    const client = oidc.getClient()
    expect(client).toBeTruthy()
})

xtest('keepAliveHandler no session', async () => {
    const mockRequest = {
        ...mockRequestRequired,
        body: {},
    } as unknown as Request
    const mockResponse = {} as Response
    const next = jest.fn()
    await oidc.keepAliveHandler(mockRequest, mockResponse, next)
    expect(next).toHaveBeenCalled()
})

xtest('keepAliveHandler session but not authenticated', async () => {
    const mockResponse = {} as Response
    const next = jest.fn()
    const session = createMock<MySessionData>()
    session.passport = {
        user: {
            tokenset: {
                accessToken: 'token-access',
            },
            userinfo: {
                roles: ['role1', 'role2'],
            },
        },
    }
    const mockRequestProps = {
        ...mockRequestRequired,
        body: {},
        session: session
    }

    const mockRequest = createMockPassportRequest('user', mockRequestProps)
    const isAuth = jest.fn()
    isAuth.mockReturnValue(false)

    await oidc.keepAliveHandler(mockRequest, mockResponse, next)
    expect(next).toHaveBeenCalled()
})

xtest('keepAliveHandler session and isAuthenticated uses introspection for refresh', async () => {
    const mockResponse = {} as Response
    const next = jest.fn()
    const session = createMock<MySessionData>()
    session.passport = {
        user: {
            tokenset: {
                accessToken: 'token-access',
            },
            userinfo: {
                roles: ['role1', 'role2'],
            },
        },
    }
    const mockRequestProps = {
        ...mockRequestRequired,
        body: {},
        session: session
    }

    const mockRequest = createMockPassportRequest('user', mockRequestProps)
    const spyOnClient = jest.spyOn(oidc, 'getClient')
    const client = createMock<Client>()
    spyOnClient.mockReturnValue(client)

    const spyOnIntrospect = jest.fn().mockResolvedValue({ active: true, exp: Math.floor(Date.now() / 1000) - 30 })
    client.introspect = spyOnIntrospect

    const tokenSet = createMock<TokenSet>()
    const spyOnRefresh = jest.fn().mockReturnValue(tokenSet)
    client.refresh = spyOnRefresh
    const spyConvertTokenSet = jest.spyOn(oidc, 'convertTokenSet')
    const convertedTokenSet = createMock<TokenSet>()
    spyConvertTokenSet.mockReturnValue(convertedTokenSet)

    const spyListenerCount = jest.spyOn(oidc, 'listenerCount').mockReturnValue(1)

    const spyAuthSuccEmit = jest.spyOn(oidc, 'emit').mockReturnValue(false)

    await oidc.keepAliveHandler(mockRequest, mockResponse, next)
    expect(spyOnIntrospect).toHaveBeenCalledWith('token-access')
    expect(spyOnClient).toHaveBeenCalled()
    expect(spyOnRefresh).toHaveBeenCalled()
    expect(spyConvertTokenSet).toHaveBeenCalled()
    expect(mockRequest.session.passport.user.tokenset).toEqual(convertedTokenSet)
    expect(spyAuthSuccEmit).toHaveBeenCalledWith(AUTH.EVENT.AUTHENTICATE_SUCCESS, mockRequest, mockResponse, next)

    spyListenerCount.mockRestore()

    oidc.removeAllListeners()
})

describe('OIDC keep-alive at the session deadline', () => {
    const deadline = 10_000
    let strategy: OpenID
    let request: SessionExpiryRequest
    let now: jest.SpyInstance<number>
    let introspect: jest.Mock
    let refresh: jest.Mock
    let success: jest.Mock
    let next: jest.Mock

    beforeEach(() => {
        now = jest.spyOn(Date, 'now').mockReturnValue(deadline - 1)
        strategy = new OpenID(Router(), { log: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() })
        jest.spyOn(strategy, 'isTokenExpired').mockReturnValue(false)
        introspect = jest.fn().mockResolvedValue({ active: false })
        refresh = jest.fn().mockResolvedValue(new TokenSet({ access_token: 'renewed-access', refresh_token: 'renewed-refresh' }))
        const client = {
            issuer: { metadata: { introspection_endpoint: 'https://idam.test/introspect' } },
            introspect,
            refresh,
        } as unknown as Client
        jest.spyOn(strategy, 'getClient').mockReturnValue(client)
        const user = { tokenset: { accessToken: 'original-access', refreshToken: 'original-refresh', idToken: 'original-id' } }
        request = {
            getAuthenticatedSessionExpiry: () => deadline,
            isAuthenticated: () => true,
            session: { authenticatedSessionExpiresAt: deadline, passport: { user } },
            user,
        } as unknown as SessionExpiryRequest
        success = jest.fn()
        next = jest.fn()
        strategy.on(AUTH.EVENT.AUTHENTICATE_SUCCESS, success)
    })

    it.each([AUTH.ROUTE.LOGIN, AUTH.ROUTE.LOGOUT, AUTH.ROUTE.OAUTH_CALLBACK])('skips token checks on %s when session expiry is enabled', async (path) => {
        Object.assign(request, { path })

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(introspect).not.toHaveBeenCalled()
        expect(refresh).not.toHaveBeenCalled()
        expect(next).toHaveBeenCalledTimes(1)
    })

    it.each([AUTH.ROUTE.LOGIN, AUTH.ROUTE.LOGOUT, AUTH.ROUTE.OAUTH_CALLBACK])('refreshes on %s when session expiry is disabled', async (path) => {
        Object.assign(request, { path, getAuthenticatedSessionExpiry: undefined })
        const response = {} as Response

        await strategy.keepAliveHandler(request, response, next)

        expect(refresh).toHaveBeenCalledWith('original-refresh')
        expect(success).toHaveBeenCalledWith(request, response, next)
    })

    it('continues without refreshing an active access token', async () => {
        introspect.mockResolvedValueOnce({ active: true, exp: deadline / 1000 + 60 })

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(introspect).toHaveBeenCalledWith('original-access')
        expect(refresh).not.toHaveBeenCalled()
        expect(success).not.toHaveBeenCalled()
        expect(next).toHaveBeenCalledTimes(1)
    })

    it('skips refresh when introspection completes after the deadline', async () => {
        introspect.mockImplementationOnce(async () => {
            now.mockReturnValue(deadline)
            return { active: false }
        })

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(refresh).not.toHaveBeenCalled()
        expect(success).not.toHaveBeenCalled()
        expect(request.user).toBeUndefined()
        expect(request.session[logoutTokensRefreshed]).toBeUndefined()
        expect(next).toHaveBeenCalledTimes(1)
    })

    it('skips refresh without introspection when the session has expired before keep-alive', async () => {
        jest.spyOn(strategy, 'getClient').mockReturnValue({ issuer: { metadata: {} }, refresh } as unknown as Client)
        jest.spyOn(strategy, 'isTokenExpired').mockReturnValue(true)
        now.mockReturnValue(deadline)

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(refresh).not.toHaveBeenCalled()
        expect(success).not.toHaveBeenCalled()
        expect(request.user).toBeUndefined()
        expect(request.session.expiredSessionLogoutTokens?.refreshToken).toBe('original-refresh')
        expect(next).toHaveBeenCalledTimes(1)
    })

    it('marks the logout credentials retained from a session without a deadline for initialization', async () => {
        delete request.session.authenticatedSessionExpiresAt

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(refresh).not.toHaveBeenCalled()
        expect(request.session.authenticatedSessionExpiresAt).toBe(deadline - 1)
        expect(request.session[logoutTokensInitialized]).toBe(true)
        expect(request.session[logoutTokensRefreshed]).toBeUndefined()
    })

    it('keeps rotated tokens for sign-out and withholds refresh success after the deadline', async () => {
        refresh.mockImplementationOnce(async () => {
            now.mockReturnValue(deadline)
            return new TokenSet({ access_token: 'renewed-access', refresh_token: 'renewed-refresh' })
        })

        await strategy.keepAliveHandler(request, {} as Response, next)

        expect(success).not.toHaveBeenCalled()
        expect((request.session as MySessionData).passport).toBeUndefined()
        expect(request.user).toBeUndefined()
        expect(request.session.expiredSessionLogoutTokens).toEqual({
            accessToken: 'renewed-access',
            refreshToken: 'renewed-refresh',
            idToken: 'original-id',
        })
        expect(request.session[logoutTokensRefreshed]).toBe(true)
        expect(next).toHaveBeenCalledTimes(1)
    })

    it('publishes the refreshed credentials before the deadline', async () => {
        const response = {} as Response
        await strategy.keepAliveHandler(request, response, next)

        expect(success).toHaveBeenCalledWith(request, response, next)
        expect(next).not.toHaveBeenCalled()
        expect(request.isRefresh).toBe(true)
        expect(request.session[logoutTokensRefreshed]).toBe(true)
        expect((request.session as MySessionData).passport.user.tokenset).toMatchObject({
            accessToken: 'renewed-access',
            refreshToken: 'renewed-refresh',
            idToken: 'original-id',
        })
    })
})

xtest('getUrlFromOptions', () => {
    const mockRouter = createMock<Router>()
    const options = {
        authorizationURL: 'someAuthorizationURL',
        tokenURL: '1234',
        clientID: 'clientID12',
        clientSecret: 'secret123',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'http://testUrl',
        callbackURL: 'http://localhost/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
        routeCredential: {
            userName: 'username@email.com',
            password: 'password123',
            routes: ['route1'],
            scope: 'scope1 scope2',
        },
    }
    const logger = createMock<typeof console>()
    const openId = new OpenID(mockRouter, logger)
    const url = openId.getUrlFromOptions(options)
    expect(url).toEqual('http://testUrl/o/token')
})

xtest('getRequestBody', () => {
    const mockRouter = createMock<Router>()
    const options = {
        authorizationURL: 'someAuthorizationURL',
        tokenURL: '1234',
        clientID: 'clientID12',
        clientSecret: 'secret123',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'http://testUrl',
        callbackURL: 'http://localhost/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
        routeCredential: {
            userName: 'username@email.com',
            password: 'password123',
            routes: ['route1'],
            scope: 'scope1 scope2',
        },
    }
    const logger = createMock<typeof console>()
    const openId = new OpenID(mockRouter, logger)
    const reqBody = openId.getRequestBody(options)
    expect(reqBody).toEqual(
        'grant_type=password&password=password123&username=username@email.com&scope=scope1 scope2&client_id=clientID12&client_secret=secret123',
    )
})

xtest('getUrlFromOptions without routeCredential', () => {
    const mockRouter = createMock<Router>()
    const logger = createMock<typeof console>()
    const openId = new OpenID(mockRouter, logger)

    expect(() => openId.getUrlFromOptions({} as AuthOptions)).toThrow('missing routeCredential in options')
})

xtest('getRequestBody without routeCredential', () => {
    const mockRouter = createMock<Router>()
    const logger = createMock<typeof console>()
    const openId = new OpenID(mockRouter, logger)

    expect(() => openId.getRequestBody({} as AuthOptions)).toThrow('options.routeCredential missing values')
})

xtest('generateToken', async () => {
    const spyOnGetUrlFromOptions = jest.spyOn(oidc, 'getUrlFromOptions')
    const spyOnGetRequestBody = jest.spyOn(oidc, 'getRequestBody')
    spyOnGetUrlFromOptions.mockReturnValue('someUrl')
    spyOnGetRequestBody.mockReturnValue('somebody')
    const spyHttp = jest.spyOn(http, 'post').mockImplementation(async () => await Promise.resolve({} as any))
    oidc.generateToken()
    expect(spyOnGetUrlFromOptions).toHaveBeenCalled()
    const axiosConfig = {
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
    }
    expect(spyHttp).toHaveBeenCalledWith('someUrl', 'somebody', axiosConfig)
})

xtest('setHeaders should use currently signed in user when no routeCredentialToken', () => {
    const mockRouter = createMock<Router>()
    const logger = createMock<typeof console>()
    const openId = new OpenID(mockRouter, logger)
    const request = createMock<Request>()
    const next = jest.fn()
    const session = createMock<MySessionData>()
    session.passport = {
        user: {
            tokenset: {
                accessToken: 'token-access',
            },
            userinfo: {
                roles: ['role1', 'role2'],
            },
        },
    }
    request.session = session
    openId.setHeaders(request, response, next)

    expect(request.headers['user-roles']).toEqual('role1,role2')
    expect(request.headers.Authorization).toEqual('Bearer token-access')
})

xtest('setCredentialToken not cached', async () => {
    const request = createMock<Request>()
    const spyOnGenerateToken = jest.spyOn(oidc, 'generateToken')
    const spyOnIsTokenExpired = jest.spyOn(oidc, 'isTokenExpired')
    spyOnIsTokenExpired.mockReturnValue(true)
    spyOnGenerateToken.mockReturnValue(Promise.resolve({ access_token: 'access_token' }))
    await oidc.setCredentialToken(request)
    expect(request.headers.Authorization).toEqual('Bearer access_token')
})

xtest('setCredentialToken cached', async () => {
    const spyOnIsTokenExpired = jest.spyOn(oidc, 'isTokenExpired')
    spyOnIsTokenExpired.mockReturnValue(false)
    const app = express()
    app.set('routeCredentialToken', { access_token: 'access_token' })
    const request = createMockPassportRequest(null)
    request.app = app
    await oidc.setCredentialToken(request)
    expect(spyOnIsTokenExpired).toHaveBeenCalled()
    expect(request.headers.Authorization).toEqual('Bearer access_token')
})

xtest('isRouteCredentialNeeded true', () => {
    const options = {
        authorizationURL: 'someAuthorizationURL',
        tokenURL: '1234',
        clientID: 'clientID12',
        clientSecret: 'secret123',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'http://testUrl',
        callbackURL: 'http://localhost/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
        routeCredential: {
            userName: 'username@email.com',
            password: 'password123',
            routes: ['route1'],
            scope: 'scope1 scope2',
        },
    }
    const isRouteCredentialsNeeded = oidc.isRouteCredentialNeeded('route1', options)
    expect(isRouteCredentialsNeeded).toBeTruthy()
})

xtest('isRouteCredentialNeeded false', () => {
    const options = {
        authorizationURL: 'someAuthorizationURL',
        tokenURL: '1234',
        clientID: 'clientID12',
        clientSecret: 'secret123',
        discoveryEndpoint: 'someEndpoint',
        issuerURL: 'issuer_url',
        logoutURL: 'http://testUrl',
        callbackURL: 'http://localhost/callback',
        responseTypes: ['none'],
        scope: 'some scope',
        sessionKey: 'key',
        tokenEndpointAuthMethod: 'client_secret_basic',
        useRoutes: false,
        routeCredential: {
            userName: 'username@email.com',
            password: 'password123',
            routes: ['route2'],
            scope: 'scope1 scope2',
        },
    }
    const isRouteCredentialsNeeded = oidc.isRouteCredentialNeeded('route1', options)
    expect(isRouteCredentialsNeeded).toBeFalsy()
})
