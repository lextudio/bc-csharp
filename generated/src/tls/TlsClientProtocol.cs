namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;
using TlsStreamSigner = Org.BouncyCastle.Tls.Crypto.TlsStreamSigner;

public partial class TlsClientProtocol : TlsProtocol {
	protected TlsClient m_tlsClient = null;

	internal TlsClientContextImpl tlsClientContext = null;

	protected Hashtable<object, object> m_clientAgreements = null;

	private bool deferredClientHello = false;

	internal OfferedPsks.BindersConfig clientBinders = null;

	protected ClientHello m_clientHello = null;

	protected TlsKeyExchange m_keyExchange = null;

	protected TlsAuthentication m_authentication = null;

	protected CertificateStatus m_certificateStatus = null;

	protected CertificateRequest m_certificateRequest = null;

	/*
	 * Constructor for non-blocking mode.<br>
	 * <br>
	 * When data is received, use {@link #offerInput(byte[])} to provide the received ciphertext,
	 * then use {@link #readInput(byte[], int, int)} to read the corresponding cleartext.<br>
	 * <br>
	 * Similarly, when data needs to be sent, use {@link #writeApplicationData(byte[], int, int)} to
	 * provide the cleartext, then use {@link #readOutput(byte[], int, int)} to get the
	 * corresponding ciphertext.
	 */
	public TlsClientProtocol() {
	}

	/*
	 * Constructor for blocking mode.
	 * @param input The stream of data from the server
	 * @param output The stream of data to the server
	 */
	public TlsClientProtocol(System.IO.Stream input, System.IO.Stream output) : base(Org.BouncyCastle.Sharpen.InputStream.From(input), Org.BouncyCastle.Sharpen.OutputStream.From(output)) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
	}

	/*
	 * Initiates a TLS handshake in the role of client.<br>
	 * <br>
	 * In blocking mode, this will not return until the handshake is complete.
	 * In non-blocking mode, use {@link TlsPeer#notifyHandshakeComplete()} to
	 * receive a callback when the handshake is complete.
	 *
	 * @param tlsClient The {@link TlsClient} to use for the handshake.
	 * @throws IOException If in blocking mode and handshake was not successful.
	 */
	public virtual void Connect(TlsClient tlsClient) {
		if (tlsClient == null) {
			throw new System.ArgumentException("'tlsClient' cannot be null");
		}
		if (this.m_tlsClient != null) {
			throw new System.InvalidOperationException("'connect' can only be called once");
		}
		this.m_tlsClient = tlsClient;
		this.tlsClientContext = new TlsClientContextImpl(tlsClient.Crypto);
		tlsClient.Init(tlsClientContext);
		tlsClient.NotifyCloseHandle(this);
		BeginHandshake(false);
		if (m_blocking) {
			BlockForHandshake();
		}
	}

	//    public boolean renegotiate() throws IOException
	//    {
	//        boolean allowed = super.renegotiate();
	//        if (allowed)
	//        {
	//            beginHandshake(true);
	//        }
	//        return allowed;
	//    }
	protected override void BeginHandshake(bool renegotiation) {
		base.BeginHandshake(renegotiation);
		if (!m_blocking && ShouldDeferClientHello()) {
			// The ClientHello (including key share generation) is produced by processDeferredHandshake()
			this.deferredClientHello = true;
			return;
		}
		SendClientHello();
		this.connection_state = TlsProtocol.CS_CLIENT_HELLO;
	}

	protected override void CleanupHandshake() {
		base.CleanupHandshake();
		this.deferredClientHello = false;
		this.m_clientAgreements = null;
		this.clientBinders = null;
		this.m_clientHello = null;
		this.m_keyExchange = null;
		this.m_authentication = null;
		this.m_certificateStatus = null;
		this.m_certificateRequest = null;
	}

	protected override TlsContext Context {
		get {
			return tlsClientContext;
		}
	}

	internal override AbstractTlsContext GetContextAdmin() {
		return tlsClientContext;
	}

	protected override TlsPeer Peer {
		get {
			return m_tlsClient;
		}
	}

	/*
	 * Non-blocking mode only. Whether sending the initial ClientHello should be deferred from
	 * {@link #connect(TlsClient)} to {@link #processDeferredHandshake()}, so that its preparation (notably
	 * the key share generation) can run on a thread of the caller's choosing. The default is not to defer.
	 * See also {@link #shouldDeferHandshakeMessage(short)}.
	 */
	protected virtual bool ShouldDeferClientHello() {
		return false;
	}

	protected override bool IsDeferredHandshakePending() {
		return deferredClientHello || base.IsDeferredHandshakePending();
	}

	protected override void DispatchDeferredHandshake() {
		if (deferredClientHello) {
			this.deferredClientHello = false;
			SendClientHello();
			this.connection_state = TlsProtocol.CS_CLIENT_HELLO;
			return;
		}
		base.DispatchDeferredHandshake();
	}

	protected virtual void Handle13HandshakeMessage(short type, HandshakeMessageInput buf) {
		if (!IsTlsV13ConnectionState()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		switch (type) {
		case HandshakeType.certificate:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_ENCRYPTED_EXTENSIONS:
					{
						Skip13CertificateRequest();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
				case TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST:
					{
						Receive13ServerCertificate(buf);
						this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.certificate_request:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_END:
					{
						// TODO[tls13] Permit post-handshake authentication if we sent post_handshake_auth extension
						throw new TlsFatalAlert(AlertDescription.unexpected_message);
					}
				case TlsProtocol.CS_SERVER_ENCRYPTED_EXTENSIONS:
					{
						Receive13CertificateRequest(buf, false);
						this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.certificate_verify:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_CERTIFICATE:
					{
						Receive13ServerCertificateVerify(buf);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_VERIFY;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.encrypted_extensions:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO:
					{
						Receive13EncryptedExtensions(buf);
						this.connection_state = TlsProtocol.CS_SERVER_ENCRYPTED_EXTENSIONS;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.finished:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_ENCRYPTED_EXTENSIONS:
					{
						Skip13CertificateRequest();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
				case TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST:
					{
						Skip13ServerCertificate();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_CERTIFICATE_VERIFY;
				case TlsProtocol.CS_SERVER_CERTIFICATE_VERIFY:
					{
						Receive13ServerFinished(buf);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
						byte[] serverFinishedTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
						// See RFC 8446 D.4.
						recordStream.SetIgnoreChangeCipherSpec(false);
						/*
						 * TODO[tls13] After receiving the server's Finished message, if the server has accepted early
						 * data, an EndOfEarlyData message will be sent to indicate the key change. This message will
						 * be encrypted with the 0-RTT traffic keys.
						 */
						if (null != m_certificateRequest) {
							TlsCredentialedSigner clientCredentials = TlsUtilities.Establish13ClientCredentials(m_authentication, m_certificateRequest);
							Certificate clientCertificate = null;
							if (null != clientCredentials) {
								clientCertificate = clientCredentials.Certificate;
							}
							if (null == clientCertificate) {
								// In this calling context, certificate_request_context is length 0
								clientCertificate = Certificate.EmptyChainTls13;
							}
							Send13CertificateMessage(clientCertificate);
							this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE;
							if (null != clientCredentials) {
								DigitallySigned certificateVerify = TlsUtilities.Generate13CertificateVerify(tlsClientContext, clientCredentials, handshakeHash);
								Send13CertificateVerifyMessage(certificateVerify);
								this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
							}
						}
						Send13FinishedMessage();
						this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
						TlsUtilities.Establish13PhaseApplication(tlsClientContext, serverFinishedTranscriptHash, recordStream);
						recordStream.EnablePendingCipherWrite();
						recordStream.EnablePendingCipherRead(false);
						CompleteHandshake();
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.key_update:
			{
				Receive13KeyUpdate(buf);
				break;
			}
		case HandshakeType.new_session_ticket:
			{
				Receive13NewSessionTicket(buf);
				break;
			}
		case HandshakeType.server_hello:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_CLIENT_HELLO:
					{
						// NOTE: Legacy handler should be dispatching initial ServerHello/HelloRetryRequest.
						throw new TlsFatalAlert(AlertDescription.internal_error);
					}
				case TlsProtocol.CS_CLIENT_HELLO_RETRY:
					{
						ServerHello serverHello = ReceiveServerHelloMessage(buf);
						if (serverHello.IsHelloRetryRequest()) {
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						Process13ServerHello(serverHello, true);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_SERVER_HELLO;
						Process13ServerHelloCoda(serverHello, true);
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.certificate_status:
		case HandshakeType.certificate_url:
		case HandshakeType.client_hello:
		case HandshakeType.client_key_exchange:
		case HandshakeType.compressed_certificate:
		case HandshakeType.end_of_early_data:
		case HandshakeType.hello_request:
		case HandshakeType.hello_verify_request:
		case HandshakeType.message_hash:
		case HandshakeType.server_hello_done:
		case HandshakeType.server_key_exchange:
		case HandshakeType.supplemental_data:
		default:
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected override void HandleHandshakeMessage(short type, HandshakeMessageInput buf) {
		SecurityParameters securityParameters = tlsClientContext.SecurityParameters;
		if (connection_state > TlsProtocol.CS_CLIENT_HELLO && TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
			if (securityParameters.IsResumedSession) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			Handle13HandshakeMessage(type, buf);
			return;
		}
		if (!IsLegacyConnectionState()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (securityParameters.IsResumedSession && type != HandshakeType.hello_request) {
			if (type != HandshakeType.finished || this.connection_state != TlsProtocol.CS_SERVER_HELLO) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			ProcessFinishedMessage(buf);
			buf.UpdateHash(handshakeHash);
			this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
			SendChangeCipherSpec();
			SendFinishedMessage();
			this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
			CompleteHandshake();
			return;
		}
		switch (type) {
		case HandshakeType.certificate:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO:
					{
						HandleSupplementalData(null);
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA;
				case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA:
					{
						/*
						 * NOTE: Certificate processing (including authentication) is delayed to allow for a
						 * possible CertificateStatus message.
						 */
						this.m_authentication = TlsUtilities.ReceiveServerCertificate(tlsClientContext, m_tlsClient, buf);
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE;
				break;
			}
		case HandshakeType.certificate_status:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_CERTIFICATE:
					{
						if (securityParameters.StatusRequestVersion < 1) {
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						this.m_certificateStatus = CertificateStatus.Parse(tlsClientContext, buf);
						TlsProtocol.AssertEmpty(buf);
						this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_STATUS;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.finished:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_CLIENT_FINISHED:
					{
						if (this.m_expectSessionTicket) {
							/*
							 * RFC 5077 3.3. This message MUST be sent if the server included a
							 * SessionTicket extension in the ServerHello.
							 */
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_SESSION_TICKET;
				case TlsProtocol.CS_SERVER_SESSION_TICKET:
					{
						ProcessFinishedMessage(buf);
						this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
						CompleteHandshake();
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.server_hello:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_CLIENT_HELLO:
					{
						ServerHello serverHello = ReceiveServerHelloMessage(buf);
						// TODO[tls13] Only treat as HRR if it's TLS 1.3??
						if (serverHello.IsHelloRetryRequest()) {
							Process13HelloRetryRequest(serverHello);
							handshakeHash.NotifyPrfDetermined();
							TlsUtilities.AdjustTranscriptForRetry(handshakeHash);
							buf.UpdateHash(handshakeHash);
							this.connection_state = TlsProtocol.CS_SERVER_HELLO_RETRY_REQUEST;
							Send13ClientHelloRetry();
							this.connection_state = TlsProtocol.CS_CLIENT_HELLO_RETRY;
							/*
							 * PSK binders (if any) when retrying ClientHello currently require handshakeHash buffering
							 */
							handshakeHash.SealHashAlgorithms();
						}
						else {
							ProcessServerHello(serverHello);
							handshakeHash.NotifyPrfDetermined();
							if (TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
								handshakeHash.SealHashAlgorithms();
							}
							else {
								// For pre-1.3 wait until ServerHelloDone is received
							}
							buf.UpdateHash(handshakeHash);
							this.connection_state = TlsProtocol.CS_SERVER_HELLO;
							if (TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
								Process13ServerHelloCoda(serverHello, false);
							}
						}
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.supplemental_data:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO:
					{
						HandleSupplementalData(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(TlsProtocol.ReadSupplementalDataMessage(buf)));
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.server_hello_done:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO:
					{
						HandleSupplementalData(null);
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA;
				case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA:
					{
						this.m_authentication = null;
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_CERTIFICATE;
				case TlsProtocol.CS_SERVER_CERTIFICATE:
				case TlsProtocol.CS_SERVER_CERTIFICATE_STATUS:
					{
						HandleServerCertificate();
						// There was no server key exchange message; check it's OK
						m_keyExchange.SkipServerKeyExchange();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_KEY_EXCHANGE;
				case TlsProtocol.CS_SERVER_KEY_EXCHANGE:
				case TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST:
					{
						TlsProtocol.AssertEmpty(buf);
						this.connection_state = TlsProtocol.CS_SERVER_HELLO_DONE;
						TlsCredentials clientAuthCredentials = null;
						TlsCredentialedSigner clientAuthSigner = null;
						Certificate clientAuthCertificate = null;
						SignatureAndHashAlgorithm clientAuthAlgorithm = null;
						TlsStreamSigner clientAuthStreamSigner = null;
						if (m_certificateRequest != null) {
							clientAuthCredentials = TlsUtilities.EstablishClientCredentials(m_authentication, m_certificateRequest);
							if (clientAuthCredentials != null) {
								clientAuthCertificate = clientAuthCredentials.Certificate;
								if (clientAuthCredentials is TlsCredentialedSigner) {
									clientAuthSigner = (TlsCredentialedSigner)clientAuthCredentials;
									clientAuthAlgorithm = TlsUtilities.GetSignatureAndHashAlgorithm(securityParameters.NegotiatedVersion, clientAuthSigner);
									clientAuthStreamSigner = clientAuthSigner.GetStreamSigner();
									TlsUtilities.Verify12SignatureAlgorithm(clientAuthAlgorithm, AlertDescription.internal_error);
									if (ProtocolVersion.TLSv12.Equals(securityParameters.NegotiatedVersion)) {
										TlsUtilities.VerifySupportedSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null), clientAuthAlgorithm, AlertDescription.internal_error);
										if (clientAuthStreamSigner == null) {
											TlsUtilities.TrackHashAlgorithmClient(handshakeHash, clientAuthAlgorithm);
										}
									}
									if (clientAuthStreamSigner != null) {
										handshakeHash.ForceBuffering();
									}
								}
							}
						}
						handshakeHash.SealHashAlgorithms();
						if (clientAuthCredentials == null) {
							m_keyExchange.SkipClientCredentials();
						}
						else {
							m_keyExchange.ProcessClientCredentials(clientAuthCredentials);
						}
						Vector<object> clientSupplementalData = Org.BouncyCastle.Sharpen.NetCollections.From(m_tlsClient.GetClientSupplementalData(), (Vector<object>)null);
						if (clientSupplementalData != null) {
							SendSupplementalDataMessage(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(clientSupplementalData));
							this.connection_state = TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA;
						}
						if (m_certificateRequest != null) {
							SendCertificateMessage(clientAuthCertificate, (System.IO.Stream)null);
							this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE;
						}
						SendClientKeyExchange();
						this.connection_state = TlsProtocol.CS_CLIENT_KEY_EXCHANGE;
						bool isSSL = TlsUtilities.IsSsl(tlsClientContext);
						if (isSSL) {
							// NOTE: For SSLv3 (only), master_secret needed to calculate session hash
							TlsProtocol.EstablishMasterSecret(tlsClientContext, m_keyExchange);
						}
						securityParameters.sessionHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
						if (!isSSL) {
							// NOTE: For (D)TLS, session hash potentially needed for extended_master_secret
							TlsProtocol.EstablishMasterSecret(tlsClientContext, m_keyExchange);
						}
						this.m_keyExchange = null;
						recordStream.SetPendingCipher(TlsUtilities.InitCipher(tlsClientContext));
						if (clientAuthSigner != null) {
							DigitallySigned certificateVerify = TlsUtilities.GenerateCertificateVerifyClient(tlsClientContext, clientAuthSigner, clientAuthAlgorithm, clientAuthStreamSigner, handshakeHash);
							SendCertificateVerifyMessage(certificateVerify);
							this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
						}
						handshakeHash.StopTracking();
						SendChangeCipherSpec();
						SendFinishedMessage();
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
				break;
			}
		case HandshakeType.server_key_exchange:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO:
					{
						HandleSupplementalData(null);
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA;
				case TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA:
					{
						this.m_authentication = null;
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_CERTIFICATE;
				case TlsProtocol.CS_SERVER_CERTIFICATE:
				case TlsProtocol.CS_SERVER_CERTIFICATE_STATUS:
					{
						HandleServerCertificate();
						m_keyExchange.ProcessServerKeyExchange(buf);
						TlsProtocol.AssertEmpty(buf);
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				this.connection_state = TlsProtocol.CS_SERVER_KEY_EXCHANGE;
				break;
			}
		case HandshakeType.certificate_request:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_CERTIFICATE:
				case TlsProtocol.CS_SERVER_CERTIFICATE_STATUS:
					{
						HandleServerCertificate();
						// There was no server key exchange message; check it's OK
						m_keyExchange.SkipServerKeyExchange();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_SERVER_KEY_EXCHANGE;
				case TlsProtocol.CS_SERVER_KEY_EXCHANGE:
					{
						ReceiveCertificateRequest(buf);
						TlsUtilities.EstablishServerSigAlgs(securityParameters, m_certificateRequest);
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
				break;
			}
		case HandshakeType.new_session_ticket:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_CLIENT_FINISHED:
					{
						if (!this.m_expectSessionTicket) {
							/*
							 * RFC 5077 3.3. This message MUST NOT be sent if the server did not include a
							 * SessionTicket extension in the ServerHello.
							 */
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						/*
						 * RFC 5077 3.4. If the client receives a session ticket from the server, then it
						 * discards any Session ID that was sent in the ServerHello.
						 */
						securityParameters.sessionID = TlsUtilities.EmptyBytes;
						InvalidateSession();
						this.m_tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
						ReceiveNewSessionTicket(buf);
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				this.connection_state = TlsProtocol.CS_SERVER_SESSION_TICKET;
				break;
			}
		case HandshakeType.hello_request:
			{
				TlsProtocol.AssertEmpty(buf);
				/*
				 * RFC 2246 7.4.1.1 Hello request This message will be ignored by the client if the
				 * client is currently negotiating a session. This message may be ignored by the client
				 * if it does not wish to renegotiate a session, or the client may, if it wishes,
				 * respond with a no_renegotiation alert.
				 */
				if (IsApplicationDataReady()) {
					HandleRenegotiation();
				}
				break;
			}
		case HandshakeType.certificate_url:
		case HandshakeType.certificate_verify:
		case HandshakeType.client_hello:
		case HandshakeType.client_key_exchange:
		case HandshakeType.compressed_certificate:
		case HandshakeType.encrypted_extensions:
		case HandshakeType.end_of_early_data:
		case HandshakeType.hello_verify_request:
		case HandshakeType.key_update:
		case HandshakeType.message_hash:
		default:
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected virtual void HandleServerCertificate() {
		TlsUtilities.ProcessServerCertificate(tlsClientContext, m_certificateStatus, m_keyExchange, m_authentication, m_clientExtensions, m_serverExtensions);
	}

	protected virtual void HandleSupplementalData(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> serverSupplementalData) {
		Vector<object> serverSupplementalData_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverSupplementalData, (Vector<object>)null);
		m_tlsClient.ProcessServerSupplementalData(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(serverSupplementalData_));
		this.connection_state = TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA;
		this.m_keyExchange = TlsUtilities.InitKeyExchangeClient(tlsClientContext, m_tlsClient);
	}

	protected virtual void Process13HelloRetryRequest(ServerHello helloRetryRequest) {
		ProtocolVersion legacy_record_version = ProtocolVersion.TLSv12;
		recordStream.SetWriteVersion(legacy_record_version);
		SecurityParameters securityParameters = tlsClientContext.GetSecurityParametersHandshake();
		if (securityParameters.IsRenegotiating()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * RFC 8446 4.1.4. Upon receipt of a HelloRetryRequest, the client MUST check the
		 * legacy_version, legacy_session_id_echo, cipher_suite, and legacy_compression_method as
		 * specified in Section 4.1.3 and then process the extensions, starting with determining the
		 * version using "supported_versions".
		 */
		ProtocolVersion legacy_version = helloRetryRequest.Version;
		byte[] legacy_session_id_echo = helloRetryRequest.SessionID;
		int cipherSuite = helloRetryRequest.CipherSuite;
		// NOTE: legacy_compression_method checked during ServerHello parsing
		if (!ProtocolVersion.TLSv12.Equals(legacy_version) || !Arrays.AreEqual(m_clientHello.SessionID, legacy_session_id_echo) || !TlsUtilities.IsValidCipherSuiteSelection(m_clientHello.CipherSuites, cipherSuite)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(helloRetryRequest.Extensions, (Hashtable<object, object>)null);
		if (null == extensions) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "no extensions found");
		}
		TlsUtilities.CheckExtensionData13(extensions, HandshakeType.hello_retry_request, AlertDescription.illegal_parameter);
		{
			/*
			 * RFC 8446 4.2. Implementations MUST NOT send extension responses if the remote
			 * endpoint did not send the corresponding extension requests, with the exception of the
			 * "cookie" extension in the HelloRetryRequest. Upon receiving such an extension, an
			 * endpoint MUST abort the handshake with an "unsupported_extension" alert.
			 */
			Enumeration<object> e = extensions.Keys();
			while (e.HasMoreElements()) {
				int? extType = (int?)e.NextElement();
				int extensionType = extType.IntValue();
				if (ExtensionType.cookie == extensionType) {
					continue;
				}
				if (!TlsUtilities.HasExtension(m_clientExtensions, extType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in HelloRetryRequest: " + ExtensionType.GetText(extensionType));
				}
			}
		}
		ProtocolVersion server_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		if (null == server_version) {
			throw new TlsFatalAlert(AlertDescription.missing_extension, "missing extension response: " + ExtensionType.GetText(ExtensionType.supported_versions));
		}
		if (!ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(server_version) || !ProtocolVersion.Contains(tlsClientContext.ClientSupportedVersions, server_version)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid version selected: " + server_version);
		}
		if (!TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, server_version)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid cipher suite for selected version");
		}
		if (null != clientBinders) {
			if (!Arrays.Contains(clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_dhe_ke)) {
				this.clientBinders = null;
				m_tlsClient.NotifySelectedPsk(null);
			}
		}
		byte[] cookie = TlsExtensionsUtilities.GetCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		int selectedGroup = TlsExtensionsUtilities.GetKeyShareHelloRetryRequest(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		/*
		 * RFC 9846 4.2.4. A HelloRetryRequest "SHOULD contain the minimal set of extensions necessary for the
		 * client to generate a correct ClientHello pair", and the client "MUST abort the handshake with an
		 * "illegal_parameter" alert if the HelloRetryRequest would not result in any change in the
		 * ClientHello". So "key_share" is optional: a HelloRetryRequest carrying only a cookie is a stateless
		 * server's cookie exchange (4.3.2), and the original shares then stand (4.2.2: they are replaced only
		 * "If a "key_share" extension was supplied in the HelloRetryRequest").
		 *
		 * TODO[tls:psk_ke] RFC 9846 4.3.8. Servers [..] MUST NOT send a KeyShareEntry when using the "psk_ke"
		 * PskKeyExchangeMode.
		 */
		if (selectedGroup < 0) {
			if (null == cookie) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "HelloRetryRequest would not change the ClientHello");
			}
		}
		else {
			/*
			 * RFC 9846 4.3.8. Upon receipt of this [Key Share] extension in a HelloRetryRequest, the
			 * client MUST verify that (1) the selected_group field corresponds to a group which was
			 * provided in the "supported_groups" extension in the original ClientHello and (2) the
			 * selected_group field does not correspond to a group which was provided in the "key_share"
			 * extension in the original ClientHello. If either of these checks fails, then the client
			 * MUST abort the handshake with an "illegal_parameter" alert.
			 */
			if (!TlsUtilities.IsValidKeyShareSelection(server_version, securityParameters.ClientSupportedGroups, m_clientAgreements, selectedGroup)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid key_share selected");
			}
		}
		securityParameters.m_negotiatedVersion = server_version;
		TlsUtilities.NegotiatedVersionTLSClient(tlsClientContext, m_tlsClient);
		securityParameters.resumedSession = false;
		securityParameters.sessionID = TlsUtilities.EmptyBytes;
		m_tlsClient.NotifySessionID(TlsUtilities.EmptyBytes);
		TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
		m_tlsClient.NotifySelectedCipherSuite(cipherSuite);
		if (selectedGroup >= 0) {
			securityParameters.negotiatedGroup = selectedGroup;
			// The original shares are dropped: the second ClientHello carries one for the selected group
			this.m_clientAgreements = null;
		}
		// else the original shares and their agreements stand, and the ServerHello chooses among them
		this.m_retryCookie = cookie;
		this.m_retryGroup = selectedGroup;
	}

	protected virtual void Process13ServerHello(ServerHello serverHello, bool afterHelloRetryRequest) {
		SecurityParameters securityParameters = tlsClientContext.GetSecurityParametersHandshake();
		ProtocolVersion legacy_version = serverHello.Version;
		byte[] legacy_session_id_echo = serverHello.SessionID;
		int cipherSuite = serverHello.CipherSuite;
		// NOTE: legacy_compression_method checked during ServerHello parsing
		if (!ProtocolVersion.TLSv12.Equals(legacy_version) || !Arrays.AreEqual(m_clientHello.SessionID, legacy_session_id_echo)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(serverHello.Extensions, (Hashtable<object, object>)null);
		if (null == extensions) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		TlsUtilities.CheckExtensionData13(extensions, HandshakeType.server_hello, AlertDescription.illegal_parameter);
		if (afterHelloRetryRequest) {
			ProtocolVersion server_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
			if (null == server_version) {
				throw new TlsFatalAlert(AlertDescription.missing_extension);
			}
			if (!securityParameters.NegotiatedVersion.Equals(server_version) || securityParameters.CipherSuite != cipherSuite) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		else {
			if (!TlsUtilities.IsValidCipherSuiteSelection(m_clientHello.CipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			securityParameters.resumedSession = false;
			securityParameters.sessionID = TlsUtilities.EmptyBytes;
			m_tlsClient.NotifySessionID(TlsUtilities.EmptyBytes);
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			m_tlsClient.NotifySelectedCipherSuite(cipherSuite);
		}
		this.m_clientHello = null;
		// NOTE: Apparently downgrade marker mechanism not used for TLS 1.3+?
		securityParameters.serverRandom = serverHello.Random;
		securityParameters.secureRenegotiation = false;
		/*
		 * RFC 8446 Appendix D. Because TLS 1.3 always hashes in the transcript up to the server
		 * Finished, implementations which support both TLS 1.3 and earlier versions SHOULD indicate
		 * the use of the Extended Master Secret extension in their APIs whenever TLS 1.3 is used.
		 */
		securityParameters.extendedMasterSecret = true;
		/*
		 * TODO[tls13] RFC 8446 4.4.2.1. SCT Extensions.
		 *
		 * OCSP information is carried in an extension of the CertificateEntry the certificate it
		 * answers for is in, so there is nothing to echo here and no "certificate_status" message to
		 * expect; a version of 1 records only that we asked, which is what has the entries read for
		 * staples when the Certificate message arrives. "status_request_v2" is not honoured at all -
		 * RFC 8446 sec. 4.2.1 leaves it out of TLS 1.3.
		 */
		securityParameters.statusRequestVersion = m_clientExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
		TlsSecret pskEarlySecret = null;
		{
			int selected_identity = TlsExtensionsUtilities.GetPreSharedKeyServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
			TlsPsk selectedPSK = null;
			if (selected_identity >= 0) {
				if (null == clientBinders || selected_identity >= clientBinders.m_psks.Length) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				selectedPSK = clientBinders.m_psks[selected_identity];
				if (selectedPSK.PrfAlgorithm != securityParameters.GetPRFAlgorithm()) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				pskEarlySecret = clientBinders.m_earlySecrets[selected_identity];
				this.selectedPSK13 = true;
			}
			m_tlsClient.NotifySelectedPsk(selectedPSK);
		}
		TlsSecret sharedSecret = null;
		{
			KeyShareEntry serverShare = TlsExtensionsUtilities.GetKeyShareServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
			if (null == serverShare) {
				if (afterHelloRetryRequest || pskEarlySecret == null || !Arrays.Contains(clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_ke)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
			}
			else {
				if (pskEarlySecret != null && !Arrays.Contains(clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_dhe_ke)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				int namedGroup = serverShare.NamedGroup;
				TlsAgreement agreement = (TlsAgreement)m_clientAgreements.Get(Integers.ValueOf(namedGroup));
				if (null == agreement) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				agreement.ReceivePeerValue(serverShare.KeyExchange);
				sharedSecret = agreement.CalculateSecret();
				/*
				 * A HelloRetryRequest that selected a group fixed it there; after one that carried only a
				 * cookie the original shares stood, and the server chooses among them here.
				 */
				if (!afterHelloRetryRequest || securityParameters.NegotiatedGroup < 0) {
					securityParameters.negotiatedGroup = namedGroup;
				}
			}
		}
		this.m_clientAgreements = null;
		this.clientBinders = null;
		TlsUtilities.Establish13PhaseSecrets(tlsClientContext, pskEarlySecret, sharedSecret);
		InvalidateSession();
		this.m_tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
	}

	protected virtual void Process13ServerHelloCoda(ServerHello serverHello, bool afterHelloRetryRequest) {
		byte[] serverHelloTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
		TlsUtilities.Establish13PhaseHandshake(tlsClientContext, serverHelloTranscriptHash, recordStream);
		// See RFC 8446 D.4.
		if (!afterHelloRetryRequest) {
			recordStream.SetIgnoreChangeCipherSpec(true);
			/*
			 * TODO[tls13] If offering early_data, the record is placed immediately after the first
			 * ClientHello.
			 */
			/*
			 * TODO[tls13] Ideally wait until just after Server Finished received, but then we'd need to defer
			 * the enabling of the pending write cipher
			 */
			SendChangeCipherSpecMessage();
		}
		recordStream.EnablePendingCipherWrite();
		recordStream.EnablePendingCipherRead(false);
	}

	protected virtual void ProcessServerHello(ServerHello serverHello) {
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(m_clientHello.Extensions, (Hashtable<object, object>)null);
		Hashtable<object, object> serverHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(serverHello.Extensions, (Hashtable<object, object>)null);
		ProtocolVersion legacy_version = serverHello.Version;
		ProtocolVersion supported_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
		ProtocolVersion server_version;
		if (null == supported_version) {
			server_version = legacy_version;
		}
		else {
			if (!ProtocolVersion.TLSv12.Equals(legacy_version) || !ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(supported_version)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			server_version = supported_version;
		}
		if (!ProtocolVersion.Contains(tlsClientContext.ClientSupportedVersions, server_version)) {
			throw new TlsFatalAlert(AlertDescription.protocol_version);
		}
		SecurityParameters securityParameters = tlsClientContext.GetSecurityParametersHandshake();
		if (securityParameters.IsRenegotiating()) {
			// Check that this matches the negotiated version from the initial handshake
			if (!server_version.Equals(securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		else {
			ProtocolVersion legacy_record_version = server_version.IsLaterVersionOf(ProtocolVersion.TLSv12) ? ProtocolVersion.TLSv12 : server_version;
			this.recordStream.SetWriteVersion(legacy_record_version);
			securityParameters.m_negotiatedVersion = server_version;
		}
		TlsUtilities.NegotiatedVersionTLSClient(tlsClientContext, m_tlsClient);
		if (ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(server_version)) {
			Process13ServerHello(serverHello, false);
			return;
		}
		int[] offeredCipherSuites = m_clientHello.CipherSuites;
		this.m_clientHello = null;
		this.m_retryCookie = null;
		this.m_retryGroup = -1;
		securityParameters.serverRandom = serverHello.Random;
		if (!tlsClientContext.ClientVersion.Equals(server_version)) {
			TlsUtilities.CheckDowngradeMarker(server_version, securityParameters.ServerRandom);
		}
		{
			byte[] selectedSessionID = serverHello.SessionID;
			securityParameters.sessionID = selectedSessionID;
			m_tlsClient.NotifySessionID(selectedSessionID);
			securityParameters.resumedSession = selectedSessionID.Length > 0 && this.m_tlsSession != null && Arrays.AreEqual(selectedSessionID, this.m_tlsSession.SessionID);
			if (securityParameters.IsResumedSession) {
				if (serverHello.CipherSuite != m_sessionParameters.CipherSuite || !securityParameters.NegotiatedVersion.Equals(m_sessionParameters.NegotiatedVersion)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "ServerHello parameters do not match resumed session");
				}
			}
		}
		/*
		 * Find out which CipherSuite the server has chosen and check that it was one of the offered
		 * ones, and is a valid selection for the negotiated version.
		 */
		{
			int cipherSuite = serverHello.CipherSuite;
			if (!TlsUtilities.IsValidCipherSuiteSelection(offeredCipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "ServerHello selected invalid cipher suite");
			}
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			m_tlsClient.NotifySelectedCipherSuite(cipherSuite);
		}
		/*
		 * RFC 3546 2.2 Note that the extended server hello message is only sent in response to an
		 * extended client hello message.
		 *
		 * However, see RFC 5746 exception below. We always include the SCSV, so an Extended Server
		 * Hello is always allowed.
		 */
		this.m_serverExtensions = serverHelloExtensions;
		if (serverHelloExtensions != null) {
			Enumeration<object> e = serverHelloExtensions.Keys();
			while (e.HasMoreElements()) {
				int? extType = (int?)e.NextElement();
				/*
				 * RFC 5746 3.6. Note that sending a "renegotiation_info" extension in response to a
				 * ClientHello containing only the SCSV is an explicit exception to the prohibition
				 * in RFC 5246, Section 7.4.1.4, on the server sending unsolicited extensions and is
				 * only allowed because the client is signaling its willingness to receive the
				 * extension via the TLS_EMPTY_RENEGOTIATION_INFO_SCSV SCSV.
				 */
				if (extType.Equals(TlsProtocol.EXT_RenegotiationInfo)) {
					continue;
				}
				/*
				 * RFC 5246 7.4.1.4 An extension type MUST NOT appear in the ServerHello unless the
				 * same extension type appeared in the corresponding ClientHello. If a client
				 * receives an extension type in ServerHello that it did not request in the
				 * associated ClientHello, it MUST abort the handshake with an unsupported_extension
				 * fatal alert.
				 */
				if (!TlsUtilities.HasExtension(clientHelloExtensions, extType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in ServerHello: " + ExtensionType.GetText(extType.IntValue()));
				}
				/*
				 * RFC 3546 2.3. If [...] the older session is resumed, then the server MUST ignore
				 * extensions appearing in the client hello, and send a server hello containing no
				 * extensions[.]
				 */
				if (securityParameters.IsResumedSession) {
					// TODO[compat-gnutls] GnuTLS test server sends server extensions e.g. ec_point_formats
					// TODO[compat-openssl] OpenSSL test server sends server extensions e.g. ec_point_formats
					// TODO[compat-polarssl] PolarSSL test server sends server extensions e.g. ec_point_formats
					//                    throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
			}
		}
		byte[] renegExtData = TlsUtilities.GetExtensionData(serverHelloExtensions, TlsProtocol.EXT_RenegotiationInfo);
		if (securityParameters.IsRenegotiating()) {
			/*
			 * RFC 5746 3.5. Client Behavior: Secure Renegotiation
			 *
			 * This text applies if the connection's "secure_renegotiation" flag is set to TRUE.
			 */
			if (!securityParameters.IsSecureRenegotiation) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			/*
			 * When a ServerHello is received, the client MUST verify that the "renegotiation_info"
			 * extension is present; if it is not, the client MUST abort the handshake.
			 */
			if (renegExtData == null) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			/*
			 * The client MUST then verify that the first half of the "renegotiated_connection"
			 * field is equal to the saved client_verify_data value, and the second half is equal to
			 * the saved server_verify_data value. If they are not, the client MUST abort the
			 * handshake.
			 */
			SecurityParameters saved = tlsClientContext.GetSecurityParametersConnection();
			byte[] reneg_conn_info = TlsUtilities.Concat(saved.LocalVerifyData, saved.PeerVerifyData);
			if (!Arrays.ConstantTimeAreEqual(renegExtData, TlsProtocol.CreateRenegotiationInfo(reneg_conn_info))) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
		}
		else {
			/*
			 * RFC 5746 3.4. Client Behavior: Initial Handshake (both full and session-resumption)
			 */
			/*
			 * When a ServerHello is received, the client MUST check if it includes the
			 * "renegotiation_info" extension:
			 */
			if (renegExtData == null) {
				/*
				 * If the extension is not present, the server does not support secure
				 * renegotiation; set secure_renegotiation flag to FALSE. In this case, some clients
				 * may want to terminate the handshake instead of continuing; see Section 4.1 for
				 * discussion.
				 */
				securityParameters.secureRenegotiation = false;
			}
			else {
				/*
				 * If the extension is present, set the secure_renegotiation flag to TRUE. The
				 * client MUST then verify that the length of the "renegotiated_connection"
				 * field is zero, and if it is not, MUST abort the handshake (by sending a fatal
				 * handshake_failure alert).
				 */
				securityParameters.secureRenegotiation = true;
				if (!Arrays.ConstantTimeAreEqual(renegExtData, TlsProtocol.CreateRenegotiationInfo(TlsUtilities.EmptyBytes))) {
					throw new TlsFatalAlert(AlertDescription.handshake_failure);
				}
			}
		}
		// TODO[compat-gnutls] GnuTLS test server fails to send renegotiation_info extension when resuming
		m_tlsClient.NotifySecureRenegotiation(securityParameters.IsSecureRenegotiation);
		// extended_master_secret
		{
			bool negotiatedEMS = false;
			if (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions))) {
				negotiatedEMS = TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
				if (TlsUtilities.IsExtendedMasterSecretOptional(server_version)) {
					if (!negotiatedEMS && m_tlsClient.RequiresExtendedMasterSecret()) {
						throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required");
					}
				}
				else {
					if (negotiatedEMS) {
						throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Server sent an unexpected extended_master_secret extension negotiating " + server_version);
					}
				}
			}
			securityParameters.extendedMasterSecret = negotiatedEMS;
		}
		if (securityParameters.IsResumedSession && securityParameters.IsExtendedMasterSecret != m_sessionParameters.IsExtendedMasterSecret) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure, "Server resumed session with mismatched extended_master_secret negotiation");
		}
		/*
		 * RFC 7301 3.1. When session resumption or session tickets [...] are used, the previous
		 * contents of this extension are irrelevant, and only the values in the new handshake
		 * messages are considered.
		 */
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
		securityParameters.applicationProtocolSet = true;
		Hashtable<object, object> sessionClientExtensions = clientHelloExtensions;
		Hashtable<object, object> sessionServerExtensions = serverHelloExtensions;
		if (securityParameters.IsResumedSession) {
			sessionClientExtensions = null;
			sessionServerExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(this.m_sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null);
		}
		if (sessionServerExtensions != null && !sessionServerExtensions.IsEmpty()) {
			{
				/*
				 * RFC 7366 3. If a server receives an encrypt-then-MAC request extension from a client
				 * and then selects a stream or Authenticated Encryption with Associated Data (AEAD)
				 * ciphersuite, it MUST NOT send an encrypt-then-MAC response extension back to the
				 * client.
				 */
				bool serverSentEncryptThenMAC = TlsExtensionsUtilities.HasEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions));
				if (serverSentEncryptThenMAC && !TlsUtilities.IsBlockCipherSuite(securityParameters.CipherSuite)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				securityParameters.encryptThenMAC = serverSentEncryptThenMAC;
			}
			securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
			securityParameters.truncatedHMac = TlsExtensionsUtilities.HasTruncatedHmacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions));
			if (!securityParameters.IsResumedSession) {
				// TODO[tls13] See RFC 8446 4.4.2.1
				if (TlsUtilities.HasExpectedEmptyExtensionData(sessionServerExtensions, TlsExtensionsUtilities.EXT_status_request_v2, AlertDescription.illegal_parameter)) {
					securityParameters.statusRequestVersion = 2;
				}
				else if (TlsUtilities.HasExpectedEmptyExtensionData(sessionServerExtensions, TlsExtensionsUtilities.EXT_status_request, AlertDescription.illegal_parameter)) {
					securityParameters.statusRequestVersion = 1;
				}
				TlsCrypto crypto = tlsClientContext.Crypto;
				securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
				securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
				this.m_expectSessionTicket = TlsUtilities.HasExpectedEmptyExtensionData(sessionServerExtensions, TlsProtocol.EXT_SessionTicket, AlertDescription.illegal_parameter);
			}
		}
		if (sessionClientExtensions != null) {
			m_tlsClient.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions));
		}
		ApplyMaxFragmentLengthExtension(securityParameters.MaxFragmentLength);
		if (securityParameters.IsResumedSession) {
			securityParameters.masterSecret = m_sessionMasterSecret;
			this.recordStream.SetPendingCipher(TlsUtilities.InitCipher(tlsClientContext));
		}
		else {
			InvalidateSession();
			this.m_tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
		}
	}

	protected virtual void Receive13CertificateRequest(ByteArrayInputStream buf, bool postHandshakeAuth) {
		// TODO[tls13] Support for post_handshake_auth
		if (postHandshakeAuth) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * RFC 8446 4.3.2. A server which is authenticating with a certificate MAY optionally
		 * request a certificate from the client.
		 */
		if (selectedPSK13) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		CertificateRequest certificateRequest = CertificateRequest.Parse(tlsClientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		if (!certificateRequest.HasCertificateRequestContext(TlsUtilities.EmptyBytes)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		this.m_certificateRequest = certificateRequest;
		TlsUtilities.EstablishServerSigAlgs(tlsClientContext.GetSecurityParametersHandshake(), certificateRequest);
	}

	protected virtual void Receive13EncryptedExtensions(ByteArrayInputStream buf) {
		byte[] extBytes = TlsUtilities.ReadOpaque16(buf);
		TlsProtocol.AssertEmpty(buf);
		this.m_serverExtensions = TlsProtocol.ReadExtensionsData13(HandshakeType.encrypted_extensions, extBytes);
		{
			/*
			 * RFC 8446 4.2. Implementations MUST NOT send extension responses if the remote
			 * endpoint did not send the corresponding extension requests, with the exception of the
			 * "cookie" extension in the HelloRetryRequest. Upon receiving such an extension, an
			 * endpoint MUST abort the handshake with an "unsupported_extension" alert.
			 */
			Enumeration<object> e = m_serverExtensions.Keys();
			while (e.HasMoreElements()) {
				int? extType = (int?)e.NextElement();
				if (!TlsUtilities.HasExtension(m_clientExtensions, extType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in EncryptedExtensions: " + ExtensionType.GetText(extType.IntValue()));
				}
			}
		}
		SecurityParameters securityParameters = tlsClientContext.GetSecurityParametersHandshake();
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		securityParameters.applicationProtocolSet = true;
		Hashtable<object, object> sessionClientExtensions = m_clientExtensions;
		Hashtable<object, object> sessionServerExtensions = m_serverExtensions;
		if (securityParameters.IsResumedSession) {
			sessionClientExtensions = null;
			sessionServerExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(m_sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null);
		}
		securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
		securityParameters.encryptThenMAC = false;
		securityParameters.truncatedHMac = false;
		if (!securityParameters.IsResumedSession) {
			/*
			 * TODO[tls13] RFC 8446 4.4.2.1. SCT Extensions.
			 *
			 * OCSP information is carried in an extension of the CertificateEntry the certificate it
			 * answers for is in; see the note in process13ServerHello.
			 */
			securityParameters.statusRequestVersion = m_clientExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
			TlsCrypto crypto = tlsClientContext.Crypto;
			securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension13(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
			securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension13(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
		}
		this.m_expectSessionTicket = false;
		if (null != sessionClientExtensions) {
			m_tlsClient.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		}
		ApplyMaxFragmentLengthExtension(securityParameters.MaxFragmentLength);
	}

	protected virtual void Receive13NewSessionTicket(ByteArrayInputStream buf) {
		if (!IsApplicationDataReady()) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		// TODO[tls13] Do something more than just ignore them
		//        struct {
		//            uint32 ticket_lifetime;
		//            uint32 ticket_age_add;
		//            opaque ticket_nonce<0..255>;
		//            opaque ticket<1..2^16-1>;
		//            Extension extensions<0..2^16-2>;
		//        } NewSessionTicket;
		TlsUtilities.ReadUint32(buf);
		TlsUtilities.ReadUint32(buf);
		TlsUtilities.ReadOpaque8(buf);
		TlsUtilities.ReadOpaque16(buf);
		TlsUtilities.ReadOpaque16(buf);
		TlsProtocol.AssertEmpty(buf);
	}

	protected virtual void Receive13ServerCertificate(ByteArrayInputStream buf) {
		if (selectedPSK13) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		this.m_authentication = TlsUtilities.Receive13ServerCertificate(tlsClientContext, m_tlsClient, m_clientExtensions, buf);
		// NOTE: In TLS 1.3 we don't have to wait for a possible CertificateStatus message.
		HandleServerCertificate();
	}

	protected virtual void Receive13ServerCertificateVerify(ByteArrayInputStream buf) {
		Certificate serverCertificate = tlsClientContext.GetSecurityParametersHandshake().PeerCertificate;
		if (null == serverCertificate || serverCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		CertificateVerify certificateVerify = CertificateVerify.Parse(tlsClientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.Verify13CertificateVerifyServer(tlsClientContext, handshakeHash, certificateVerify);
	}

	protected virtual void Receive13ServerFinished(ByteArrayInputStream buf) {
		Process13FinishedMessage(buf);
	}

	protected virtual void ReceiveCertificateRequest(ByteArrayInputStream buf) {
		if (null == m_authentication) {
			/*
			 * RFC 2246 7.4.4. It is a fatal handshake_failure alert for an anonymous server to
			 * request client identification.
			 */
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		CertificateRequest certificateRequest = CertificateRequest.Parse(tlsClientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		this.m_certificateRequest = TlsUtilities.ValidateCertificateRequest(certificateRequest, m_keyExchange);
	}

	protected virtual void ReceiveNewSessionTicket(ByteArrayInputStream buf) {
		NewSessionTicket newSessionTicket = NewSessionTicket.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		m_tlsClient.NotifyNewSessionTicket(newSessionTicket);
	}

	protected virtual ServerHello ReceiveServerHelloMessage(ByteArrayInputStream buf) {
		return ServerHello.Parse(buf);
	}

	protected virtual void Send13ClientHelloRetry() {
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(m_clientHello.Extensions, (Hashtable<object, object>)null);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_cookie);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_early_data);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_pre_shared_key);
		/*
		 * RFC 9846 4.3.2. When sending the new ClientHello, the client MUST copy the contents of the
		 * extension received in the HelloRetryRequest into a "cookie" extension in the new
		 * ClientHello.
		 */
		if (null != m_retryCookie) {
			/*
			 * - Including a "cookie" extension if one was provided in the HelloRetryRequest.
			 */
			TlsExtensionsUtilities.AddCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions), m_retryCookie);
			this.m_retryCookie = null;
		}
		/*
		 * - Updating the "pre_shared_key" extension if present by recomputing the "obfuscated_ticket_age"
		 * and binder values and (optionally) removing any PSKs which are incompatible with the server's
		 * indicated cipher suite.
		 */
		if (null != clientBinders) {
			this.clientBinders = TlsUtilities.AddPreSharedKeyToClientHelloRetry(tlsClientContext, clientBinders, clientHelloExtensions);
			if (null == clientBinders) {
				m_tlsClient.NotifySelectedPsk(null);
			}
		}
		/*
		 * RFC 9846 4.3.8. [..] when sending the new ClientHello, the client MUST replace the
		 * original "key_share" extension with one containing only a new KeyShareEntry for the group
		 * indicated in the selected_group field of the triggering HelloRetryRequest.
		 *
		 * RFC 9846 4.2.2. "If a "key_share" extension was supplied in the HelloRetryRequest, replacing the
		 * list of shares with a list containing a single KeyShareEntry from the indicated group" - so after
		 * a HelloRetryRequest without one (the cookie exchange) the original shares, and their agreements,
		 * are kept as they are.
		 */
		if (m_retryGroup >= 0) {
			clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_key_share);
			this.m_clientAgreements = TlsUtilities.AddKeyShareToClientHelloRetry(tlsClientContext, clientHelloExtensions, m_retryGroup);
		}
		/*
		 * TODO[tls13] Optionally adding, removing, or changing the length of the "padding"
		 * extension [RFC7685].
		 */
		// See RFC 8446 D.4.
		{
			recordStream.SetIgnoreChangeCipherSpec(true);
			/*
			 * TODO[tls13] If offering early_data, the record is placed immediately after the first
			 * ClientHello.
			 */
			SendChangeCipherSpecMessage();
		}
		SendClientHelloMessage();
	}

	protected virtual void SendCertificateVerifyMessage(DigitallySigned certificateVerify) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate_verify);
		certificateVerify.Encode(message);
		message.Send(this);
	}

	protected virtual void SendClientHello() {
		SecurityParameters securityParameters = tlsClientContext.GetSecurityParametersHandshake();
		ProtocolVersion[] supportedVersions = m_tlsClient.GetProtocolVersions();
		if (!securityParameters.IsRenegotiating()) {
			if (ProtocolVersion.Contains(supportedVersions, ProtocolVersion.SSLv3)) {
				// TODO[tls13] Prevent offering SSLv3 AND TLSv13?
				recordStream.SetWriteVersion(ProtocolVersion.SSLv3);
			}
			else {
				recordStream.SetWriteVersion(ProtocolVersion.TLSv10);
			}
		}
		ProtocolVersion earliestVersion = ProtocolVersion.GetEarliestTls(supportedVersions);
		ProtocolVersion latestVersion = ProtocolVersion.GetLatestTls(supportedVersions);
		if (!ProtocolVersion.IsSupportedTLSVersionClient(latestVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		tlsClientContext.SetClientVersion(latestVersion);
		tlsClientContext.SetClientSupportedVersions(supportedVersions);
		bool offeringTLSv12Minus = ProtocolVersion.TLSv12.IsEqualOrLaterVersionOf(earliestVersion);
		bool offeringTLSv13Plus = ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(latestVersion);
		{
			bool useGMTUnixTime = !offeringTLSv13Plus && m_tlsClient.ShouldUseGmtUnixTime();
			securityParameters.clientRandom = TlsProtocol.CreateRandomBlock(useGMTUnixTime, tlsClientContext);
		}
		TlsSession sessionToResume = offeringTLSv12Minus ? m_tlsClient.GetSessionToResume() : null;
		// NOTE: Client is free to modify the cipher suites up until getSessionToResume
		int[] offeredCipherSuites = m_tlsClient.GetCipherSuites();
		bool fallback = m_tlsClient.IsFallback();
		this.m_clientExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(m_tlsClient.GetClientExtensions(), (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
		bool shouldUseEMS = m_tlsClient.ShouldUseExtendedMasterSecret();
		EstablishSession(sessionToResume);
		byte[] legacy_session_id = TlsUtilities.GetSessionID(m_tlsSession);
		if (legacy_session_id.Length > 0) {
			if (!Arrays.Contains(offeredCipherSuites, m_sessionParameters.CipherSuite)) {
				legacy_session_id = TlsUtilities.EmptyBytes;
			}
		}
		ProtocolVersion sessionVersion = null;
		if (legacy_session_id.Length > 0) {
			sessionVersion = m_sessionParameters.NegotiatedVersion;
			if (!ProtocolVersion.Contains(supportedVersions, sessionVersion)) {
				legacy_session_id = TlsUtilities.EmptyBytes;
			}
		}
		if (legacy_session_id.Length > 0 && TlsUtilities.IsExtendedMasterSecretOptional(sessionVersion)) {
			if (shouldUseEMS) {
				if (!m_sessionParameters.IsExtendedMasterSecret && !m_tlsClient.AllowLegacyResumption()) {
					legacy_session_id = TlsUtilities.EmptyBytes;
				}
			}
			else {
				if (m_sessionParameters.IsExtendedMasterSecret) {
					legacy_session_id = TlsUtilities.EmptyBytes;
				}
			}
		}
		if (legacy_session_id.Length < 1) {
			CancelSession();
		}
		m_tlsClient.NotifySessionToResume(m_tlsSession);
		ProtocolVersion legacy_version = latestVersion;
		if (offeringTLSv13Plus) {
			legacy_version = ProtocolVersion.TLSv12;
			TlsExtensionsUtilities.AddSupportedVersionsExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions), supportedVersions);
			/*
			 * RFC 8446 4.1.2. In compatibility mode [..], this field MUST be non-empty, so a client
			 * not offering a pre-TLS 1.3 session MUST generate a new 32-byte value.
			 */
			if (legacy_session_id.Length < 1 && m_tlsClient.ShouldUseCompatibilityMode()) {
				legacy_session_id = tlsClientContext.NonceGenerator.GenerateNonce(32);
			}
		}
		tlsClientContext.SetRsaPreMasterSecretVersion(legacy_version);
		securityParameters.clientServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions)), (Vector<object>)null);
		if (TlsUtilities.IsSignatureAlgorithmsExtensionAllowed(latestVersion)) {
			TlsUtilities.EstablishClientSigAlgs(securityParameters, m_clientExtensions);
		}
		securityParameters.clientSupportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
		this.clientBinders = TlsUtilities.AddPreSharedKeyToClientHello(tlsClientContext, m_tlsClient, m_clientExtensions, offeredCipherSuites);
		// TODO[tls13-psk] Perhaps don't add key_share if external PSK(s) offered and 'psk_dhe_ke' not offered
		this.m_clientAgreements = TlsUtilities.AddKeyShareToClientHello(tlsClientContext, m_tlsClient, m_clientExtensions);
		if (shouldUseEMS && TlsUtilities.IsExtendedMasterSecretOptional(supportedVersions)) {
			TlsExtensionsUtilities.AddExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(this.m_clientExtensions));
		}
		else {
			this.m_clientExtensions.Remove(TlsExtensionsUtilities.EXT_extended_master_secret);
		}
		if (securityParameters.IsRenegotiating()) {
			/*
			 * RFC 5746 3.5. Client Behavior: Secure Renegotiation
			 *
			 * This text applies if the connection's "secure_renegotiation" flag is set to TRUE.
			 */
			if (!securityParameters.IsSecureRenegotiation) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "Renegotiation requires secure_renegotiation");
			}
			/*
			 * The client MUST include the "renegotiation_info" extension in the ClientHello,
			 * containing the saved client_verify_data. The SCSV MUST NOT be included.
			 */
			if (Arrays.Contains(offeredCipherSuites, CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV)) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "Renegotiation cannot use TLS_EMPTY_RENEGOTIATION_INFO_SCSV");
			}
			SecurityParameters saved = tlsClientContext.GetSecurityParametersConnection();
			this.m_clientExtensions.Put(TlsProtocol.EXT_RenegotiationInfo, TlsProtocol.CreateRenegotiationInfo(saved.LocalVerifyData));
		}
		else if (offeringTLSv12Minus) {
			/*
			 * RFC 5746 3.4. Client Behavior: Initial Handshake (both full and session-resumption)
			 */
			/*
			 * The client MUST include either an empty "renegotiation_info" extension, or the
			 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV signaling cipher suite value in the ClientHello.
			 * Including both is NOT RECOMMENDED.
			 */
			bool noRenegExt = !TlsUtilities.HasExtension(m_clientExtensions, TlsProtocol.EXT_RenegotiationInfo);
			bool noRenegSCSV = !Arrays.Contains(offeredCipherSuites, CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
			if (noRenegExt && noRenegSCSV) {
				offeredCipherSuites = Arrays.Append(offeredCipherSuites, CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
			}
		}
		/*
		 * (Fallback SCSV)
		 * RFC 7507 4. If a client sends a ClientHello.client_version containing a lower value
		 * than the latest (highest-valued) version supported by the client, it SHOULD include
		 * the TLS_FALLBACK_SCSV cipher suite value in ClientHello.cipher_suites [..]. (The
		 * client SHOULD put TLS_FALLBACK_SCSV after all cipher suites that it actually intends
		 * to negotiate.)
		 */
		if (fallback && !Arrays.Contains(offeredCipherSuites, CipherSuite.TLS_FALLBACK_SCSV)) {
			offeredCipherSuites = Arrays.Append(offeredCipherSuites, CipherSuite.TLS_FALLBACK_SCSV);
		}
		int bindersSize = null == clientBinders ? 0 : clientBinders.m_bindersSize;
		this.m_clientHello = new ClientHello(legacy_version, securityParameters.ClientRandom, legacy_session_id, null, offeredCipherSuites, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions), bindersSize);
		SendClientHelloMessage();
	}

	protected virtual void SendClientHelloMessage() {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.client_hello);
		m_clientHello.Encode(tlsClientContext, message);
		message.PrepareClientHello(handshakeHash, m_clientHello.BindersSize);
		if (null != clientBinders) {
			// TLS over TCP, so the binders use the TLS 1.3 label prefix
			OfferedPsks.EncodeBinders(message, tlsClientContext.Crypto, handshakeHash, clientBinders, false);
		}
		message.SendClientHello(this, handshakeHash, m_clientHello.BindersSize);
	}

	protected virtual void SendClientKeyExchange() {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.client_key_exchange);
		m_keyExchange.GenerateClientKeyExchange(message);
		message.Send(this);
	}

	protected virtual void Skip13CertificateRequest() {
		this.m_certificateRequest = null;
	}

	protected virtual void Skip13ServerCertificate() {
		if (!selectedPSK13) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		this.m_authentication = TlsUtilities.Skip13ServerCertificate(tlsClientContext);
	}
}
