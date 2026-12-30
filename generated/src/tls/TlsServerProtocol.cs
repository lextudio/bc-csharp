namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

public partial class TlsServerProtocol : TlsProtocol {
	protected TlsServer m_tlsServer = null;

	internal TlsServerContextImpl tlsServerContext = null;

	protected int[] m_offeredCipherSuites = null;

	protected TlsKeyExchange m_keyExchange = null;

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
	public TlsServerProtocol() {
	}

	/*
	 * Constructor for blocking mode.
	 * @param input The stream of data from the client
	 * @param output The stream of data to the client
	 */
	public TlsServerProtocol(System.IO.Stream input, System.IO.Stream output) : base(Org.BouncyCastle.Sharpen.InputStream.From(input), Org.BouncyCastle.Sharpen.OutputStream.From(output)) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
	}

	/*
	 * Receives a TLS handshake in the role of server.<br>
	 * <br>
	 * In blocking mode, this will not return until the handshake is complete.
	 * In non-blocking mode, use {@link TlsPeer#notifyHandshakeComplete()} to
	 * receive a callback when the handshake is complete.
	 *
	 * @param tlsServer
	 * @throws IOException If in blocking mode and handshake was not successful.
	 */
	public virtual void Accept(TlsServer tlsServer) {
		if (tlsServer == null) {
			throw new System.ArgumentException("'tlsServer' cannot be null");
		}
		if (this.m_tlsServer != null) {
			throw new System.InvalidOperationException("'accept' can only be called once");
		}
		this.m_tlsServer = tlsServer;
		this.tlsServerContext = new TlsServerContextImpl(tlsServer.Crypto);
		tlsServer.Init(tlsServerContext);
		tlsServer.NotifyCloseHandle(this);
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
	//            sendHelloRequestMessage();
	//        }
	//        return allowed;
	//    }
	protected override void CleanupHandshake() {
		base.CleanupHandshake();
		this.m_offeredCipherSuites = null;
		this.m_keyExchange = null;
		this.m_certificateRequest = null;
	}

	protected virtual bool ExpectCertificateVerifyMessage() {
		if (null == m_certificateRequest) {
			return false;
		}
		Certificate clientCertificate = tlsServerContext.GetSecurityParametersHandshake().PeerCertificate;
		return null != clientCertificate && !clientCertificate.IsEmpty && (null == m_keyExchange || m_keyExchange.RequiresCertificateVerify);
	}

	protected virtual ServerHello Generate13HelloRetryRequest(ClientHello clientHello) {
		// TODO[tls13] In future there might be other reasons for a HelloRetryRequest.
		if (m_retryGroup < 0) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		SecurityParameters securityParameters = tlsServerContext.GetSecurityParametersHandshake();
		ProtocolVersion serverVersion = securityParameters.NegotiatedVersion;
		Hashtable<object, object> serverHelloExtensions = new Hashtable<object, object>();
		TlsExtensionsUtilities.AddSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverVersion);
		if (m_retryGroup >= 0) {
			TlsExtensionsUtilities.AddKeyShareHelloRetryRequest(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), m_retryGroup);
		}
		if (null != m_retryCookie) {
			TlsExtensionsUtilities.AddCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), m_retryCookie);
		}
		TlsUtilities.CheckExtensionData13(serverHelloExtensions, HandshakeType.hello_retry_request, AlertDescription.internal_error);
		return new ServerHello(clientHello.SessionID, securityParameters.CipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
	}

	protected virtual ServerHello Generate13ServerHello(ClientHello clientHello, HandshakeMessageInput clientHelloMessage, bool afterHelloRetryRequest) {
		SecurityParameters securityParameters = tlsServerContext.GetSecurityParametersHandshake();
		if (securityParameters.IsRenegotiating()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		byte[] legacy_session_id = clientHello.SessionID;
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null);
		if (null == clientHelloExtensions) {
			throw new TlsFatalAlert(AlertDescription.missing_extension);
		}
		ProtocolVersion serverVersion = securityParameters.NegotiatedVersion;
		TlsCrypto crypto = tlsServerContext.Crypto;
		// NOTE: Will only select for psk_dhe_ke
		OfferedPsks.SelectedConfig selectedPSK = TlsUtilities.SelectPreSharedKey(tlsServerContext, m_tlsServer, clientHelloExtensions, clientHelloMessage, handshakeHash, afterHelloRetryRequest);
		Vector<object> clientShares = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetKeyShareClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions)), (Vector<object>)null);
		KeyShareEntry clientShare;
		if (afterHelloRetryRequest) {
			if (m_retryGroup < 0) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			if (null == selectedPSK) {
				/*
				 * RFC 8446 4.2.3. If a server is authenticating via a certificate and the client has
				 * not sent a "signature_algorithms" extension, then the server MUST abort the handshake
				 * with a "missing_extension" alert.
				 */
				if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null)) {
					throw new TlsFatalAlert(AlertDescription.missing_extension);
				}
			}
			else {
				// TODO[tls13] Maybe filter the offered PSKs by PRF algorithm before server selection instead
				if (selectedPSK.m_psk.PrfAlgorithm != securityParameters.GetPRFAlgorithm()) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
			}
			/*
			 * TODO[tls13] Confirm fields in the ClientHello haven't changed
			 *
			 * RFC 8446 4.1.2 [..] when the server has responded to its ClientHello with a
			 * HelloRetryRequest [..] the client MUST send the same ClientHello without
			 * modification, except as follows: [key_share, early_data, cookie, pre_shared_key,
			 * padding].
			 */
			byte[] cookie = TlsExtensionsUtilities.GetCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			if (!Arrays.AreEqual(m_retryCookie, cookie)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			this.m_retryCookie = null;
			clientShare = TlsUtilities.GetRetryKeyShare(clientShares, m_retryGroup);
			if (null == clientShare) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		else {
			{
				securityParameters.serverRandom = TlsProtocol.CreateRandomBlock(false, tlsServerContext);
				if (!serverVersion.Equals(ProtocolVersion.GetLatestTls(m_tlsServer.GetProtocolVersions()))) {
					TlsUtilities.WriteDowngradeMarker(serverVersion, securityParameters.ServerRandom);
				}
			}
			this.m_clientExtensions = clientHelloExtensions;
			securityParameters.secureRenegotiation = false;
			// NOTE: Validates the padding extension data, if present
			TlsExtensionsUtilities.GetPaddingExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			securityParameters.clientServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions)), (Vector<object>)null);
			TlsUtilities.EstablishClientSigAlgs(securityParameters, clientHelloExtensions);
			/*
			 * RFC 8446 4.2.3. If a server is authenticating via a certificate and the client has
			 * not sent a "signature_algorithms" extension, then the server MUST abort the handshake
			 * with a "missing_extension" alert.
			 */
			if (null == selectedPSK && null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null)) {
				throw new TlsFatalAlert(AlertDescription.missing_extension);
			}
			m_tlsServer.ProcessClientExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			/*
			 * NOTE: Currently no server support for session resumption
			 *
			 * If adding support, ensure securityParameters.tlsUnique is set to the localVerifyData, but
			 * ONLY when extended_master_secret has been negotiated (otherwise NULL).
			 */
			{
				// TODO[tls13] Resumption/PSK
				securityParameters.resumedSession = false;
				this.m_tlsSession = TlsUtilities.ImportSession(TlsUtilities.EmptyBytes, null);
				this.m_sessionParameters = null;
				this.m_sessionMasterSecret = null;
			}
			securityParameters.sessionID = m_tlsSession.SessionID;
			m_tlsServer.NotifySession(m_tlsSession);
			TlsUtilities.NegotiatedVersionTLSServer(tlsServerContext);
			{
				// TODO[tls13] Constrain selection when PSK selected
				int cipherSuite = m_tlsServer.GetSelectedCipherSuite();
				if (!TlsUtilities.IsValidCipherSuiteSelection(m_offeredCipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, serverVersion)) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			}
			int[] clientSupportedGroups = securityParameters.ClientSupportedGroups;
			int[] serverSupportedGroups = securityParameters.ServerSupportedGroups;
			bool useServerOrder = m_tlsServer.PreferLocalSupportedGroups();
			int selectedGroup = TlsUtilities.SelectKeyShareGroup(crypto, serverVersion, clientSupportedGroups, serverSupportedGroups, useServerOrder);
			if (selectedGroup < 0) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			securityParameters.negotiatedGroup = selectedGroup;
			clientShare = TlsUtilities.FindEarlyKeyShare(clientShares, selectedGroup);
			if (null == clientShare) {
				this.m_retryGroup = selectedGroup;
				this.m_retryCookie = tlsServerContext.NonceGenerator.GenerateNonce(16);
				return Generate13HelloRetryRequest(clientHello);
			}
		}
		Hashtable<object, object> serverHelloExtensions = new Hashtable<object, object>();
		Hashtable<object, object> serverEncryptedExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(m_tlsServer.GetServerExtensions(), (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
		m_tlsServer.GetServerExtensionsForConnection(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions));
		/*
		 * RFC 8446 4.2.7. As of TLS 1.3, servers are permitted to send the "supported_groups" extension to
		 * the client. [..] If the server has a group it prefers to the ones in the "key_share" extension
		 * but is still willing to accept the ClientHello, it SHOULD send "supported_groups" to update the
		 * client's view of its preferences; this extension SHOULD contain all groups the server supports,
		 * regardless of whether they are currently supported by the client.
		 */
		if (!afterHelloRetryRequest) {
			int[] serverSupportedGroups = securityParameters.ServerSupportedGroups;
			if (!TlsUtilities.IsNullOrEmpty(serverSupportedGroups) && serverSupportedGroups[0] != securityParameters.NegotiatedGroup && !serverEncryptedExtensions.ContainsKey(TlsExtensionsUtilities.EXT_supported_groups)) {
				TlsExtensionsUtilities.AddSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions), serverSupportedGroups);
			}
		}
		ProtocolVersion serverLegacyVersion = ProtocolVersion.TLSv12;
		TlsExtensionsUtilities.AddSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverVersion);
		/*
		 * RFC 8446 Appendix D. Because TLS 1.3 always hashes in the transcript up to the server
		 * Finished, implementations which support both TLS 1.3 and earlier versions SHOULD indicate
		 * the use of the Extended Master Secret extension in their APIs whenever TLS 1.3 is used.
		 */
		securityParameters.extendedMasterSecret = true;
		/*
		 * RFC 7301 3.1. When session resumption or session tickets [...] are used, the previous
		 * contents of this extension are irrelevant, and only the values in the new handshake
		 * messages are considered.
		 */
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions));
		securityParameters.applicationProtocolSet = true;
		if (!serverEncryptedExtensions.IsEmpty()) {
			securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(securityParameters.IsResumedSession ? null : clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
			if (!securityParameters.IsResumedSession) {
				securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension13(crypto, clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
				securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension13(crypto, clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
			}
		}
		securityParameters.encryptThenMAC = false;
		securityParameters.truncatedHMac = false;
		/*
		 * RFC 8446 4.4.2.1. OCSP information is carried in an extension of the CertificateEntry the
		 * certificate it answers for is in, so there is nothing to echo here and nothing to send as a
		 * "certificate_status" message; a version of 1 records only that the client asked, which is
		 * what getCertificateStatus() consults when the Certificate message is assembled.
		 * "status_request_v2" is not honoured at all - RFC 8446 sec. 4.2.1 leaves it out of TLS 1.3.
		 */
		securityParameters.statusRequestVersion = clientHelloExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
		this.m_expectSessionTicket = false;
		TlsSecret pskEarlySecret = null;
		if (null != selectedPSK) {
			pskEarlySecret = selectedPSK.m_earlySecret;
			this.selectedPSK13 = true;
			TlsExtensionsUtilities.AddPreSharedKeyServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), selectedPSK.m_index);
		}
		TlsSecret sharedSecret;
		{
			int negotiatedGroup = securityParameters.NegotiatedGroup;
			if (clientShare.NamedGroup != negotiatedGroup) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			TlsAgreement agreement = TlsUtilities.CreateKeyShare(crypto, negotiatedGroup, true);
			if (agreement == null) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			agreement.ReceivePeerValue(clientShare.KeyExchange);
			byte[] key_exchange = agreement.GenerateEphemeral();
			KeyShareEntry serverShare = new KeyShareEntry(negotiatedGroup, key_exchange);
			TlsExtensionsUtilities.AddKeyShareServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverShare);
			sharedSecret = agreement.CalculateSecret();
		}
		TlsUtilities.Establish13PhaseSecrets(tlsServerContext, pskEarlySecret, sharedSecret);
		this.m_serverExtensions = serverEncryptedExtensions;
		ApplyMaxFragmentLengthExtension(securityParameters.MaxFragmentLength);
		TlsUtilities.CheckExtensionData13(serverHelloExtensions, HandshakeType.server_hello, AlertDescription.internal_error);
		return new ServerHello(serverLegacyVersion, securityParameters.ServerRandom, legacy_session_id, securityParameters.CipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
	}

	protected virtual ServerHello GenerateServerHello(ClientHello clientHello, HandshakeMessageInput clientHelloMessage) {
		ProtocolVersion clientLegacyVersion = clientHello.Version;
		if (!clientLegacyVersion.IsTls) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		this.m_offeredCipherSuites = clientHello.CipherSuites;
		SecurityParameters securityParameters = tlsServerContext.GetSecurityParametersHandshake();
		tlsServerContext.SetClientSupportedVersions(TlsExtensionsUtilities.GetSupportedVersionsExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null))));
		ProtocolVersion clientVersion = clientLegacyVersion;
		if (null == tlsServerContext.ClientSupportedVersions) {
			if (clientVersion.IsLaterVersionOf(ProtocolVersion.TLSv12)) {
				clientVersion = ProtocolVersion.TLSv12;
			}
			tlsServerContext.SetClientSupportedVersions(clientVersion.DownTo(ProtocolVersion.SSLv3));
		}
		else {
			clientVersion = ProtocolVersion.GetLatestTls(tlsServerContext.ClientSupportedVersions);
		}
		// Set the legacy_record_version to use for early alerts
		recordStream.SetWriteVersion(clientVersion);
		if (!ProtocolVersion.SERVER_EARLIEST_SUPPORTED_TLS.IsEqualOrEarlierVersionOf(clientVersion)) {
			throw new TlsFatalAlert(AlertDescription.protocol_version);
		}
		if (securityParameters.IsRenegotiating()) {
			// Check that this is either the originally offered version or the negotiated version
			if (!clientVersion.Equals(tlsServerContext.ClientVersion) && !clientVersion.Equals(tlsServerContext.ServerVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		else {
			tlsServerContext.SetClientVersion(clientVersion);
		}
		m_tlsServer.NotifyClientVersion(tlsServerContext.ClientVersion);
		securityParameters.clientRandom = clientHello.Random;
		m_tlsServer.NotifyFallback(Arrays.Contains(m_offeredCipherSuites, CipherSuite.TLS_FALLBACK_SCSV));
		m_tlsServer.NotifyOfferedCipherSuites(m_offeredCipherSuites);
		// TODO[tls13] Negotiate cipher suite first?
		ProtocolVersion serverVersion;
		if (securityParameters.IsRenegotiating()) {
			// Always select the negotiated version from the initial handshake
			serverVersion = tlsServerContext.ServerVersion;
		}
		else {
			serverVersion = m_tlsServer.GetServerVersion();
			if (!ProtocolVersion.Contains(tlsServerContext.ClientSupportedVersions, serverVersion)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			securityParameters.m_negotiatedVersion = serverVersion;
		}
		securityParameters.clientSupportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null)));
		securityParameters.serverSupportedGroups = m_tlsServer.GetSupportedGroups();
		if (ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(serverVersion)) {
			// See RFC 8446 D.4.
			recordStream.SetIgnoreChangeCipherSpec(true);
			recordStream.SetWriteVersion(ProtocolVersion.TLSv12);
			return Generate13ServerHello(clientHello, clientHelloMessage, false);
		}
		recordStream.SetWriteVersion(serverVersion);
		{
			bool useGMTUnixTime = m_tlsServer.ShouldUseGmtUnixTime();
			securityParameters.serverRandom = TlsProtocol.CreateRandomBlock(useGMTUnixTime, tlsServerContext);
			if (!serverVersion.Equals(ProtocolVersion.GetLatestTls(m_tlsServer.GetProtocolVersions()))) {
				TlsUtilities.WriteDowngradeMarker(serverVersion, securityParameters.ServerRandom);
			}
		}
		this.m_clientExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null);
		byte[] clientRenegExtData = TlsUtilities.GetExtensionData(m_clientExtensions, TlsProtocol.EXT_RenegotiationInfo);
		if (securityParameters.IsRenegotiating()) {
			/*
			 * RFC 5746 3.7. Server Behavior: Secure Renegotiation
			 *
			 * This text applies if the connection's "secure_renegotiation" flag is set to TRUE.
			 */
			if (!securityParameters.IsSecureRenegotiation) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			/*
			 * When a ClientHello is received, the server MUST verify that it does not contain the
			 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV SCSV. If the SCSV is present, the server MUST abort
			 * the handshake.
			 */
			if (Arrays.Contains(m_offeredCipherSuites, CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV)) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			/*
			 * The server MUST verify that the "renegotiation_info" extension is present; if it is
			 * not, the server MUST abort the handshake.
			 */
			if (null == clientRenegExtData) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			/*
			 * The server MUST verify that the value of the "renegotiated_connection" field is equal
			 * to the saved client_verify_data value; if it is not, the server MUST abort the
			 * handshake.
			 */
			SecurityParameters saved = tlsServerContext.GetSecurityParametersConnection();
			byte[] reneg_conn_info = saved.PeerVerifyData;
			if (!Arrays.ConstantTimeAreEqual(clientRenegExtData, TlsProtocol.CreateRenegotiationInfo(reneg_conn_info))) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
		}
		else {
			/*
			 * RFC 5746 3.6. Server Behavior: Initial Handshake (both full and session-resumption)
			 */
			/*
			 * RFC 5746 3.4. The client MUST include either an empty "renegotiation_info" extension,
			 * or the TLS_EMPTY_RENEGOTIATION_INFO_SCSV signaling cipher suite value in the
			 * ClientHello. Including both is NOT RECOMMENDED.
			 */
			/*
			 * When a ClientHello is received, the server MUST check if it includes the
			 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV SCSV. If it does, set the secure_renegotiation flag
			 * to TRUE.
			 */
			if (Arrays.Contains(m_offeredCipherSuites, CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV)) {
				securityParameters.secureRenegotiation = true;
			}
			/*
			 * The server MUST check if the "renegotiation_info" extension is included in the
			 * ClientHello.
			 */
			if (clientRenegExtData != null) {
				/*
				 * If the extension is present, set secure_renegotiation flag to TRUE. The
				 * server MUST then verify that the length of the "renegotiated_connection"
				 * field is zero, and if it is not, MUST abort the handshake.
				 */
				securityParameters.secureRenegotiation = true;
				if (!Arrays.ConstantTimeAreEqual(clientRenegExtData, TlsProtocol.CreateRenegotiationInfo(TlsUtilities.EmptyBytes))) {
					throw new TlsFatalAlert(AlertDescription.handshake_failure);
				}
			}
		}
		m_tlsServer.NotifySecureRenegotiation(securityParameters.IsSecureRenegotiation);
		if (m_clientExtensions != null) {
			// NOTE: Validates the padding extension data, if present
			TlsExtensionsUtilities.GetPaddingExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
			securityParameters.clientServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions)), (Vector<object>)null);
			/*
			 * RFC 5246 7.4.1.4.1. Note: this extension is not meaningful for TLS versions prior
			 * to 1.2. Clients MUST NOT offer it if they are offering prior versions.
			 */
			if (TlsUtilities.IsSignatureAlgorithmsExtensionAllowed(clientVersion)) {
				TlsUtilities.EstablishClientSigAlgs(securityParameters, m_clientExtensions);
			}
			securityParameters.clientSupportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
			m_tlsServer.ProcessClientExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
		}
		TlsSession sessionToResume = m_tlsServer.GetSessionToResume(clientHello.SessionID);
		bool resumedSession = EstablishSession(sessionToResume);
		if (resumedSession && !serverVersion.Equals(m_sessionParameters.NegotiatedVersion)) {
			resumedSession = false;
		}
		// TODO Check the session cipher suite is selectable by the same rules that getSelectedCipherSuite uses
		// TODO Check the resumed session has a peer certificate if we NEED client-auth
		// extended_master_secret
		{
			bool negotiateEMS = false;
			if (TlsUtilities.IsExtendedMasterSecretOptional(serverVersion) && m_tlsServer.ShouldUseExtendedMasterSecret()) {
				if (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions))) {
					negotiateEMS = true;
				}
				else if (m_tlsServer.RequiresExtendedMasterSecret()) {
					throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required");
				}
				else if (resumedSession) {
					if (m_sessionParameters.IsExtendedMasterSecret) {
						throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required for EMS session resumption");
					}
					if (!m_tlsServer.AllowLegacyResumption()) {
						throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required for legacy session resumption");
					}
				}
			}
			if (resumedSession && negotiateEMS != m_sessionParameters.IsExtendedMasterSecret) {
				resumedSession = false;
			}
			securityParameters.extendedMasterSecret = negotiateEMS;
		}
		if (!resumedSession) {
			CancelSession();
			byte[] newSessionID = m_tlsServer.GetNewSessionID();
			if (null == newSessionID) {
				newSessionID = TlsUtilities.EmptyBytes;
			}
			this.m_tlsSession = TlsUtilities.ImportSession(newSessionID, null);
		}
		securityParameters.resumedSession = resumedSession;
		securityParameters.sessionID = m_tlsSession.SessionID;
		m_tlsServer.NotifySession(m_tlsSession);
		TlsUtilities.NegotiatedVersionTLSServer(tlsServerContext);
		{
			int cipherSuite = resumedSession ? m_sessionParameters.CipherSuite : m_tlsServer.GetSelectedCipherSuite();
			if (!TlsUtilities.IsValidCipherSuiteSelection(m_offeredCipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, serverVersion)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
		}
		tlsServerContext.SetRsaPreMasterSecretVersion(clientLegacyVersion);
		{
			Hashtable<object, object> sessionServerExtensions = resumedSession ? Org.BouncyCastle.Sharpen.NetCollections.From(m_sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null) : Org.BouncyCastle.Sharpen.NetCollections.From(m_tlsServer.GetServerExtensions(), (Hashtable<object, object>)null);
			this.m_serverExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions)), (Hashtable<object, object>)null);
			if (resumedSession) {
				TlsExtensionsUtilities.RemoveStatusRequestExtensions(this.m_serverExtensions);
			}
		}
		m_tlsServer.GetServerExtensionsForConnection(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		if (securityParameters.IsRenegotiating()) {
			/*
			 * The server MUST include a "renegotiation_info" extension containing the saved
			 * client_verify_data and server_verify_data in the ServerHello.
			 */
			if (!securityParameters.IsSecureRenegotiation) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			SecurityParameters saved = tlsServerContext.GetSecurityParametersConnection();
			byte[] reneg_conn_info = TlsUtilities.Concat(saved.PeerVerifyData, saved.LocalVerifyData);
			this.m_serverExtensions.Put(TlsProtocol.EXT_RenegotiationInfo, TlsProtocol.CreateRenegotiationInfo(reneg_conn_info));
		}
		else {
			/*
			 * RFC 5746 3.6. Server Behavior: Initial Handshake (both full and session-resumption)
			 */
			if (securityParameters.IsSecureRenegotiation) {
				bool noRenegExt = !TlsUtilities.HasExtension(this.m_serverExtensions, TlsProtocol.EXT_RenegotiationInfo);
				if (noRenegExt) {
					/*
					 * Note that sending a "renegotiation_info" extension in response to a ClientHello
					 * containing only the SCSV is an explicit exception to the prohibition in RFC 5246,
					 * Section 7.4.1.4, on the server sending unsolicited extensions and is only allowed
					 * because the client is signaling its willingness to receive the extension via the
					 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV SCSV.
					 */
					/*
					 * If the secure_renegotiation flag is set to TRUE, the server MUST include an empty
					 * "renegotiation_info" extension in the ServerHello message.
					 */
					this.m_serverExtensions.Put(TlsProtocol.EXT_RenegotiationInfo, TlsProtocol.CreateRenegotiationInfo(TlsUtilities.EmptyBytes));
				}
			}
		}
		if (securityParameters.IsExtendedMasterSecret) {
			TlsExtensionsUtilities.AddExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		}
		else {
			m_serverExtensions.Remove(TlsExtensionsUtilities.EXT_extended_master_secret);
		}
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		securityParameters.applicationProtocolSet = true;
		if (!this.m_serverExtensions.IsEmpty()) {
			securityParameters.encryptThenMAC = TlsExtensionsUtilities.HasEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
			securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(resumedSession ? null : m_clientExtensions, m_serverExtensions, AlertDescription.internal_error);
			securityParameters.truncatedHMac = TlsExtensionsUtilities.HasTruncatedHmacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
			if (!resumedSession) {
				if (TlsUtilities.HasExpectedEmptyExtensionData(m_serverExtensions, TlsExtensionsUtilities.EXT_status_request_v2, AlertDescription.internal_error)) {
					securityParameters.statusRequestVersion = 2;
				}
				else if (TlsUtilities.HasExpectedEmptyExtensionData(m_serverExtensions, TlsExtensionsUtilities.EXT_status_request, AlertDescription.internal_error)) {
					securityParameters.statusRequestVersion = 1;
				}
				TlsCrypto crypto = tlsServerContext.Crypto;
				securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension(crypto, m_clientExtensions, m_serverExtensions, AlertDescription.internal_error);
				securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension(crypto, m_clientExtensions, m_serverExtensions, AlertDescription.internal_error);
				this.m_expectSessionTicket = TlsUtilities.HasExpectedEmptyExtensionData(m_serverExtensions, TlsProtocol.EXT_SessionTicket, AlertDescription.internal_error);
			}
		}
		ApplyMaxFragmentLengthExtension(securityParameters.MaxFragmentLength);
		return new ServerHello(serverVersion, securityParameters.ServerRandom, securityParameters.SessionID, securityParameters.CipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
	}

	protected override TlsContext Context {
		get {
			return tlsServerContext;
		}
	}

	internal override AbstractTlsContext GetContextAdmin() {
		return tlsServerContext;
	}

	protected override TlsPeer Peer {
		get {
			return m_tlsServer;
		}
	}

	protected virtual void Handle13HandshakeMessage(short type, HandshakeMessageInput buf) {
		if (!IsTlsV13ConnectionState()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * TODO[tls13] Abbreviated handshakes (PSK resumption)
		 *
		 * NOTE: No CertificateRequest, Certificate, CertificateVerify messages, but client
		 * might now send EndOfEarlyData after receiving server Finished message.
		 */
		switch (type) {
		case HandshakeType.certificate:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_FINISHED:
					{
						Receive13ClientCertificate(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE;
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
				case TlsProtocol.CS_CLIENT_CERTIFICATE:
					{
						Receive13ClientCertificateVerify(buf);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.client_hello:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_START:
					{
						// NOTE: Legacy handler should be dispatching initial ClientHello.
						throw new TlsFatalAlert(AlertDescription.internal_error);
					}
				case TlsProtocol.CS_SERVER_HELLO_RETRY_REQUEST:
					{
						ClientHello clientHelloRetry = ReceiveClientHelloMessage(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_HELLO_RETRY;
						ServerHello serverHello = Generate13ServerHello(clientHelloRetry, buf, true);
						SendServerHelloMessage(serverHello);
						this.connection_state = TlsProtocol.CS_SERVER_HELLO;
						Send13ServerHelloCoda(serverHello, true);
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
				case TlsProtocol.CS_SERVER_FINISHED:
					{
						Skip13ClientCertificate();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_CERTIFICATE;
				case TlsProtocol.CS_CLIENT_CERTIFICATE:
					{
						Skip13ClientCertificateVerify();
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
				case TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY:
					{
						Receive13ClientFinished(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
						// See RFC 8446 D.4.
						recordStream.SetIgnoreChangeCipherSpec(false);
						// NOTE: Completes the switch to application-data phase (server entered after CS_SERVER_FINISHED).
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
		case HandshakeType.certificate_request:
		case HandshakeType.certificate_status:
		case HandshakeType.certificate_url:
		case HandshakeType.client_key_exchange:
		case HandshakeType.compressed_certificate:
		case HandshakeType.encrypted_extensions:
		case HandshakeType.end_of_early_data:
		case HandshakeType.hello_request:
		case HandshakeType.hello_verify_request:
		case HandshakeType.message_hash:
		case HandshakeType.new_session_ticket:
		case HandshakeType.server_hello:
		case HandshakeType.server_hello_done:
		case HandshakeType.server_key_exchange:
		case HandshakeType.supplemental_data:
		default:
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected override void HandleHandshakeMessage(short type, HandshakeMessageInput buf) {
		SecurityParameters securityParameters = tlsServerContext.SecurityParameters;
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
		if (securityParameters.IsResumedSession && type != HandshakeType.client_hello) {
			if (type != HandshakeType.finished || this.connection_state != TlsProtocol.CS_SERVER_FINISHED) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			ProcessFinishedMessage(buf);
			this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
			CompleteHandshake();
			return;
		}
		switch (type) {
		case HandshakeType.client_hello:
			{
				if (IsApplicationDataReady()) {
					if (!HandleRenegotiation()) {
						break;
					}
					this.connection_state = TlsProtocol.CS_START;
				}
				switch (this.connection_state) {
				case TlsProtocol.CS_END:
					{
						throw new TlsFatalAlert(AlertDescription.internal_error);
					}
				case TlsProtocol.CS_START:
					{
						ClientHello clientHello = ReceiveClientHelloMessage(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_HELLO;
						ServerHello serverHello = GenerateServerHello(clientHello, buf);
						handshakeHash.NotifyPrfDetermined();
						if (TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
							handshakeHash.SealHashAlgorithms();
							if (serverHello.IsHelloRetryRequest()) {
								TlsUtilities.AdjustTranscriptForRetry(handshakeHash);
								SendServerHelloMessage(serverHello);
								this.connection_state = TlsProtocol.CS_SERVER_HELLO_RETRY_REQUEST;
								// See RFC 8446 D.4.
								SendChangeCipherSpecMessage();
							}
							else {
								SendServerHelloMessage(serverHello);
								this.connection_state = TlsProtocol.CS_SERVER_HELLO;
								// See RFC 8446 D.4.
								SendChangeCipherSpecMessage();
								Send13ServerHelloCoda(serverHello, false);
							}
							break;
						}
						// For TLS 1.3+, this was already done by generateServerHello
						buf.UpdateHash(handshakeHash);
						SendServerHelloMessage(serverHello);
						this.connection_state = TlsProtocol.CS_SERVER_HELLO;
						if (securityParameters.IsResumedSession) {
							securityParameters.masterSecret = m_sessionMasterSecret;
							recordStream.SetPendingCipher(TlsUtilities.InitCipher(tlsServerContext));
							SendChangeCipherSpec();
							SendFinishedMessage();
							this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
							break;
						}
						Vector<object> serverSupplementalData = Org.BouncyCastle.Sharpen.NetCollections.From(m_tlsServer.GetServerSupplementalData(), (Vector<object>)null);
						if (serverSupplementalData != null) {
							SendSupplementalDataMessage(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(serverSupplementalData));
							this.connection_state = TlsProtocol.CS_SERVER_SUPPLEMENTAL_DATA;
						}
						this.m_keyExchange = TlsUtilities.InitKeyExchangeServer(tlsServerContext, m_tlsServer);
						TlsCredentials serverCredentials = null;
						if (!KeyExchangeAlgorithm.IsAnonymous(securityParameters.KeyExchangeAlgorithm)) {
							serverCredentials = TlsUtilities.EstablishServerCredentials(m_tlsServer);
						}
						// Server certificate
						{
							Certificate serverCertificate = null;
							ByteArrayOutputStream endPointHash = new ByteArrayOutputStream();
							if (null == serverCredentials) {
								m_keyExchange.SkipServerCredentials();
							}
							else {
								m_keyExchange.ProcessServerCredentials(serverCredentials);
								serverCertificate = serverCredentials.Certificate;
								SendCertificateMessage(serverCertificate, endPointHash);
								this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE;
							}
							securityParameters.tlsServerEndPoint = endPointHash.ToByteArray();
							// TODO[RFC 3546] Check whether empty certificates is possible, allowed, or excludes CertificateStatus
							if (null == serverCertificate || serverCertificate.IsEmpty) {
								securityParameters.statusRequestVersion = 0;
							}
						}
						if (securityParameters.StatusRequestVersion > 0) {
							CertificateStatus certificateStatus = m_tlsServer.GetCertificateStatus();
							if (certificateStatus != null) {
								SendCertificateStatusMessage(certificateStatus);
								this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_STATUS;
							}
						}
						byte[] serverKeyExchange = m_keyExchange.GenerateServerKeyExchange();
						if (serverKeyExchange != null) {
							SendServerKeyExchangeMessage(serverKeyExchange);
							this.connection_state = TlsProtocol.CS_SERVER_KEY_EXCHANGE;
						}
						if (null != serverCredentials) {
							this.m_certificateRequest = m_tlsServer.GetCertificateRequest();
							if (null == this.m_certificateRequest) {
								/*
								 * For static agreement key exchanges, CertificateRequest is required since
								 * the client Certificate message is mandatory but can only be sent if the
								 * server requests it.
								 */
								if (!m_keyExchange.RequiresCertificateVerify) {
									throw new TlsFatalAlert(AlertDescription.internal_error);
								}
							}
							else {
								if (TlsUtilities.IsTlsV12(tlsServerContext) != (Org.BouncyCastle.Sharpen.NetCollections.From(m_certificateRequest.SupportedSignatureAlgorithms, (Vector<object>)null) != null)) {
									throw new TlsFatalAlert(AlertDescription.internal_error);
								}
								this.m_certificateRequest = TlsUtilities.ValidateCertificateRequest(m_certificateRequest, m_keyExchange);
								TlsUtilities.EstablishServerSigAlgs(securityParameters, m_certificateRequest);
								if (ProtocolVersion.TLSv12.Equals(securityParameters.NegotiatedVersion)) {
									TlsUtilities.TrackHashAlgorithms(handshakeHash, Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null));
									if (tlsServerContext.Crypto.HasAnyStreamVerifiers(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null)))) {
										handshakeHash.ForceBuffering();
									}
								}
								else {
									if (tlsServerContext.Crypto.HasAnyStreamVerifiersLegacy(m_certificateRequest.CertificateTypes)) {
										handshakeHash.ForceBuffering();
									}
								}
							}
						}
						handshakeHash.SealHashAlgorithms();
						if (null != m_certificateRequest) {
							SendCertificateRequestMessage(m_certificateRequest);
							this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
						}
						SendServerHelloDoneMessage();
						this.connection_state = TlsProtocol.CS_SERVER_HELLO_DONE;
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
				case TlsProtocol.CS_SERVER_HELLO_DONE:
					{
						m_tlsServer.ProcessClientSupplementalData(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(TlsProtocol.ReadSupplementalDataMessage(buf)));
						this.connection_state = TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.certificate:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO_DONE:
					{
						m_tlsServer.ProcessClientSupplementalData(null);
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA;
				case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA:
					{
						ReceiveCertificateMessage(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE;
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.client_key_exchange:
			{
				switch (this.connection_state) {
				case TlsProtocol.CS_SERVER_HELLO_DONE:
					{
						m_tlsServer.ProcessClientSupplementalData(null);
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA;
				case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA:
					{
						if (null == m_certificateRequest) {
							m_keyExchange.SkipClientCredentials();
						}
						else if (TlsUtilities.IsTlsV12(tlsServerContext)) {
							/*
							 * RFC 5246 If no suitable certificate is available, the client MUST send a
							 * certificate message containing no certificates.
							 *
							 * NOTE: In previous RFCs, this was SHOULD instead of MUST.
							 */
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						else if (TlsUtilities.IsSsl(tlsServerContext)) {
							/*
							 * SSL 3.0 If the server has sent a certificate request Message, the client must
							 * send either the certificate message or a no_certificate alert.
							 */
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						else {
							NotifyClientCertificate(Certificate.EmptyChain);
						}
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_CERTIFICATE;
				case TlsProtocol.CS_CLIENT_CERTIFICATE:
					{
						ReceiveClientKeyExchangeMessage(buf);
						this.connection_state = TlsProtocol.CS_CLIENT_KEY_EXCHANGE;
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
				case TlsProtocol.CS_CLIENT_KEY_EXCHANGE:
					{
						/*
						 * RFC 5246 7.4.8 This message is only sent following a client certificate that has
						 * signing capability (i.e., all certificates except those containing fixed
						 * Diffie-Hellman parameters).
						 */
						if (!ExpectCertificateVerifyMessage()) {
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						ReceiveCertificateVerifyMessage(buf);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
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
				case TlsProtocol.CS_CLIENT_KEY_EXCHANGE:
					{
						if (ExpectCertificateVerifyMessage()) {
							throw new TlsFatalAlert(AlertDescription.unexpected_message);
						}
						// NB: Fall through to next case label
					}
					goto case TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
				case TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY:
					{
						ProcessFinishedMessage(buf);
						buf.UpdateHash(handshakeHash);
						this.connection_state = TlsProtocol.CS_CLIENT_FINISHED;
						if (this.m_expectSessionTicket) {
							/*
							 * TODO[new_session_ticket] Check the server-side rules regarding the session ID, since
							 * the client is going to ignore any session ID it received once it sees the
							 * new_session_ticket message.
							 */
							SendNewSessionTicketMessage(m_tlsServer.GetNewSessionTicket());
							this.connection_state = TlsProtocol.CS_SERVER_SESSION_TICKET;
						}
						SendChangeCipherSpec();
						SendFinishedMessage();
						this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
						CompleteHandshake();
						break;
					}
				default:
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				break;
			}
		case HandshakeType.certificate_request:
		case HandshakeType.certificate_status:
		case HandshakeType.certificate_url:
		case HandshakeType.compressed_certificate:
		case HandshakeType.encrypted_extensions:
		case HandshakeType.end_of_early_data:
		case HandshakeType.hello_request:
		case HandshakeType.hello_verify_request:
		case HandshakeType.key_update:
		case HandshakeType.message_hash:
		case HandshakeType.new_session_ticket:
		case HandshakeType.server_hello:
		case HandshakeType.server_hello_done:
		case HandshakeType.server_key_exchange:
		default:
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected override void HandleAlertWarningMessage(short alertDescription) {
		/*
		 * SSL 3.0 If the server has sent a certificate request Message, the client must send
		 * either the certificate message or a no_certificate alert.
		 */
		if (AlertDescription.no_certificate == alertDescription && null != m_certificateRequest && TlsUtilities.IsSsl(tlsServerContext)) {
			switch (this.connection_state) {
			case TlsProtocol.CS_SERVER_HELLO_DONE:
				{
					m_tlsServer.ProcessClientSupplementalData(null);
					// NB: Fall through to next case label
				}
				goto case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA;
			case TlsProtocol.CS_CLIENT_SUPPLEMENTAL_DATA:
				{
					NotifyClientCertificate(Certificate.EmptyChain);
					this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE;
					return;
				}
			}
		}
		base.HandleAlertWarningMessage(alertDescription);
	}

	protected virtual void NotifyClientCertificate(Certificate clientCertificate) {
		TlsUtilities.ProcessClientCertificate(tlsServerContext, clientCertificate, m_keyExchange, m_tlsServer);
	}

	protected virtual void Receive13ClientCertificate(ByteArrayInputStream buf) {
		// TODO[tls13] This currently just duplicates 'receiveCertificateMessage'
		if (null == m_certificateRequest) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		Certificate.ParseOptions options = (new Certificate.ParseOptions()).SetCertificateType(tlsServerContext.GetSecurityParametersHandshake().ClientCertificateType).SetMaxChainLength(m_tlsServer.GetMaxCertificateChainLength());
		Certificate clientCertificate = Certificate.Parse(options, tlsServerContext, buf, (System.IO.Stream)null);
		TlsProtocol.AssertEmpty(buf);
		/*
		 * RFC 8446 4.4.2. If this message is in response to a CertificateRequest, the value of
		 * certificate_request_context in that message.
		 */
		if (!m_certificateRequest.HasCertificateRequestContext(clientCertificate.GetCertificateRequestContext())) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		TlsUtilities.Check13CertificateEntryExtensions(clientCertificate, m_certificateRequest.CreateExtensions13());
		NotifyClientCertificate(clientCertificate);
	}

	protected virtual void Receive13ClientCertificateVerify(ByteArrayInputStream buf) {
		Certificate clientCertificate = tlsServerContext.GetSecurityParametersHandshake().PeerCertificate;
		if (null == clientCertificate || clientCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		CertificateVerify certificateVerify = CertificateVerify.Parse(tlsServerContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.Verify13CertificateVerifyClient(tlsServerContext, handshakeHash, certificateVerify);
	}

	protected virtual void Receive13ClientFinished(ByteArrayInputStream buf) {
		Process13FinishedMessage(buf);
	}

	protected virtual void ReceiveCertificateMessage(ByteArrayInputStream buf) {
		if (null == m_certificateRequest) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		Certificate.ParseOptions options = (new Certificate.ParseOptions()).SetCertificateType(tlsServerContext.GetSecurityParametersHandshake().ClientCertificateType).SetMaxChainLength(m_tlsServer.GetMaxCertificateChainLength());
		Certificate clientCertificate = Certificate.Parse(options, tlsServerContext, buf, (System.IO.Stream)null);
		TlsProtocol.AssertEmpty(buf);
		NotifyClientCertificate(clientCertificate);
	}

	protected virtual void ReceiveCertificateVerifyMessage(ByteArrayInputStream buf) {
		DigitallySigned certificateVerify = DigitallySigned.Parse(tlsServerContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.VerifyCertificateVerifyClient(tlsServerContext, m_certificateRequest, certificateVerify, handshakeHash);
		handshakeHash.StopTracking();
	}

	protected virtual ClientHello ReceiveClientHelloMessage(ByteArrayInputStream buf) {
		return ClientHello.Parse(buf, null);
	}

	protected virtual void ReceiveClientKeyExchangeMessage(ByteArrayInputStream buf) {
		m_keyExchange.ProcessClientKeyExchange(buf);
		TlsProtocol.AssertEmpty(buf);
		bool isSSL = TlsUtilities.IsSsl(tlsServerContext);
		if (isSSL) {
			// NOTE: For SSLv3 (only), master_secret needed to calculate session hash
			TlsProtocol.EstablishMasterSecret(tlsServerContext, m_keyExchange);
		}
		tlsServerContext.GetSecurityParametersHandshake().sessionHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
		if (!isSSL) {
			// NOTE: For (D)TLS, session hash potentially needed for extended_master_secret
			TlsProtocol.EstablishMasterSecret(tlsServerContext, m_keyExchange);
		}
		this.m_keyExchange = null;
		recordStream.SetPendingCipher(TlsUtilities.InitCipher(tlsServerContext));
		if (!ExpectCertificateVerifyMessage()) {
			handshakeHash.StopTracking();
		}
	}

	protected virtual void Send13EncryptedExtensionsMessage(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		// TODO[tls13] Avoid extra copy; use placeholder to write opaque-16 data directly to message buffer
		byte[] extBytes = TlsProtocol.WriteExtensionsData(serverExtensions_);
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.encrypted_extensions);
		TlsUtilities.WriteOpaque16(extBytes, message);
		message.Send(this);
	}

	protected virtual void Send13ServerHelloCoda(ServerHello serverHello, bool afterHelloRetryRequest) {
		SecurityParameters securityParameters = tlsServerContext.GetSecurityParametersHandshake();
		byte[] serverHelloTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
		TlsUtilities.Establish13PhaseHandshake(tlsServerContext, serverHelloTranscriptHash, recordStream);
		recordStream.EnablePendingCipherWrite();
		recordStream.EnablePendingCipherRead(true);
		Send13EncryptedExtensionsMessage(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
		this.connection_state = TlsProtocol.CS_SERVER_ENCRYPTED_EXTENSIONS;
		if (selectedPSK13) {
			/*
			 * For PSK-only key exchange, there's no CertificateRequest, Certificate, CertificateVerify.
			 */
		}
		else {
			// CertificateRequest
			{
				this.m_certificateRequest = m_tlsServer.GetCertificateRequest();
				if (null != m_certificateRequest) {
					if (!m_certificateRequest.HasCertificateRequestContext(TlsUtilities.EmptyBytes)) {
						throw new TlsFatalAlert(AlertDescription.internal_error);
					}
					TlsUtilities.EstablishServerSigAlgs(securityParameters, m_certificateRequest);
					SendCertificateRequestMessage(m_certificateRequest);
					this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE_REQUEST;
				}
			}
			TlsCredentialedSigner serverCredentials = TlsUtilities.Establish13ServerCredentials(m_tlsServer);
			if (null == serverCredentials) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			// Certificate
			{
				/*
				 * No CertificateStatus message is sent; TLS 1.3 carries the response in a
				 * "status_request" extension of the CertificateEntry it answers for, per RFC 8446
				 * sec. 4.4.2.1. The TlsServer supplies it through the same getCertificateStatus()
				 * callback either way - see TlsUtils.add13CertificateStatus for how the two shapes it
				 * may return are distributed over the entries.
				 *
				 * TODO[tls13] RFC 8446 4.4.2.1 also has the SCT extension travelling per entry.
				 */
				Certificate serverCertificate = serverCredentials.Certificate;
				if (securityParameters.StatusRequestVersion > 0) {
					serverCertificate = TlsUtilities.Add13CertificateStatus(serverCertificate, m_tlsServer.GetCertificateStatus());
				}
				Send13CertificateMessage(serverCertificate);
				securityParameters.tlsServerEndPoint = null;
				this.connection_state = TlsProtocol.CS_SERVER_CERTIFICATE;
			}
			// CertificateVerify
			{
				DigitallySigned certificateVerify = TlsUtilities.Generate13CertificateVerify(tlsServerContext, serverCredentials, handshakeHash);
				Send13CertificateVerifyMessage(certificateVerify);
				this.connection_state = TlsProtocol.CS_CLIENT_CERTIFICATE_VERIFY;
			}
		}
		// Finished
		{
			Send13FinishedMessage();
			this.connection_state = TlsProtocol.CS_SERVER_FINISHED;
		}
		byte[] serverFinishedTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
		TlsUtilities.Establish13PhaseApplication(tlsServerContext, serverFinishedTranscriptHash, recordStream);
		recordStream.EnablePendingCipherWrite();
	}

	protected virtual void SendCertificateRequestMessage(CertificateRequest certificateRequest) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate_request);
		certificateRequest.Encode(tlsServerContext, message);
		message.Send(this);
	}

	protected virtual void SendCertificateStatusMessage(CertificateStatus certificateStatus) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate_status);
		// TODO[tls13] Ensure this cannot happen for (D)TLS1.3+
		certificateStatus.Encode(message);
		message.Send(this);
	}

	protected virtual void SendHelloRequestMessage() {
		HandshakeMessageOutput.Send(this, HandshakeType.hello_request, TlsUtilities.EmptyBytes);
	}

	protected virtual void SendNewSessionTicketMessage(NewSessionTicket newSessionTicket) {
		if (newSessionTicket == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.new_session_ticket);
		newSessionTicket.Encode(message);
		message.Send(this);
	}

	protected virtual void SendServerHelloDoneMessage() {
		HandshakeMessageOutput.Send(this, HandshakeType.server_hello_done, TlsUtilities.EmptyBytes);
	}

	protected virtual void SendServerHelloMessage(ServerHello serverHello) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.server_hello);
		serverHello.Encode(tlsServerContext, message);
		message.Send(this);
	}

	protected virtual void SendServerKeyExchangeMessage(byte[] serverKeyExchange) {
		HandshakeMessageOutput.Send(this, HandshakeType.server_key_exchange, serverKeyExchange);
	}

	protected virtual void Skip13ClientCertificate() {
		if (null != m_certificateRequest) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected virtual void Skip13ClientCertificateVerify() {
		if (ExpectCertificateVerifyMessage()) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}
}
