namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public partial class DtlsClientProtocol : DtlsProtocol {
	public DtlsClientProtocol() {
	}

	public virtual DtlsTransport Connect(ITlsClient client, IDatagramTransport transport) {
		if (client == null) {
			throw new System.ArgumentException("'client' cannot be null");
		}
		if (transport == null) {
			throw new System.ArgumentException("'transport' cannot be null");
		}
		TlsClientContextImpl clientContext = new TlsClientContextImpl(client.Crypto);
		client.Init(clientContext);
		clientContext.HandshakeBeginning(client);
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		securityParameters.extendedPadding = client.ShouldUseExtendedPadding();
		DtlsRecordLayer recordLayer = new DtlsRecordLayer(clientContext, client, transport);
		client.NotifyCloseHandle(recordLayer);
		DtlsClientProtocol.ClientHandshakeState state = new DtlsClientProtocol.ClientHandshakeState();
		state.client = client;
		state.clientContext = clientContext;
		state.recordLayer = recordLayer;
		try {
			return ClientHandshake(state);
		}
		catch (TlsFatalAlertReceived fatalAlertReceived) {
			//            assert recordLayer.isFailed();
			InvalidateSession(state);
			throw fatalAlertReceived;
		}
		catch (TlsFatalAlert fatalAlert) {
			AbortClientHandshake(state, fatalAlert.AlertDescription);
			throw fatalAlert;
		}
		catch (System.IO.IOException e) {
			AbortClientHandshake(state, AlertDescription.internal_error);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			AbortClientHandshake(state, AlertDescription.internal_error);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		finally {
			securityParameters.Clear();
		}
	}

	protected virtual void AbortClientHandshake(DtlsClientProtocol.ClientHandshakeState state, short alertDescription) {
		state.recordLayer.Fail(alertDescription);
		InvalidateSession(state);
	}

	protected virtual DtlsTransport ClientHandshake(DtlsClientProtocol.ClientHandshakeState state) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		DtlsReliableHandshake handshake = new DtlsReliableHandshake(clientContext, recordLayer, client.GetHandshakeTimeoutMillis(), client.GetHandshakeResendTimeMillis(), null, TlsUtilities.GetMaxHandshakeMessageSize(client));
		byte[] clientHelloBody = GenerateClientHello(state);
		recordLayer.SetWriteVersion(ProtocolVersion.DTLSv10);
		handshake.SendMessage(HandshakeType.client_hello, clientHelloBody);
		/*
		 * NOTE: Received without being digested. A HelloRetryRequest must not go into the transcript until
		 * the first ClientHello in it has been replaced by RFC 8446 4.4.1's synthetic "message_hash"
		 * message, and whether this is one is only known once its body has been read.
		 */
		DtlsReliableHandshake.Message serverMessage = handshake.ReceiveMessageDelayedDigest();
		// TODO Consider stricter HelloVerifyRequest protocol
		//        if (serverMessage.getType() == HandshakeType.hello_verify_request)
		while (serverMessage.Type == HandshakeType.hello_verify_request) {
			/*
			 * RFC 9147 5.1. HelloVerifyRequest has no place in DTLS 1.3 at all; its denial-of-service
			 * countermeasure is a HelloRetryRequest cookie instead. A client that offered nothing earlier
			 * than DTLS 1.3 therefore has no use for one, and accepting it would let an attacker drive the
			 * 1.2 cookie exchange ahead of a 1.3 handshake.
			 */
			if (!state.offeringDTLSv12Minus) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message, "HelloVerifyRequest received, but only DTLS 1.3 was offered");
			}
			state.helloVerifyRequested = true;
			byte[] cookie = ProcessHelloVerifyRequest(state, serverMessage.Body);
			byte[] patched = PatchClientHelloWithCookie(clientHelloBody, cookie);
			handshake.ResetAfterHelloVerifyRequestClient();
			handshake.SendMessage(HandshakeType.client_hello, patched);
			serverMessage = handshake.ReceiveMessageDelayedDigest();
		}
		if (serverMessage.Type == HandshakeType.server_hello && IsHelloRetryRequest(serverMessage.Body)) {
			/*
			 * RFC 9147 5.1. A HelloRetryRequest means DTLS 1.3, which does not have HelloVerifyRequest, so
			 * the two cannot both have happened.
			 */
			if (state.helloVerifyRequested) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "HelloRetryRequest received after a HelloVerifyRequest");
			}
			Process13HelloRetryRequest(state, serverMessage.Body);
			/*
			 * RFC 8446 4.4.1. The transcript for a handshake with a HelloRetryRequest begins with a
			 * synthetic "message_hash" message carrying the hash of the first ClientHello alone, which
			 * replaces it. So the first ClientHello is hashed and substituted here - reading the transcript
			 * is what flushes it, in the DTLS 1.3 header form now that the negotiated version is known - and
			 * only then is the HelloRetryRequest hashed after it.
			 */
			ITlsHandshakeHash handshakeHash = handshake.HandshakeHash;
			handshakeHash.NotifyPrfDetermined();
			TlsUtilities.AdjustTranscriptForRetry(handshakeHash);
			handshake.UpdateHandshakeMessagesDigest(serverMessage);
			handshake.SendMessage(HandshakeType.client_hello, Generate13ClientHelloRetry(state));
			state.afterHelloRetryRequest = true;
			serverMessage = handshake.ReceiveMessageDelayedDigest();
			/*
			 * RFC 8446 4.1.4. If a client receives a second HelloRetryRequest in the same connection (i.e.,
			 * where the ClientHello was itself in response to a HelloRetryRequest), it MUST abort the
			 * handshake with an "unexpected_message" alert.
			 */
			if (serverMessage.Type == HandshakeType.server_hello && IsHelloRetryRequest(serverMessage.Body)) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message, "Second HelloRetryRequest received");
			}
		}
		if (serverMessage.Type == HandshakeType.server_hello) {
			handshake.UpdateHandshakeMessagesDigest(serverMessage);
			ProtocolVersion recordLayerVersion = recordLayer.ReadVersion;
			/*
			 * NOTE: The version the server actually selected is only visible once the ServerHello body has
			 * been read; the record-layer version is 'legacy_record_version' and says nothing for DTLS 1.3.
			 */
			ProtocolVersion server_version = ReadSelectedVersion(serverMessage.Body);
			/*
			 * Refuse anything later than the latest version this implementation actually knows how to
			 * process. Neither of the other version checks catches it: 'reportServerVersion' only tests the
			 * versions this client offered, and the DTLS 1.3 routing below is a lower bound, so without this
			 * a future version would be processed with DTLS 1.3 semantics.
			 */
			if (server_version.IsLaterVersionOf(ProtocolVersion.DTLSv13)) {
				throw new TlsFatalAlert(AlertDescription.protocol_version, "Server selected an unsupported protocol version: " + server_version);
			}
			bool isDTLSv13 = ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(server_version);
			/*
			 * RFC 9147 5.1. DTLS 1.3 has no HelloVerifyRequest, so a server that sent one cannot then select
			 * DTLS 1.3: either it is confused, or the cookie exchange was driven by something in the middle.
			 * Without this a 1.3 handshake could be reached through the 1.2 countermeasure.
			 */
			if (isDTLSv13 && state.helloVerifyRequested) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Server selected DTLS 1.3 after sending a HelloVerifyRequest");
			}
			if (!isDTLSv13) {
				ReportServerVersion(state, recordLayerVersion);
			}
			recordLayer.SetWriteVersion(recordLayerVersion);
			ProcessServerHello(state, serverMessage.Body);
			if (isDTLSv13) {
				handshake.HandshakeHash.NotifyPrfDetermined();
				handshake.HandshakeHash.SealHashAlgorithms();
				Process13ServerHelloCoda(state, handshake.HandshakeHash, state.afterHelloRetryRequest);
				return ClientHandshake13(state, handshake);
			}
			DtlsProtocol.ApplyMaxFragmentLengthExtension(recordLayer, securityParameters.MaxFragmentLength);
		}
		else {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		handshake.HandshakeHash.NotifyPrfDetermined();
		if (securityParameters.IsResumedSession) {
			securityParameters.masterSecret = state.sessionMasterSecret;
			recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(clientContext));
			// NOTE: Calculated exclusive of the actual Finished message from the server
			securityParameters.peerVerifyData = TlsUtilities.CalculateVerifyData(clientContext, handshake.HandshakeHash, true);
			ProcessFinished(handshake.ReceiveMessageBody(HandshakeType.finished), securityParameters.PeerVerifyData);
			// NOTE: Calculated exclusive of the Finished message itself
			securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(clientContext, handshake.HandshakeHash, false);
			handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
			handshake.Finish();
			if (securityParameters.IsExtendedMasterSecret && ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(securityParameters.NegotiatedVersion)) {
				securityParameters.tlsUnique = securityParameters.PeerVerifyData;
			}
			securityParameters.localCertificate = state.sessionParameters.LocalCertificate;
			securityParameters.peerCertificate = state.sessionParameters.PeerCertificate;
			securityParameters.pskIdentity = state.sessionParameters.PskIdentity;
			securityParameters.srpIdentity = state.sessionParameters.SrpIdentity;
			clientContext.HandshakeComplete(client, state.tlsSession);
			recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
			return new DtlsTransport(recordLayer);
		}
		InvalidateSession(state);
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
		serverMessage = handshake.ReceiveMessage();
		if (serverMessage.Type == HandshakeType.supplemental_data) {
			ProcessServerSupplementalData(state, serverMessage.Body);
			serverMessage = handshake.ReceiveMessage();
		}
		else {
			client.ProcessServerSupplementalData(null);
		}
		state.keyExchange = TlsUtilities.InitKeyExchangeClient(clientContext, client);
		if (serverMessage.Type == HandshakeType.certificate) {
			ProcessServerCertificate(state, serverMessage.Body);
			serverMessage = handshake.ReceiveMessage();
		}
		else {
			// Okay, Certificate is optional
			state.authentication = null;
		}
		if (serverMessage.Type == HandshakeType.certificate_status) {
			if (securityParameters.StatusRequestVersion < 1) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			ProcessCertificateStatus(state, serverMessage.Body);
			serverMessage = handshake.ReceiveMessage();
		}
		else {
			// Okay, CertificateStatus is optional
		}
		TlsUtilities.ProcessServerCertificate(clientContext, state.certificateStatus, state.keyExchange, state.authentication, state.clientExtensions, state.serverExtensions);
		if (serverMessage.Type == HandshakeType.server_key_exchange) {
			ProcessServerKeyExchange(state, serverMessage.Body);
			serverMessage = handshake.ReceiveMessage();
		}
		else {
			// Okay, ServerKeyExchange is optional
			state.keyExchange.SkipServerKeyExchange();
		}
		if (serverMessage.Type == HandshakeType.certificate_request) {
			ProcessCertificateRequest(state, serverMessage.Body);
			TlsUtilities.EstablishServerSigAlgs(securityParameters, state.certificateRequest);
			serverMessage = handshake.ReceiveMessage();
		}
		else {
			// Okay, CertificateRequest is optional
		}
		if (serverMessage.Type == HandshakeType.server_hello_done) {
			if (serverMessage.Body.Length != 0) {
				throw new TlsFatalAlert(AlertDescription.decode_error);
			}
		}
		else {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		ITlsCredentials clientAuthCredentials = null;
		ITlsCredentialedSigner clientAuthSigner = null;
		Certificate clientAuthCertificate = null;
		SignatureAndHashAlgorithm clientAuthAlgorithm = null;
		ITlsStreamSigner clientAuthStreamSigner = null;
		if (state.certificateRequest != null) {
			clientAuthCredentials = TlsUtilities.EstablishClientCredentials(state.authentication, state.certificateRequest);
			if (clientAuthCredentials != null) {
				clientAuthCertificate = clientAuthCredentials.Certificate;
				if (clientAuthCredentials is ITlsCredentialedSigner) {
					clientAuthSigner = (ITlsCredentialedSigner)clientAuthCredentials;
					clientAuthAlgorithm = TlsUtilities.GetSignatureAndHashAlgorithm(securityParameters.NegotiatedVersion, clientAuthSigner);
					clientAuthStreamSigner = clientAuthSigner.StreamSigner;
					TlsUtilities.Verify12SignatureAlgorithm(clientAuthAlgorithm, AlertDescription.internal_error);
					if (ProtocolVersion.DTLSv12.Equals(securityParameters.NegotiatedVersion)) {
						TlsUtilities.VerifySupportedSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null), clientAuthAlgorithm, AlertDescription.internal_error);
						if (clientAuthStreamSigner == null) {
							TlsUtilities.TrackHashAlgorithmClient(handshake.HandshakeHash, clientAuthAlgorithm);
						}
					}
					if (clientAuthStreamSigner != null) {
						handshake.HandshakeHash.ForceBuffering();
					}
				}
			}
		}
		handshake.HandshakeHash.SealHashAlgorithms();
		if (clientAuthCredentials == null) {
			state.keyExchange.SkipClientCredentials();
		}
		else {
			state.keyExchange.ProcessClientCredentials(clientAuthCredentials);
		}
		Vector<object> clientSupplementalData = Org.BouncyCastle.Sharpen.NetCollections.From(client.ClientSupplementalData, (Vector<object>)null);
		if (clientSupplementalData != null) {
			byte[] supplementalDataBody = DtlsProtocol.GenerateSupplementalData(clientSupplementalData);
			handshake.SendMessage(HandshakeType.supplemental_data, supplementalDataBody);
		}
		if (null != state.certificateRequest) {
			DtlsProtocol.SendCertificateMessage(clientContext, handshake, clientAuthCertificate, null);
		}
		byte[] clientKeyExchangeBody = GenerateClientKeyExchange(state);
		handshake.SendMessage(HandshakeType.client_key_exchange, clientKeyExchangeBody);
		securityParameters.sessionHash = TlsUtilities.GetCurrentPRFHash(handshake.HandshakeHash);
		TlsProtocol.EstablishMasterSecret(clientContext, state.keyExchange);
		state.keyExchange = null;
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(clientContext));
		if (clientAuthSigner != null) {
			DigitallySigned certificateVerify = TlsUtilities.GenerateCertificateVerifyClient(clientContext, clientAuthSigner, clientAuthAlgorithm, clientAuthStreamSigner, handshake.HandshakeHash);
			byte[] certificateVerifyBody = GenerateCertificateVerify(state, certificateVerify);
			handshake.SendMessage(HandshakeType.certificate_verify, certificateVerifyBody);
		}
		handshake.PrepareToFinish();
		securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(clientContext, handshake.HandshakeHash, false);
		handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
		if (state.expectSessionTicket) {
			serverMessage = handshake.ReceiveMessage();
			if (serverMessage.Type == HandshakeType.new_session_ticket) {
				/*
				 * RFC 5077 3.4. If the client receives a session ticket from the server, then it
				 * discards any Session ID that was sent in the ServerHello.
				 */
				securityParameters.sessionID = TlsUtilities.EmptyBytes;
				InvalidateSession(state);
				state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
				ProcessNewSessionTicket(state, serverMessage.Body);
			}
			else {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
		}
		// NOTE: Calculated exclusive of the actual Finished message from the server
		securityParameters.peerVerifyData = TlsUtilities.CalculateVerifyData(clientContext, handshake.HandshakeHash, true);
		ProcessFinished(handshake.ReceiveMessageBody(HandshakeType.finished), securityParameters.PeerVerifyData);
		handshake.Finish();
		state.sessionMasterSecret = securityParameters.MasterSecret;
		state.sessionParameters = (new SessionParameters.Builder()).SetCipherSuite(securityParameters.CipherSuite).SetExtendedMasterSecret(securityParameters.IsExtendedMasterSecret).SetLocalCertificate(securityParameters.LocalCertificate).SetMasterSecret(clientContext.Crypto.AdoptSecret(state.sessionMasterSecret)).SetNegotiatedVersion(securityParameters.NegotiatedVersion).SetPeerCertificate(securityParameters.PeerCertificate).SetPskIdentity(securityParameters.PskIdentity).SetSrpIdentity(securityParameters.SrpIdentity).SetServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions)).Build();
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, state.sessionParameters);
		if (ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(securityParameters.NegotiatedVersion)) {
			securityParameters.tlsUnique = securityParameters.LocalVerifyData;
		}
		clientContext.HandshakeComplete(client, state.tlsSession);
		recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
		return new DtlsTransport(recordLayer);
	}

	/// <summary>
	/// RFC 9147: the client half of a DTLS 1.3 handshake, from just after the ServerHello (handshake traffic
	/// keys installed at epoch 2) through to sending the client's Finished and installing the application
	/// traffic keys at epoch 3.
	/// </summary>
	protected virtual DtlsTransport ClientHandshake13(DtlsClientProtocol.ClientHandshakeState state, DtlsReliableHandshake handshake) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		Receive13EncryptedExtensions(state, handshake.ReceiveMessageBody(HandshakeType.encrypted_extensions));
		DtlsReliableHandshake.Message serverMessage = handshake.ReceiveMessage();
		if (serverMessage.Type == HandshakeType.certificate_request) {
			/*
			 * RFC 8446 4.3.2. A server which is authenticating with a certificate MAY optionally request a
			 * certificate from the client. Answered at the end of this method, once the server's Finished has
			 * been verified. If no CertificateRequest arrives, 'state.certificateRequest' simply stays null,
			 * which is what TlsClientProtocol.skip13CertificateRequest expresses for its dispatcher.
			 */
			Receive13CertificateRequest(state, serverMessage.Body);
			serverMessage = handshake.ReceiveMessage();
		}
		if (serverMessage.Type == HandshakeType.certificate) {
			Receive13ServerCertificate(state, serverMessage.Body);
		}
		else {
			// TODO[dtls13-psk] A PSK handshake has no server Certificate (see skip13ServerCertificate)
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		{
			// NOTE: Verified over the transcript excluding the CertificateVerify message itself
			DtlsReliableHandshake.Message certificateVerifyMessage = handshake.ReceiveMessageDelayedDigest(HandshakeType.certificate_verify);
			Receive13ServerCertificateVerify(state, certificateVerifyMessage.Body, handshake.HandshakeHash);
			handshake.UpdateHandshakeMessagesDigest(certificateVerifyMessage);
		}
		byte[] serverFinishedTranscriptHash;
		{
			// NOTE: Calculated exclusive of the actual Finished message from the server
			DtlsReliableHandshake.Message finishedMessage = handshake.ReceiveMessageDelayedDigest(HandshakeType.finished);
			Receive13ServerFinished(state, finishedMessage.Body, handshake.HandshakeHash);
			handshake.UpdateHandshakeMessagesDigest(finishedMessage);
			serverFinishedTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshake.HandshakeHash);
		}
		/*
		 * RFC 9147 5. DTLS 1.3 does not use the TLS 1.3 "compatibility mode", so there is no
		 * change_cipher_spec message in either direction.
		 */
		if (null != state.certificateRequest) {
			ITlsCredentialedSigner clientCredentials = TlsUtilities.Establish13ClientCredentials(state.authentication, state.certificateRequest);
			Certificate clientCertificate = null;
			if (null != clientCredentials) {
				clientCertificate = clientCredentials.Certificate;
			}
			if (null == clientCertificate) {
				/*
				 * RFC 8446 4.4.2. A client that declines still answers, with an empty certificate list. In
				 * this calling context, certificate_request_context is length 0.
				 */
				clientCertificate = Certificate.EmptyChainTls13;
			}
			DtlsProtocol.SendCertificateMessage(clientContext, handshake, clientCertificate, null);
			if (null != clientCredentials) {
				/*
				 * NOTE: Signed over the transcript through the Certificate just sent, and exclusive of the
				 * CertificateVerify message itself.
				 */
				DigitallySigned certificateVerify = TlsUtilities.Generate13CertificateVerify(clientContext, clientCredentials, handshake.HandshakeHash);
				handshake.SendMessage(HandshakeType.certificate_verify, GenerateCertificateVerify(state, certificateVerify));
			}
		}
		// NOTE: Calculated exclusive of the Finished message itself, and sent at the handshake epoch
		securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(clientContext, handshake.HandshakeHash, false);
		securityParameters.tlsUnique = null;
		handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
		/*
		 * RFC 9147 6.1. The application traffic keys are epoch 3; both directions switch to it only after
		 * the client's Finished has gone out under the handshake traffic keys of epoch 2.
		 */
		TlsUtilities.Establish13PhaseApplication(clientContext, serverFinishedTranscriptHash, null);
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(clientContext));
		recordLayer.EnablePendingEpochWrite();
		recordLayer.EnablePendingEpochRead();
		handshake.Finish();
		state.sessionMasterSecret = securityParameters.MasterSecret;
		state.sessionParameters = (new SessionParameters.Builder()).SetCipherSuite(securityParameters.CipherSuite).SetExtendedMasterSecret(securityParameters.IsExtendedMasterSecret).SetLocalCertificate(securityParameters.LocalCertificate).SetMasterSecret(clientContext.Crypto.AdoptSecret(state.sessionMasterSecret)).SetNegotiatedVersion(securityParameters.NegotiatedVersion).SetPeerCertificate(securityParameters.PeerCertificate).SetPskIdentity(securityParameters.PskIdentity).SetSrpIdentity(securityParameters.SrpIdentity).SetServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions)).Build();
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, state.sessionParameters);
		clientContext.HandshakeComplete(client, state.tlsSession);
		recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
		return new DtlsTransport(recordLayer);
	}

	protected virtual byte[] GenerateCertificateVerify(DtlsClientProtocol.ClientHandshakeState state, DigitallySigned certificateVerify) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		certificateVerify.Encode(buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateClientHello(DtlsClientProtocol.ClientHandshakeState state) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		ProtocolVersion[] supportedVersions = client.ProtocolVersions;
		ProtocolVersion earliestVersion = ProtocolVersion.GetEarliestDtls(supportedVersions);
		ProtocolVersion latestVersion = ProtocolVersion.GetLatestDtls(supportedVersions);
		if (!ProtocolVersion.IsSupportedDTLSVersionClient(latestVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		clientContext.SetClientVersion(latestVersion);
		clientContext.SetClientSupportedVersions(supportedVersions);
		bool offeringDTLSv12Minus = ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(earliestVersion);
		bool offeringDTLSv13Plus = ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(latestVersion);
		// NOTE: Whether a HelloVerifyRequest is a legal answer at all - see clientHandshake
		state.offeringDTLSv12Minus = offeringDTLSv12Minus;
		{
			bool useGMTUnixTime = !offeringDTLSv13Plus && client.ShouldUseGmtUnixTime();
			securityParameters.clientRandom = TlsProtocol.CreateRandomBlock(useGMTUnixTime, clientContext);
		}
		ITlsSession sessionToResume = offeringDTLSv12Minus ? client.SessionToResume : null;
		// NOTE: Client is free to modify the cipher suites up until getSessionToResume
		state.offeredCipherSuites = client.CipherSuites;
		bool fallback = client.IsFallback;
		state.clientExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(client.ClientExtensions, (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
		bool shouldUseEMS = client.ShouldUseExtendedMasterSecret();
		EstablishSession(state, sessionToResume);
		byte[] legacy_session_id = TlsUtilities.GetSessionID(state.tlsSession);
		if (legacy_session_id.Length > 0) {
			if (!Arrays.Contains(state.offeredCipherSuites, state.sessionParameters.CipherSuite)) {
				legacy_session_id = TlsUtilities.EmptyBytes;
			}
		}
		ProtocolVersion sessionVersion = null;
		if (legacy_session_id.Length > 0) {
			sessionVersion = state.sessionParameters.NegotiatedVersion;
			if (!ProtocolVersion.Contains(supportedVersions, sessionVersion)) {
				legacy_session_id = TlsUtilities.EmptyBytes;
			}
		}
		if (legacy_session_id.Length > 0 && TlsUtilities.IsExtendedMasterSecretOptional(sessionVersion)) {
			if (shouldUseEMS) {
				if (!state.sessionParameters.IsExtendedMasterSecret && !client.AllowLegacyResumption()) {
					legacy_session_id = TlsUtilities.EmptyBytes;
				}
			}
			else {
				if (state.sessionParameters.IsExtendedMasterSecret) {
					legacy_session_id = TlsUtilities.EmptyBytes;
				}
			}
		}
		if (legacy_session_id.Length < 1) {
			CancelSession(state);
		}
		client.NotifySessionToResume(state.tlsSession);
		ProtocolVersion legacy_version = latestVersion;
		if (offeringDTLSv13Plus) {
			legacy_version = ProtocolVersion.DTLSv12;
			TlsExtensionsUtilities.AddSupportedVersionsExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions), supportedVersions);
			/*
			 * RFC 9147 5. DTLS implementations do not use the TLS 1.3 "compatibility mode" [..].
			 */
		}
		clientContext.SetRsaPreMasterSecretVersion(legacy_version);
		securityParameters.clientServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions)), (Vector<object>)null);
		if (TlsUtilities.IsSignatureAlgorithmsExtensionAllowed(latestVersion)) {
			TlsUtilities.EstablishClientSigAlgs(securityParameters, state.clientExtensions);
		}
		securityParameters.clientSupportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions));
		// TODO[dtls13]
		//        state.clientBinders = TlsUtils.addPreSharedKeyToClientHello(clientContext, client, state.clientExtensions,
		//            state.offeredCipherSuites);
		state.clientBinders = null;
		// TODO[tls13-psk] Perhaps don't add key_share if external PSK(s) offered and 'psk_dhe_ke' not offered
		state.clientAgreements = TlsUtilities.AddKeyShareToClientHello(clientContext, client, state.clientExtensions);
		if (shouldUseEMS && TlsUtilities.IsExtendedMasterSecretOptional(supportedVersions)) {
			TlsExtensionsUtilities.AddExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions));
		}
		else {
			state.clientExtensions.Remove(TlsExtensionsUtilities.EXT_extended_master_secret);
		}
		// NOT renegotiating
		if (offeringDTLSv12Minus) {
			/*
			 * RFC 5746 3.4. Client Behavior: Initial Handshake (both full and session-resumption)
			 */
			/*
			 * The client MUST include either an empty "renegotiation_info" extension, or the
			 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV signaling cipher suite value in the ClientHello.
			 * Including both is NOT RECOMMENDED.
			 */
			bool noRenegExt = !TlsUtilities.HasExtension(state.clientExtensions, TlsProtocol.EXT_RenegotiationInfo);
			bool noRenegSCSV = !Arrays.Contains(state.offeredCipherSuites, CipherSuite.TlsEmptyRenegotiationInfoScsv);
			if (noRenegExt && noRenegSCSV) {
				state.offeredCipherSuites = Arrays.Append(state.offeredCipherSuites, CipherSuite.TlsEmptyRenegotiationInfoScsv);
			}
		}
		/* (Fallback SCSV)
		 * RFC 7507 4. If a client sends a ClientHello.client_version containing a lower value
		 * than the latest (highest-valued) version supported by the client, it SHOULD include
		 * the TLS_FALLBACK_SCSV cipher suite value in ClientHello.cipher_suites [..]. (The
		 * client SHOULD put TLS_FALLBACK_SCSV after all cipher suites that it actually intends
		 * to negotiate.)
		 */
		if (fallback && !Arrays.Contains(state.offeredCipherSuites, CipherSuite.TlsFallbackScsv)) {
			state.offeredCipherSuites = Arrays.Append(state.offeredCipherSuites, CipherSuite.TlsFallbackScsv);
		}
		// Heartbeats
		{
			state.heartbeat = client.Heartbeat;
			state.heartbeatPolicy = client.HeartbeatPolicy;
			if (null != state.heartbeat || HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy) {
				TlsExtensionsUtilities.AddHeartbeatExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions), new HeartbeatExtension(state.heartbeatPolicy));
			}
		}
		int bindersSize = null == state.clientBinders ? 0 : state.clientBinders.m_bindersSize;
		ClientHello clientHello = new ClientHello(legacy_version, securityParameters.ClientRandom, legacy_session_id, TlsUtilities.EmptyBytes, state.offeredCipherSuites, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions), bindersSize);
		// NOTE: (D)TLS 1.3 checks the ServerHello against the ClientHello that was actually sent
		state.clientHello = clientHello;
		/*
		 * TODO[dtls13] See TlsClientProtocol.sendClientHelloMessage for how to prepare/encode binders and also consider
		 * the impact of binders on cookie patching after HelloVerifyRequest.
		 */
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		clientHello.Encode(clientContext, buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateClientKeyExchange(DtlsClientProtocol.ClientHandshakeState state) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		state.keyExchange.GenerateClientKeyExchange(buf);
		return buf.ToByteArray();
	}

	protected virtual void CancelSession(DtlsClientProtocol.ClientHandshakeState state) {
		if (state.sessionMasterSecret != null) {
			state.sessionMasterSecret.Destroy();
			state.sessionMasterSecret = null;
		}
		if (state.sessionParameters != null) {
			state.sessionParameters.Clear();
			state.sessionParameters = null;
		}
		state.tlsSession = null;
	}

	protected virtual bool EstablishSession(DtlsClientProtocol.ClientHandshakeState state, ITlsSession sessionToResume) {
		state.tlsSession = null;
		state.sessionParameters = null;
		state.sessionMasterSecret = null;
		if (null == sessionToResume || !sessionToResume.IsResumable) {
			return false;
		}
		SessionParameters sessionParameters = sessionToResume.ExportSessionParameters();
		if (null == sessionParameters) {
			return false;
		}
		ProtocolVersion sessionVersion = sessionParameters.NegotiatedVersion;
		if (null == sessionVersion || !sessionVersion.IsDtls) {
			return false;
		}
		if (!sessionParameters.IsExtendedMasterSecret && !TlsUtilities.IsExtendedMasterSecretOptional(sessionVersion)) {
			return false;
		}
		ITlsCrypto crypto = state.clientContext.Crypto;
		ITlsSecret sessionMasterSecret = TlsUtilities.GetSessionMasterSecret(crypto, sessionParameters.MasterSecret);
		if (null == sessionMasterSecret) {
			return false;
		}
		state.tlsSession = sessionToResume;
		state.sessionParameters = sessionParameters;
		state.sessionMasterSecret = sessionMasterSecret;
		return true;
	}

	protected virtual void InvalidateSession(DtlsClientProtocol.ClientHandshakeState state) {
		if (state.tlsSession != null) {
			state.tlsSession.Invalidate();
		}
		CancelSession(state);
	}

	/// <summary>
	/// Whether a ServerHello body is a HelloRetryRequest (RFC 8446 4.1.3: a ServerHello whose 'random' is the
	/// special value). Used only to route the message; all validation is left to
	/// <see cref="DtlsClientProtocol.Process13HelloRetryRequest"/> or <see cref="DtlsClientProtocol.ProcessServerHello"/>.
	/// </summary>
	protected static bool IsHelloRetryRequest(byte[] body) {
		return ServerHello.Parse(new ByteArrayInputStream(body)).IsHelloRetryRequest;
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.process13HelloRetryRequest. The "cookie" extension carried here is the
	/// RFC 8446 4.2.2 retry token: opaque to the client, which simply echoes it in its second ClientHello.
	/// </summary>
	protected virtual void Process13HelloRetryRequest(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		/*
		 * RFC 9147 5.3. The second ClientHello is still a plaintext record, carrying 'legacy_record_version'
		 * 0xFEFD.
		 */
		state.recordLayer.SetWriteVersion(ProtocolVersion.DTLSv12);
		ServerHello helloRetryRequest = ServerHello.Parse(new ByteArrayInputStream(body));
		/*
		 * RFC 8446 4.1.4. Upon receipt of a HelloRetryRequest, the client MUST check the legacy_version,
		 * legacy_session_id_echo, cipher_suite, and legacy_compression_method as specified in Section 4.1.3
		 * and then process the extensions, starting with determining the version using "supported_versions".
		 */
		ProtocolVersion legacy_version = helloRetryRequest.Version;
		byte[] legacy_session_id_echo = helloRetryRequest.SessionID;
		int cipherSuite = helloRetryRequest.CipherSuite;
		// NOTE: legacy_compression_method checked during ServerHello parsing
		if (!ProtocolVersion.DTLSv12.Equals(legacy_version) || !Arrays.AreEqual(state.clientHello.SessionID, legacy_session_id_echo) || !TlsUtilities.IsValidCipherSuiteSelection(state.clientHello.CipherSuites, cipherSuite)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(helloRetryRequest.Extensions, (Hashtable<object, object>)null);
		if (null == extensions) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "no extensions found");
		}
		TlsUtilities.CheckExtensionData13(extensions, HandshakeType.hello_retry_request, AlertDescription.illegal_parameter);
		{
			/*
			 * RFC 8446 4.2. Implementations MUST NOT send extension responses if the remote endpoint did not
			 * send the corresponding extension requests, with the exception of the "cookie" extension in the
			 * HelloRetryRequest. Upon receiving such an extension, an endpoint MUST abort the handshake with
			 * an "unsupported_extension" alert.
			 */
			Enumeration<object> e = extensions.Keys();
			while (e.HasMoreElements()) {
				int? extType = (int?)e.NextElement();
				int extensionType = extType.IntValue();
				if (ExtensionType.cookie == extensionType) {
					continue;
				}
				if (null == TlsUtilities.GetExtensionData(state.clientExtensions, extType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in HelloRetryRequest: " + ExtensionType.GetText(extensionType));
				}
			}
		}
		ProtocolVersion server_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		if (null == server_version) {
			throw new TlsFatalAlert(AlertDescription.missing_extension, "missing extension response: " + ExtensionType.GetText(ExtensionType.supported_versions));
		}
		if (!ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(server_version) || server_version.IsLaterVersionOf(ProtocolVersion.DTLSv13)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid version selected: " + server_version);
		}
		if (!TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, server_version)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid cipher suite for selected version");
		}
		if (null != state.clientBinders) {
			if (!Arrays.Contains(state.clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_dhe_ke)) {
				state.clientBinders = null;
				client.NotifySelectedPsk(null);
			}
		}
		byte[] cookie = TlsExtensionsUtilities.GetCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		int selectedGroup = TlsExtensionsUtilities.GetKeyShareHelloRetryRequest(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
		/*
		 * RFC 9846 4.2.4. A HelloRetryRequest "SHOULD contain the minimal set of extensions necessary for the
		 * client to generate a correct ClientHello pair", and the client "MUST abort the handshake with an
		 * "illegal_parameter" alert if the HelloRetryRequest would not result in any change in the
		 * ClientHello". So "key_share" is optional: a HelloRetryRequest carrying only a cookie is the RFC 9147
		 * 5.1 cookie exchange, which a DTLS 1.3 server SHOULD perform on every handshake and which "Clients
		 * MUST be prepared to do", and the original shares then stand (RFC 9846 4.2.2: they are replaced only
		 * "If a "key_share" extension was supplied in the HelloRetryRequest").
		 *
		 * TODO[dtls13:psk_ke] RFC 9846 4.3.8. Servers [..] MUST NOT send a KeyShareEntry when using the
		 * "psk_ke" PskKeyExchangeMode; no PSK is offered yet.
		 */
		if (selectedGroup < 0) {
			if (null == cookie) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "HelloRetryRequest would not change the ClientHello");
			}
		}
		else {
			/*
			 * RFC 9846 4.3.8. Upon receipt of this [Key Share] extension in a HelloRetryRequest, the client
			 * MUST verify that (1) the selected_group field corresponds to a group which was provided in the
			 * "supported_groups" extension in the original ClientHello and (2) the selected_group field does
			 * not correspond to a group which was provided in the "key_share" extension in the original
			 * ClientHello. If either of these checks fails, then the client MUST abort the handshake with an
			 * "illegal_parameter" alert.
			 */
			if (!TlsUtilities.IsValidKeyShareSelection(server_version, securityParameters.ClientSupportedGroups, state.clientAgreements, selectedGroup)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "invalid key_share selected");
			}
		}
		// NOTE: Also checks that this is a version the client offered, and notifies the TlsClient
		ReportServerVersion(state, server_version);
		securityParameters.resumedSession = false;
		securityParameters.sessionID = TlsUtilities.EmptyBytes;
		client.NotifySessionID(TlsUtilities.EmptyBytes);
		TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
		client.NotifySelectedCipherSuite(cipherSuite);
		if (selectedGroup >= 0) {
			securityParameters.negotiatedGroup = selectedGroup;
			// The original shares are dropped: the second ClientHello carries one for the selected group
			state.clientAgreements = null;
		}
		// else the original shares and their agreements stand, and the ServerHello chooses among them
		state.retryCookie = cookie;
		state.retryGroup = selectedGroup;
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.send13ClientHelloRetry, except that the message goes out through
	/// DTLSReliableHandshake and RFC 9147 5 drops the TLS 1.3 compatibility-mode change_cipher_spec that
	/// precedes it there.
	/// </summary>
	/// <remarks>
	/// RFC 8446 4.1.2: the second ClientHello repeats the first unchanged except for the "key_share",
	/// "early_data", "cookie", "pre_shared_key" and "padding" extensions, which is why the ClientHello object
	/// itself is kept and re-encoded. Its 'legacy_cookie' field stays empty: RFC 9147 5.3 keeps that field
	/// only for backwards compatibility with the DTLS 1.2 HelloVerifyRequest exchange.
	/// </remarks>
	protected virtual byte[] Generate13ClientHelloRetry(DtlsClientProtocol.ClientHandshakeState state) {
		ClientHello clientHello = state.clientHello;
		/*
		 * This is state.clientExtensions itself (ClientHello keeps the table it was given, not a copy), as in
		 * TlsClientProtocol.send13ClientHelloRetry. The edits below are therefore what the later checks of
		 * the server's extensions against the ones offered (e.g. receive13EncryptedExtensions) see, which is
		 * what RFC 9846 4.2 wants: the second ClientHello is the offer the server answered.
		 */
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_cookie);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_early_data);
		clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_pre_shared_key);
		/*
		 * RFC 9846 4.3.2. When sending the new ClientHello, the client MUST copy the contents of the
		 * extension received in the HelloRetryRequest into a "cookie" extension in the new ClientHello.
		 */
		if (null != state.retryCookie) {
			TlsExtensionsUtilities.AddCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions), state.retryCookie);
			state.retryCookie = null;
		}
		/*
		 * TODO[dtls13-psk] Update the "pre_shared_key" extension if present, by recomputing the
		 * "obfuscated_ticket_age" and binder values (TlsUtils.addPreSharedKeyToClientHelloRetry). No PSK is
		 * ever offered yet, so there is nothing to recompute.
		 */
		/*
		 * RFC 9846 4.3.8. [..] when sending the new ClientHello, the client MUST replace the original
		 * "key_share" extension with one containing only a new KeyShareEntry for the group indicated in the
		 * selected_group field of the triggering HelloRetryRequest. A HelloRetryRequest without "key_share"
		 * (the cookie exchange) leaves the original shares, and their agreements, as they are (RFC 9846 4.2.2).
		 */
		if (state.retryGroup >= 0) {
			clientHelloExtensions.Remove(TlsExtensionsUtilities.EXT_key_share);
			state.clientAgreements = TlsUtilities.AddKeyShareToClientHelloRetry(state.clientContext, clientHelloExtensions, state.retryGroup);
		}
		/*
		 * TODO[dtls13] Optionally adding, removing, or changing the length of the "padding" extension
		 * [RFC7685].
		 */
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		clientHello.Encode(state.clientContext, buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.process13ServerHello: check the ServerHello against the ClientHello that was
	/// sent, then run the RFC 8446 7.1 key schedule as far as the handshake secret.
	/// </summary>
	protected virtual void Process13ServerHello(DtlsClientProtocol.ClientHandshakeState state, ServerHello serverHello, bool afterHelloRetryRequest) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		/*
		 * RFC 8446 4.1.4. A HelloRetryRequest is handled in clientHandshake, ahead of this; reaching here
		 * with one means a second one, which must be refused.
		 */
		if (serverHello.IsHelloRetryRequest) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message, "HelloRetryRequest received where a ServerHello was expected");
		}
		ProtocolVersion legacy_version = serverHello.Version;
		byte[] legacy_session_id_echo = serverHello.SessionID;
		int cipherSuite = serverHello.CipherSuite;
		// NOTE: legacy_compression_method checked during ServerHello parsing
		if (!ProtocolVersion.DTLSv12.Equals(legacy_version) || !Arrays.AreEqual(state.clientHello.SessionID, legacy_session_id_echo)) {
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
			if (!TlsUtilities.IsValidCipherSuiteSelection(state.clientHello.CipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			securityParameters.resumedSession = false;
			securityParameters.sessionID = TlsUtilities.EmptyBytes;
			client.NotifySessionID(TlsUtilities.EmptyBytes);
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			client.NotifySelectedCipherSuite(cipherSuite);
		}
		state.clientHello = null;
		// NOTE: Apparently downgrade marker mechanism not used for (D)TLS 1.3+
		securityParameters.serverRandom = serverHello.Random;
		securityParameters.secureRenegotiation = false;
		/*
		 * RFC 8446 Appendix D. Because TLS 1.3 always hashes in the transcript up to the server
		 * Finished, implementations which support both TLS 1.3 and earlier versions SHOULD indicate
		 * the use of the Extended Master Secret extension in their APIs whenever TLS 1.3 is used.
		 */
		securityParameters.extendedMasterSecret = true;
		/*
		 * RFC 8446 4.4.2.1. OCSP information is carried in an extension of the CertificateEntry for the
		 * certificate it answers for, so there is nothing to echo here and no "certificate_status" message
		 * to expect; a version of 1 records only that we asked.
		 */
		securityParameters.statusRequestVersion = state.clientExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
		ITlsSecret pskEarlySecret = null;
		{
			int selected_identity = TlsExtensionsUtilities.GetPreSharedKeyServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
			ITlsPsk selectedPSK = null;
			if (selected_identity >= 0) {
				if (null == state.clientBinders || selected_identity >= state.clientBinders.m_psks.Length) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				selectedPSK = state.clientBinders.m_psks[selected_identity];
				if (selectedPSK.PrfAlgorithm != securityParameters.PRFAlgorithm) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				pskEarlySecret = state.clientBinders.m_earlySecrets[selected_identity];
				state.selectedPSK13 = true;
			}
			client.NotifySelectedPsk(selectedPSK);
		}
		ITlsSecret sharedSecret = null;
		{
			KeyShareEntry serverShare = TlsExtensionsUtilities.GetKeyShareServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
			if (null == serverShare) {
				if (afterHelloRetryRequest || pskEarlySecret == null || !Arrays.Contains(state.clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_ke)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
			}
			else {
				if (pskEarlySecret != null && !Arrays.Contains(state.clientBinders.m_pskKeyExchangeModes, PskKeyExchangeMode.psk_dhe_ke)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				int namedGroup = serverShare.NamedGroup;
				ITlsAgreement agreement = (ITlsAgreement)state.clientAgreements.Get(Integers.ValueOf(namedGroup));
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
		state.clientAgreements = null;
		state.clientBinders = null;
		TlsUtilities.Establish13PhaseSecrets(clientContext, pskEarlySecret, sharedSecret);
		InvalidateSession(state);
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, null);
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.process13ServerHelloCoda. Where the stream class hands the new cipher to
	/// RecordStream, DTLS installs it as the pending epoch and switches both directions to it: RFC 9147 6.1
	/// reserves epoch 1 for early data, so the handshake traffic keys are epoch 2. RFC 9147 5 drops the TLS
	/// 1.3 compatibility-mode change_cipher_spec, so none is sent.
	/// </summary>
	protected virtual void Process13ServerHelloCoda(DtlsClientProtocol.ClientHandshakeState state, ITlsHandshakeHash handshakeHash, bool afterHelloRetryRequest) {
		TlsClientContextImpl clientContext = state.clientContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		byte[] serverHelloTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshakeHash);
		TlsUtilities.Establish13PhaseHandshake(clientContext, serverHelloTranscriptHash, null);
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(clientContext));
		recordLayer.EnablePendingEpochWrite();
		recordLayer.EnablePendingEpochRead();
	}

	/// <summary>Mirrors TlsClientProtocol.receive13CertificateRequest.</summary>
	protected virtual void Receive13CertificateRequest(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		/*
		 * RFC 8446 4.3.2. A server which is authenticating with a certificate MAY optionally
		 * request a certificate from the client.
		 */
		if (state.selectedPSK13) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		CertificateRequest certificateRequest = CertificateRequest.Parse(state.clientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		if (!certificateRequest.HasCertificateRequestContext(TlsUtilities.EmptyBytes)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		state.certificateRequest = certificateRequest;
		TlsUtilities.EstablishServerSigAlgs(state.clientContext.SecurityParametersHandshake, certificateRequest);
	}

	/// <summary>Mirrors TlsClientProtocol.receive13EncryptedExtensions.</summary>
	protected virtual void Receive13EncryptedExtensions(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		byte[] extBytes = TlsUtilities.ReadOpaque16(buf);
		TlsProtocol.AssertEmpty(buf);
		state.serverExtensions = TlsProtocol.ReadExtensionsData13(HandshakeType.encrypted_extensions, extBytes);
		{
			/*
			 * RFC 8446 4.2. Implementations MUST NOT send extension responses if the remote
			 * endpoint did not send the corresponding extension requests, with the exception of the
			 * "cookie" extension in the HelloRetryRequest. Upon receiving such an extension, an
			 * endpoint MUST abort the handshake with an "unsupported_extension" alert.
			 */
			Enumeration<object> e = state.serverExtensions.Keys();
			while (e.HasMoreElements()) {
				int? extType = (int?)e.NextElement();
				if (null == TlsUtilities.GetExtensionData(state.clientExtensions, extType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in EncryptedExtensions: " + ExtensionType.GetText(extType.IntValue()));
				}
			}
		}
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		securityParameters.applicationProtocolSet = true;
		Hashtable<object, object> sessionClientExtensions = state.clientExtensions;
		Hashtable<object, object> sessionServerExtensions = state.serverExtensions;
		if (securityParameters.IsResumedSession) {
			sessionClientExtensions = null;
			sessionServerExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(state.sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null);
		}
		securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
		securityParameters.encryptThenMAC = false;
		securityParameters.truncatedHMac = false;
		if (!securityParameters.IsResumedSession) {
			// RFC 8446 4.4.2.1. See the note in process13ServerHello.
			securityParameters.statusRequestVersion = state.clientExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
			ITlsCrypto crypto = clientContext.Crypto;
			securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension13(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
			securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension13(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
		}
		state.expectSessionTicket = false;
		if (null != sessionClientExtensions) {
			client.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		}
		DtlsProtocol.ApplyMaxFragmentLengthExtension(state.recordLayer, securityParameters.MaxFragmentLength);
	}

	/// <summary>Mirrors TlsClientProtocol.receive13ServerCertificate.</summary>
	protected virtual void Receive13ServerCertificate(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		if (state.selectedPSK13) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		state.authentication = TlsUtilities.Receive13ServerCertificate(state.clientContext, state.client, state.clientExtensions, new ByteArrayInputStream(body));
		// NOTE: In (D)TLS 1.3 we don't have to wait for a possible CertificateStatus message.
		TlsUtilities.ProcessServerCertificate(state.clientContext, null, null, state.authentication, state.clientExtensions, state.serverExtensions);
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.receive13ServerCertificateVerify. The transcript passed in must exclude the
	/// CertificateVerify message itself, which is why it is read with a delayed digest.
	/// </summary>
	protected virtual void Receive13ServerCertificateVerify(DtlsClientProtocol.ClientHandshakeState state, byte[] body, ITlsHandshakeHash handshakeHash) {
		TlsClientContextImpl clientContext = state.clientContext;
		Certificate serverCertificate = clientContext.SecurityParametersHandshake.PeerCertificate;
		if (null == serverCertificate || serverCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		CertificateVerify certificateVerify = CertificateVerify.Parse(clientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.Verify13CertificateVerifyServer(clientContext, handshakeHash, certificateVerify);
	}

	/// <summary>
	/// Mirrors TlsClientProtocol.receive13ServerFinished (TlsProtocol.process13FinishedMessage). The
	/// transcript passed in must exclude the Finished message itself.
	/// </summary>
	protected virtual void Receive13ServerFinished(DtlsClientProtocol.ClientHandshakeState state, byte[] body, ITlsHandshakeHash handshakeHash) {
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(clientContext, handshakeHash, true);
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		byte[] verify_data = TlsUtilities.ReadFully(expected_verify_data.Length, buf);
		TlsProtocol.AssertEmpty(buf);
		if (!Arrays.ConstantTimeAreEqual(expected_verify_data, verify_data)) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
		securityParameters.peerVerifyData = expected_verify_data;
		securityParameters.tlsUnique = null;
	}

	protected virtual void ProcessCertificateRequest(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		if (null == state.authentication) {
			/*
			 * RFC 2246 7.4.4. It is a fatal handshake_failure alert for an anonymous server to
			 * request client identification.
			 */
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		CertificateRequest certificateRequest = CertificateRequest.Parse(state.clientContext, buf);
		TlsProtocol.AssertEmpty(buf);
		state.certificateRequest = TlsUtilities.ValidateCertificateRequest(certificateRequest, state.keyExchange);
	}

	protected virtual void ProcessCertificateStatus(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		// TODO[tls13] Ensure this cannot happen for (D)TLS1.3+
		state.certificateStatus = CertificateStatus.Parse(state.clientContext, buf);
		TlsProtocol.AssertEmpty(buf);
	}

	protected virtual byte[] ProcessHelloVerifyRequest(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		ProtocolVersion server_version = TlsUtilities.ReadVersion(buf);
		/*
		 * RFC 6347 This specification increases the cookie size limit to 255 bytes for greater
		 * future flexibility. The limit remains 32 for previous versions of DTLS.
		 */
		int maxCookieLength = ProtocolVersion.DTLSv12.IsEqualOrEarlierVersionOf(server_version) ? 255 : 32;
		byte[] cookie = TlsUtilities.ReadOpaque8(buf, 0, maxCookieLength);
		TlsProtocol.AssertEmpty(buf);
		// TODO Seems this behaviour is not yet in line with OpenSSL for DTLS 1.2
		//        reportServerVersion(state, server_version);
		if (!server_version.IsEqualOrEarlierVersionOf(state.clientContext.ClientVersion)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return cookie;
	}

	protected virtual void ProcessNewSessionTicket(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		NewSessionTicket newSessionTicket = NewSessionTicket.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		state.client.NotifyNewSessionTicket(newSessionTicket);
	}

	protected virtual void ProcessServerCertificate(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		state.authentication = TlsUtilities.ReceiveServerCertificate(state.clientContext, state.client, new ByteArrayInputStream(body));
	}

	protected virtual void ProcessServerHello(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ITlsClient client = state.client;
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		ServerHello serverHello = ServerHello.Parse(buf);
		Hashtable<object, object> serverHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(serverHello.Extensions, (Hashtable<object, object>)null);
		ProtocolVersion legacy_version = serverHello.Version;
		ProtocolVersion supported_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
		ProtocolVersion server_version;
		if (null == supported_version) {
			server_version = legacy_version;
		}
		else {
			if (!ProtocolVersion.DTLSv12.Equals(legacy_version) || !ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(supported_version)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			server_version = supported_version;
		}
		// NOT renegotiating
		{
			ReportServerVersion(state, server_version);
		}
		// NOTE: This is integrated into reportServerVersion call above
		//        TlsUtils.negotiatedVersionDTLSClient(clientContext, state.client);
		if (ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(server_version)) {
			Process13ServerHello(state, serverHello, state.afterHelloRetryRequest);
			return;
		}
		int[] offeredCipherSuites = state.offeredCipherSuites;
		state.clientHello = null;
		state.retryCookie = null;
		state.retryGroup = -1;
		securityParameters.serverRandom = serverHello.Random;
		if (!clientContext.ClientVersion.Equals(server_version)) {
			TlsUtilities.CheckDowngradeMarker(server_version, securityParameters.ServerRandom);
		}
		{
			byte[] selectedSessionID = serverHello.SessionID;
			securityParameters.sessionID = selectedSessionID;
			client.NotifySessionID(selectedSessionID);
			securityParameters.resumedSession = selectedSessionID.Length > 0 && state.tlsSession != null && Arrays.AreEqual(selectedSessionID, state.tlsSession.SessionID);
			if (securityParameters.IsResumedSession) {
				if (serverHello.CipherSuite != state.sessionParameters.CipherSuite || !securityParameters.NegotiatedVersion.Equals(state.sessionParameters.NegotiatedVersion)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "ServerHello parameters do not match resumed session");
				}
			}
		}
		/*
		 * Find out which CipherSuite the server has chosen and check that it was one of the offered
		 * ones, and is a valid selection for the negotiated version.
		 */
		{
			int cipherSuite = DtlsProtocol.ValidateSelectedCipherSuite(serverHello.CipherSuite, AlertDescription.illegal_parameter);
			if (!TlsUtilities.IsValidCipherSuiteSelection(offeredCipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "ServerHello selected invalid cipher suite");
			}
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			client.NotifySelectedCipherSuite(cipherSuite);
		}
		/*
		 * RFC 3546 2.2 Note that the extended server hello message is only sent in response to an
		 * extended client hello message. However, see RFC 5746 exception below. We always include
		 * the SCSV, so an Extended Server Hello is always allowed.
		 */
		state.serverExtensions = serverHelloExtensions;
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
				if (!TlsUtilities.HasExtension(state.clientExtensions, extType)) {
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
		// NOT renegotiating
		{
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
		client.NotifySecureRenegotiation(securityParameters.IsSecureRenegotiation);
		// extended_master_secret
		{
			bool negotiatedEMS = false;
			if (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions))) {
				negotiatedEMS = TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
				if (TlsUtilities.IsExtendedMasterSecretOptional(server_version)) {
					if (!negotiatedEMS && client.RequiresExtendedMasterSecret()) {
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
		if (securityParameters.IsResumedSession && securityParameters.IsExtendedMasterSecret != state.sessionParameters.IsExtendedMasterSecret) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure, "Server resumed session with mismatched extended_master_secret negotiation");
		}
		/*
		 * RFC 7301 3.1. When session resumption or session tickets [...] are used, the previous
		 * contents of this extension are irrelevant, and only the values in the new handshake
		 * messages are considered.
		 */
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
		securityParameters.applicationProtocolSet = true;
		// Connection ID
		if (ProtocolVersion.DTLSv12.Equals(securityParameters.NegotiatedVersion)) {
			/*
			 * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
			 * negotiated afresh.
			 */
			byte[] serverConnectionID = TlsExtensionsUtilities.GetConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
			if (serverConnectionID != null) {
				byte[] clientConnectionID = TlsExtensionsUtilities.GetConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.clientExtensions));
				if (clientConnectionID == null) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				securityParameters.connectionIDLocal = serverConnectionID;
				securityParameters.connectionIDPeer = clientConnectionID;
			}
		}
		// Heartbeats
		{
			HeartbeatExtension heartbeatExtension = TlsExtensionsUtilities.GetHeartbeatExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
			if (null == heartbeatExtension) {
				state.heartbeat = null;
				state.heartbeatPolicy = HeartbeatMode.peer_not_allowed_to_send;
			}
			else if (HeartbeatMode.peer_allowed_to_send != heartbeatExtension.Mode) {
				state.heartbeat = null;
			}
		}
		Hashtable<object, object> sessionClientExtensions = state.clientExtensions;
		Hashtable<object, object> sessionServerExtensions = serverHelloExtensions;
		if (securityParameters.IsResumedSession) {
			sessionClientExtensions = null;
			sessionServerExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(state.sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null);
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
				ITlsCrypto crypto = clientContext.Crypto;
				securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
				securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension(crypto, sessionClientExtensions, sessionServerExtensions, AlertDescription.illegal_parameter);
				state.expectSessionTicket = TlsUtilities.HasExpectedEmptyExtensionData(sessionServerExtensions, TlsProtocol.EXT_SessionTicket, AlertDescription.illegal_parameter);
			}
		}
		if (sessionClientExtensions != null) {
			client.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions));
		}
	}

	protected virtual void ProcessServerKeyExchange(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		state.keyExchange.ProcessServerKeyExchange(buf);
		TlsProtocol.AssertEmpty(buf);
	}

	protected virtual void ProcessServerSupplementalData(DtlsClientProtocol.ClientHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		Vector<object> serverSupplementalData = TlsProtocol.ReadSupplementalDataMessage(buf);
		state.client.ProcessServerSupplementalData(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(serverSupplementalData));
	}

	/// <summary>
	/// Determine the protocol version a ServerHello selects, without otherwise processing it: the
	/// "supported_versions" extension if present (RFC 8446 4.2.1), else 'legacy_version'. Used only to route
	/// the ServerHello; all validation of the pair is left to <see cref="DtlsClientProtocol.ProcessServerHello"/>.
	/// </summary>
	protected static ProtocolVersion ReadSelectedVersion(byte[] body) {
		ServerHello serverHello = ServerHello.Parse(new ByteArrayInputStream(body));
		ProtocolVersion supported_version = TlsExtensionsUtilities.GetSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(serverHello.Extensions, (Hashtable<object, object>)null)));
		return null != supported_version ? supported_version : serverHello.Version;
	}

	protected virtual void ReportServerVersion(DtlsClientProtocol.ClientHandshakeState state, ProtocolVersion server_version) {
		TlsClientContextImpl clientContext = state.clientContext;
		SecurityParameters securityParameters = clientContext.SecurityParametersHandshake;
		ProtocolVersion currentServerVersion = securityParameters.NegotiatedVersion;
		if (null != currentServerVersion) {
			if (!currentServerVersion.Equals(server_version)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			return;
		}
		if (!ProtocolVersion.Contains(clientContext.ClientSupportedVersions, server_version)) {
			throw new TlsFatalAlert(AlertDescription.protocol_version);
		}
		// TODO[dtls13] Read draft/RFC for guidance on the legacy_record_version field
		//        ProtocolVersion legacy_record_version = server_version.isLaterVersionOf(ProtocolVersion.DTLSv12)
		//            ?   ProtocolVersion.DTLSv12
		//            :   server_version;
		//
		//        recordLayer.setWriteVersion(legacy_record_version);
		securityParameters.m_negotiatedVersion = server_version;
		TlsUtilities.NegotiatedVersionDTLSClient(clientContext, state.client);
	}

	protected static byte[] PatchClientHelloWithCookie(byte[] clientHelloBody, byte[] cookie) {
		int sessionIDPos = 34;
		int sessionIDLength = TlsUtilities.ReadUint8(clientHelloBody, sessionIDPos);
		int cookieLengthPos = sessionIDPos + 1 + sessionIDLength;
		int cookiePos = cookieLengthPos + 1;
		byte[] patched = new byte[clientHelloBody.Length + cookie.Length];
		JavaSystem.Arraycopy(clientHelloBody, 0, patched, 0, cookieLengthPos);
		TlsUtilities.CheckUint8(cookie.Length);
		TlsUtilities.WriteUint8(cookie.Length, patched, cookieLengthPos);
		JavaSystem.Arraycopy(cookie, 0, patched, cookiePos, cookie.Length);
		JavaSystem.Arraycopy(clientHelloBody, cookiePos, patched, cookiePos + cookie.Length, clientHelloBody.Length - cookiePos);
		return patched;
	}

	protected internal partial class ClientHandshakeState {
		internal ITlsClient client = null;

		internal TlsClientContextImpl clientContext = null;

		internal DtlsRecordLayer recordLayer = null;

		internal ITlsSession tlsSession = null;

		internal SessionParameters sessionParameters = null;

		internal ITlsSecret sessionMasterSecret = null;

		internal SessionParameters.Builder sessionParametersBuilder = null;

		internal ClientHello clientHello = null;

		internal int[] offeredCipherSuites = null;

		internal bool selectedPSK13 = false;

		internal Hashtable<object, object> clientExtensions = null;

		internal Hashtable<object, object> serverExtensions = null;

		internal bool expectSessionTicket = false;

		internal Hashtable<object, object> clientAgreements = null;

		internal OfferedPsks.BindersConfig clientBinders = null;

		internal bool offeringDTLSv12Minus = false;

		internal bool helloVerifyRequested = false;

		internal bool afterHelloRetryRequest = false;

		internal byte[] retryCookie = null;

		internal int retryGroup = -1;

		internal ITlsKeyExchange keyExchange = null;

		internal ITlsAuthentication authentication = null;

		internal CertificateStatus certificateStatus = null;

		internal CertificateRequest certificateRequest = null;

		internal ITlsHeartbeat heartbeat = null;

		internal short heartbeatPolicy = HeartbeatMode.peer_not_allowed_to_send;
	}
}
