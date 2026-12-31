namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public partial class DtlsServerProtocol : DtlsProtocol {
	protected bool m_verifyRequests = true;

	public DtlsServerProtocol() {
	}

	public virtual bool VerifyRequests {
		get {
			return m_verifyRequests;
		}
	}

	public virtual void SetVerifyRequests(bool verifyRequests) {
		this.m_verifyRequests = verifyRequests;
	}

	public virtual DtlsTransport Accept(ITlsServer server, IDatagramTransport transport) {
		return Accept(server, transport, null);
	}

	public virtual DtlsTransport Accept(ITlsServer server, IDatagramTransport transport, DtlsRequest request) {
		if (server == null) {
			throw new System.ArgumentException("'server' cannot be null");
		}
		if (transport == null) {
			throw new System.ArgumentException("'transport' cannot be null");
		}
		TlsServerContextImpl serverContext = new TlsServerContextImpl(server.Crypto);
		server.Init(serverContext);
		serverContext.HandshakeBeginning(server);
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		securityParameters.extendedPadding = server.ShouldUseExtendedPadding();
		DtlsRecordLayer recordLayer = new DtlsRecordLayer(serverContext, server, transport);
		server.NotifyCloseHandle(recordLayer);
		DtlsServerProtocol.ServerHandshakeState state = new DtlsServerProtocol.ServerHandshakeState();
		state.server = server;
		state.serverContext = serverContext;
		state.recordLayer = recordLayer;
		try {
			return ServerHandshake(state, request);
		}
		catch (TlsFatalAlertReceived fatalAlertReceived) {
			//            assert recordLayer.isFailed();
			InvalidateSession(state);
			throw fatalAlertReceived;
		}
		catch (TlsFatalAlert fatalAlert) {
			AbortServerHandshake(state, fatalAlert.AlertDescription);
			throw fatalAlert;
		}
		catch (System.IO.IOException e) {
			AbortServerHandshake(state, AlertDescription.internal_error);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			AbortServerHandshake(state, AlertDescription.internal_error);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		finally {
			securityParameters.Clear();
		}
	}

	protected virtual void AbortServerHandshake(DtlsServerProtocol.ServerHandshakeState state, short alertDescription) {
		state.recordLayer.Fail(alertDescription);
		InvalidateSession(state);
	}

	protected virtual DtlsTransport ServerHandshake(DtlsServerProtocol.ServerHandshakeState state, DtlsRequest request) {
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		DtlsReliableHandshake handshake = new DtlsReliableHandshake(serverContext, recordLayer, server.GetHandshakeTimeoutMillis(), server.GetHandshakeResendTimeMillis(), request, TlsUtilities.GetMaxHandshakeMessageSize(server));
		DtlsReliableHandshake.Message clientMessage = null;
		if (null == request) {
			clientMessage = handshake.ReceiveMessage();
			if (clientMessage.Type == HandshakeType.client_hello) {
				ProcessClientHello(state, clientMessage.Body);
			}
			else {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			clientMessage = null;
		}
		else {
			/*
			 * Reached through accept(TlsServer, DatagramTransport, DTLSRequest), i.e. behind DTLSVerifier,
			 * so this ClientHello arrived through the DTLS 1.2 cookie exchange: DTLSVerifier only produces a
			 * DTLSRequest for a ClientHello carrying a cookie it has verified, though it need not have sent
			 * the HelloVerifyRequest itself during this call - see the check in generateServerHello.
			 */
			state.afterHelloVerifyRequest = true;
			ProcessClientHello(state, request.GetClientHello());
			request = null;
		}
		{
			byte[] serverHelloBody = GenerateServerHello(state);
			if (state.helloRetryRequestSent) {
				/*
				 * RFC 8446 4.4.1. The transcript of a handshake with a HelloRetryRequest begins with a
				 * synthetic "message_hash" message standing in for the first ClientHello, so the first
				 * ClientHello must be hashed and replaced before the HelloRetryRequest is hashed after it.
				 * DTLSReliableHandshake digests a message as it is sent or received, so the substitution has
				 * to happen here, between the two.
				 */
				ITlsHandshakeHash handshakeHash = handshake.HandshakeHash;
				handshakeHash.NotifyPrfDetermined();
				TlsUtilities.AdjustTranscriptForRetry(handshakeHash);
				handshake.SendMessage(HandshakeType.server_hello, serverHelloBody);
				/*
				 * RFC 8446 4.1.2. The client answers with a fresh ClientHello echoing the cookie; RFC 9147
				 * 5.2 gives it the next message_seq, as the DTLS 1.2 cookie exchange does.
				 */
				ProcessClientHelloRetry(state, handshake.ReceiveMessageBody(HandshakeType.client_hello));
				serverHelloBody = Generate13ServerHello(state, true);
			}
			handshake.SendMessage(HandshakeType.server_hello, serverHelloBody);
		}
		handshake.HandshakeHash.NotifyPrfDetermined();
		if (TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
			handshake.HandshakeHash.SealHashAlgorithms();
			return ServerHandshake13(state, handshake, state.helloRetryRequestSent);
		}
		if (securityParameters.IsResumedSession) {
			securityParameters.masterSecret = state.sessionMasterSecret;
			recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(serverContext));
			// NOTE: Calculated exclusive of the Finished message itself
			securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(serverContext, handshake.HandshakeHash, true);
			handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
			// NOTE: Calculated exclusive of the actual Finished message from the client
			securityParameters.peerVerifyData = TlsUtilities.CalculateVerifyData(serverContext, handshake.HandshakeHash, false);
			ProcessFinished(handshake.ReceiveMessageBody(HandshakeType.finished), securityParameters.PeerVerifyData);
			handshake.Finish();
			if (securityParameters.IsExtendedMasterSecret && ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(securityParameters.NegotiatedVersion)) {
				securityParameters.tlsUnique = securityParameters.LocalVerifyData;
			}
			securityParameters.localCertificate = state.sessionParameters.LocalCertificate;
			securityParameters.peerCertificate = state.sessionParameters.PeerCertificate;
			securityParameters.pskIdentity = state.sessionParameters.PskIdentity;
			securityParameters.srpIdentity = state.sessionParameters.SrpIdentity;
			serverContext.HandshakeComplete(server, state.tlsSession);
			recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
			return new DtlsTransport(recordLayer);
		}
		Vector<object> serverSupplementalData = Org.BouncyCastle.Sharpen.NetCollections.From(server.ServerSupplementalData, (Vector<object>)null);
		if (serverSupplementalData != null) {
			byte[] supplementalDataBody = DtlsProtocol.GenerateSupplementalData(serverSupplementalData);
			handshake.SendMessage(HandshakeType.supplemental_data, supplementalDataBody);
		}
		state.keyExchange = TlsUtilities.InitKeyExchangeServer(serverContext, server);
		ITlsCredentials serverCredentials = null;
		if (!KeyExchangeAlgorithm.IsAnonymous(securityParameters.KeyExchangeAlgorithm)) {
			serverCredentials = TlsUtilities.EstablishServerCredentials(server);
		}
		// Server certificate
		{
			Certificate serverCertificate = null;
			ByteArrayOutputStream endPointHash = new ByteArrayOutputStream();
			if (serverCredentials == null) {
				state.keyExchange.SkipServerCredentials();
			}
			else {
				state.keyExchange.ProcessServerCredentials(serverCredentials);
				serverCertificate = serverCredentials.Certificate;
				DtlsProtocol.SendCertificateMessage(serverContext, handshake, serverCertificate, endPointHash);
			}
			securityParameters.tlsServerEndPoint = endPointHash.ToByteArray();
			// TODO[RFC 3546] Check whether empty certificates is possible, allowed, or excludes CertificateStatus
			if (serverCertificate == null || serverCertificate.IsEmpty) {
				securityParameters.statusRequestVersion = 0;
			}
		}
		if (securityParameters.StatusRequestVersion > 0) {
			CertificateStatus certificateStatus = server.CertificateStatus;
			if (certificateStatus != null) {
				byte[] certificateStatusBody = GenerateCertificateStatus(state, certificateStatus);
				handshake.SendMessage(HandshakeType.certificate_status, certificateStatusBody);
			}
		}
		byte[] serverKeyExchange = state.keyExchange.GenerateServerKeyExchange();
		if (serverKeyExchange != null) {
			handshake.SendMessage(HandshakeType.server_key_exchange, serverKeyExchange);
		}
		if (serverCredentials != null) {
			state.certificateRequest = server.CertificateRequest;
			if (null == state.certificateRequest) {
				/*
				 * For static agreement key exchanges, CertificateRequest is required since
				 * the client Certificate message is mandatory but can only be sent if the
				 * server requests it.
				 */
				if (!state.keyExchange.RequiresCertificateVerify) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
			}
			else {
				if (TlsUtilities.IsTlsV12(serverContext) != (Org.BouncyCastle.Sharpen.NetCollections.From(state.certificateRequest.SupportedSignatureAlgorithms, (Vector<object>)null) != null)) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				state.certificateRequest = TlsUtilities.ValidateCertificateRequest(state.certificateRequest, state.keyExchange);
				TlsUtilities.EstablishServerSigAlgs(securityParameters, state.certificateRequest);
				if (ProtocolVersion.DTLSv12.Equals(securityParameters.NegotiatedVersion)) {
					TlsUtilities.TrackHashAlgorithms(handshake.HandshakeHash, Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null));
					if (serverContext.Crypto.HasAnyStreamVerifiers(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null)))) {
						handshake.HandshakeHash.ForceBuffering();
					}
				}
				else {
					if (serverContext.Crypto.HasAnyStreamVerifiersLegacy(state.certificateRequest.CertificateTypes)) {
						handshake.HandshakeHash.ForceBuffering();
					}
				}
			}
		}
		handshake.HandshakeHash.SealHashAlgorithms();
		if (null != state.certificateRequest) {
			byte[] certificateRequestBody = GenerateCertificateRequest(state, state.certificateRequest);
			handshake.SendMessage(HandshakeType.certificate_request, certificateRequestBody);
		}
		handshake.SendMessage(HandshakeType.server_hello_done, TlsUtilities.EmptyBytes);
		clientMessage = handshake.ReceiveMessage();
		if (clientMessage.Type == HandshakeType.supplemental_data) {
			ProcessClientSupplementalData(state, clientMessage.Body);
			clientMessage = handshake.ReceiveMessage();
		}
		else {
			server.ProcessClientSupplementalData(null);
		}
		if (state.certificateRequest == null) {
			state.keyExchange.SkipClientCredentials();
		}
		else {
			if (clientMessage.Type == HandshakeType.certificate) {
				ProcessClientCertificate(state, clientMessage.Body);
				clientMessage = handshake.ReceiveMessage();
			}
			else {
				if (TlsUtilities.IsTlsV12(serverContext)) {
					/*
					 * RFC 5246 If no suitable certificate is available, the client MUST send a
					 * certificate message containing no certificates.
					 *
					 * NOTE: In previous RFCs, this was SHOULD instead of MUST.
					 */
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				NotifyClientCertificate(state, Certificate.EmptyChain);
			}
		}
		if (clientMessage.Type == HandshakeType.client_key_exchange) {
			ProcessClientKeyExchange(state, clientMessage.Body);
		}
		else {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		securityParameters.sessionHash = TlsUtilities.GetCurrentPRFHash(handshake.HandshakeHash);
		TlsProtocol.EstablishMasterSecret(serverContext, state.keyExchange);
		state.keyExchange = null;
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(serverContext));
		/*
		 * RFC 5246 7.4.8 This message is only sent following a client certificate that has signing
		 * capability (i.e., all certificates except those containing fixed Diffie-Hellman
		 * parameters).
		 */
		{
			if (ExpectCertificateVerifyMessage(state)) {
				clientMessage = handshake.ReceiveMessageDelayedDigest(HandshakeType.certificate_verify);
				byte[] certificateVerifyBody = clientMessage.Body;
				ProcessCertificateVerify(state, certificateVerifyBody, handshake.HandshakeHash);
				handshake.PrepareToFinish();
				handshake.UpdateHandshakeMessagesDigest(clientMessage);
			}
			else {
				handshake.PrepareToFinish();
			}
		}
		clientMessage = null;
		// NOTE: Calculated exclusive of the actual Finished message from the client
		securityParameters.peerVerifyData = TlsUtilities.CalculateVerifyData(serverContext, handshake.HandshakeHash, false);
		ProcessFinished(handshake.ReceiveMessageBody(HandshakeType.finished), securityParameters.PeerVerifyData);
		if (state.expectSessionTicket) {
			/*
			 * TODO[new_session_ticket] Check the server-side rules regarding the session ID, since the client
			 * is going to ignore any session ID it received once it sees the new_session_ticket message.
			 */
			NewSessionTicket newSessionTicket = server.NewSessionTicket;
			byte[] newSessionTicketBody = GenerateNewSessionTicket(state, newSessionTicket);
			handshake.SendMessage(HandshakeType.new_session_ticket, newSessionTicketBody);
		}
		// NOTE: Calculated exclusive of the Finished message itself
		securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(serverContext, handshake.HandshakeHash, true);
		handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
		handshake.Finish();
		state.sessionMasterSecret = securityParameters.MasterSecret;
		state.sessionParameters = (new SessionParameters.Builder()).SetCipherSuite(securityParameters.CipherSuite).SetExtendedMasterSecret(securityParameters.IsExtendedMasterSecret).SetLocalCertificate(securityParameters.LocalCertificate).SetMasterSecret(serverContext.Crypto.AdoptSecret(state.sessionMasterSecret)).SetNegotiatedVersion(securityParameters.NegotiatedVersion).SetPeerCertificate(securityParameters.PeerCertificate).SetPskIdentity(securityParameters.PskIdentity).SetSrpIdentity(securityParameters.SrpIdentity).SetServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions)).Build();
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, state.sessionParameters);
		if (ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(securityParameters.NegotiatedVersion)) {
			securityParameters.tlsUnique = securityParameters.PeerVerifyData;
		}
		serverContext.HandshakeComplete(server, state.tlsSession);
		recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
		return new DtlsTransport(recordLayer);
	}

	/// <summary>
	/// The DTLS 1.3 server handshake, entered once the ServerHello selecting DTLS 1.3 has been sent. Mirrors
	/// the 1.3 portions of TlsServerProtocol.send13ServerHelloCoda and handle13HandshakeMessage: the server's
	/// flight goes out under the handshake traffic keys at epoch 2, and both directions move to the
	/// application traffic keys at epoch 3 once the client's Finished has been verified.
	/// </summary>
	protected virtual DtlsTransport ServerHandshake13(DtlsServerProtocol.ServerHandshakeState state, DtlsReliableHandshake handshake, bool afterHelloRetryRequest) {
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		byte[] serverFinishedTranscriptHash = Send13ServerHelloCoda(state, handshake, afterHelloRetryRequest);
		/*
		 * RFC 8446 4.4.2. A client that was sent a CertificateRequest always answers with a Certificate,
		 * carrying an empty certificate list when it declines, and follows it with a CertificateVerify only
		 * when that list is not empty. With no CertificateRequest sent, the client's flight is its Finished
		 * alone, and a Certificate or CertificateVerify here is unexpected - which is what the type check in
		 * receiveMessageDelayedDigest reports. This is the counterpart of TlsServerProtocol's
		 * skip13ClientCertificate and skip13ClientCertificateVerify, which make the same two rules explicit
		 * because its dispatcher reaches the Finished handler from either state.
		 */
		if (null != state.certificateRequest) {
			Receive13ClientCertificate(state, handshake.ReceiveMessageBody(HandshakeType.certificate));
			if (ExpectCertificateVerifyMessage(state)) {
				// NOTE: Verified over the transcript excluding the CertificateVerify message itself
				DtlsReliableHandshake.Message certificateVerifyMessage = handshake.ReceiveMessageDelayedDigest(HandshakeType.certificate_verify);
				Receive13ClientCertificateVerify(state, certificateVerifyMessage.Body, handshake.HandshakeHash);
				handshake.UpdateHandshakeMessagesDigest(certificateVerifyMessage);
			}
		}
		{
			// NOTE: Calculated exclusive of the actual Finished message from the client
			DtlsReliableHandshake.Message finishedMessage = handshake.ReceiveMessageDelayedDigest(HandshakeType.finished);
			Receive13ClientFinished(state, finishedMessage.Body, handshake.HandshakeHash);
			handshake.UpdateHandshakeMessagesDigest(finishedMessage);
		}
		/*
		 * RFC 9147 6.1. The application traffic keys are epoch 3. Unlike TLS 1.3, the write direction is
		 * not switched early: the server's flight must remain retransmissible at epoch 2 until the client's
		 * Finished proves it arrived.
		 */
		TlsUtilities.Establish13PhaseApplication(serverContext, serverFinishedTranscriptHash, null);
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(serverContext));
		recordLayer.EnablePendingEpochWrite();
		recordLayer.EnablePendingEpochRead();
		handshake.Finish();
		state.sessionMasterSecret = securityParameters.MasterSecret;
		state.sessionParameters = (new SessionParameters.Builder()).SetCipherSuite(securityParameters.CipherSuite).SetExtendedMasterSecret(securityParameters.IsExtendedMasterSecret).SetLocalCertificate(securityParameters.LocalCertificate).SetMasterSecret(serverContext.Crypto.AdoptSecret(state.sessionMasterSecret)).SetNegotiatedVersion(securityParameters.NegotiatedVersion).SetPeerCertificate(securityParameters.PeerCertificate).SetPskIdentity(securityParameters.PskIdentity).SetSrpIdentity(securityParameters.SrpIdentity).SetServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions)).Build();
		state.tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, state.sessionParameters);
		serverContext.HandshakeComplete(server, state.tlsSession);
		recordLayer.InitHeartbeat(state.heartbeat, HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy);
		return new DtlsTransport(recordLayer);
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.send13ServerHelloCoda: install the handshake traffic keys, then send
	/// EncryptedExtensions, Certificate, CertificateVerify and Finished.
	/// </summary>
	/// <returns>
	/// the transcript hash through the server's Finished, which the application traffic secrets are
	///         derived from once the client's Finished has been received.
	/// </returns>
	protected virtual byte[] Send13ServerHelloCoda(DtlsServerProtocol.ServerHandshakeState state, DtlsReliableHandshake handshake, bool afterHelloRetryRequest) {
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		DtlsRecordLayer recordLayer = state.recordLayer;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		byte[] serverHelloTranscriptHash = TlsUtilities.GetCurrentPRFHash(handshake.HandshakeHash);
		TlsUtilities.Establish13PhaseHandshake(serverContext, serverHelloTranscriptHash, null);
		/*
		 * RFC 9147 6.1. Epoch 1 is reserved for early data, so the handshake traffic keys are epoch 2. Both
		 * directions switch: the rest of the server's flight and the client's whole flight are protected.
		 */
		recordLayer.InitPendingEpoch(TlsUtilities.InitCipher(serverContext));
		recordLayer.EnablePendingEpochWrite();
		recordLayer.EnablePendingEpochRead();
		handshake.SendMessage(HandshakeType.encrypted_extensions, Generate13EncryptedExtensions(state.serverExtensions));
		if (state.selectedPSK13) {
			/*
			 * For PSK-only key exchange, there's no CertificateRequest, Certificate, CertificateVerify.
			 */
		}
		else {
			// CertificateRequest
			{
				state.certificateRequest = server.CertificateRequest;
				if (null != state.certificateRequest) {
					/*
					 * RFC 8446 4.3.2. In a handshake the 'certificate_request_context' is zero length; a
					 * non-empty one belongs to post-handshake authentication, which this does not support.
					 */
					if (!state.certificateRequest.HasCertificateRequestContext(TlsUtilities.EmptyBytes)) {
						throw new TlsFatalAlert(AlertDescription.internal_error);
					}
					TlsUtilities.EstablishServerSigAlgs(securityParameters, state.certificateRequest);
					handshake.SendMessage(HandshakeType.certificate_request, GenerateCertificateRequest(state, state.certificateRequest));
				}
			}
			ITlsCredentialedSigner serverCredentials = TlsUtilities.Establish13ServerCredentials(server);
			if (null == serverCredentials) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			// Certificate
			{
				/*
				 * RFC 8446 4.4.2.1. No CertificateStatus message is sent; the response travels in a
				 * "status_request" extension of the CertificateEntry it answers for.
				 */
				Certificate serverCertificate = serverCredentials.Certificate;
				if (securityParameters.StatusRequestVersion > 0) {
					serverCertificate = TlsUtilities.Add13CertificateStatus(serverCertificate, server.CertificateStatus);
				}
				DtlsProtocol.SendCertificateMessage(serverContext, handshake, serverCertificate, null);
				securityParameters.tlsServerEndPoint = null;
			}
			// CertificateVerify
			{
				DigitallySigned certificateVerify = TlsUtilities.Generate13CertificateVerify(serverContext, serverCredentials, handshake.HandshakeHash);
				handshake.SendMessage(HandshakeType.certificate_verify, GenerateCertificateVerify(state, certificateVerify));
			}
		}
		// Finished
		{
			// NOTE: Calculated exclusive of the Finished message itself
			securityParameters.localVerifyData = TlsUtilities.CalculateVerifyData(serverContext, handshake.HandshakeHash, true);
			securityParameters.tlsUnique = null;
			handshake.SendMessage(HandshakeType.finished, securityParameters.LocalVerifyData);
		}
		return TlsUtilities.GetCurrentPRFHash(handshake.HandshakeHash);
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.generate13ServerHello. Everything the DTLS 1.2 path already performed in
	/// <see cref="DtlsServerProtocol.ProcessClientHello"/> - the padding check, server names,
	/// client signature algorithms, supported groups, heartbeat and TlsServer.processClientExtensions - is
	/// not repeated here.
	/// </summary>
	protected virtual byte[] Generate13ServerHello(DtlsServerProtocol.ServerHandshakeState state, bool afterHelloRetryRequest) {
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		ITlsCrypto crypto = serverContext.Crypto;
		ClientHello clientHello = state.clientHello;
		/*
		 * RFC 9147 5.3. "A DTLS 1.3-only client MUST set the legacy_cookie field to zero length. If a DTLS 1.3
		 * ClientHello is received with any other value in this field, the server MUST abort the handshake
		 * with an "illegal_parameter" alert." Checked on every ClientHello this is reached with, so the one
		 * answering a HelloRetryRequest is held to it too.
		 */
		byte[] legacy_cookie = clientHello.Cookie;
		if (null == legacy_cookie) {
			// ClientHello.parse reads the field on the DTLS path; a null means a TLS-parsed ClientHello got here
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (legacy_cookie.Length > 0) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "DTLS 1.3 ClientHello with a non-empty legacy_cookie");
		}
		byte[] legacy_session_id = clientHello.SessionID;
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null);
		if (null == clientHelloExtensions) {
			throw new TlsFatalAlert(AlertDescription.missing_extension);
		}
		ProtocolVersion serverVersion = securityParameters.NegotiatedVersion;
		/*
		 * TODO[dtls13-psk] TlsUtils.selectPreSharedKey needs the raw ClientHello message to recompute the
		 * binders over it, and DTLSReliableHandshake does not expose one. No PSK is selected, so an offered
		 * pre_shared_key is simply declined and a full handshake follows - a legitimate server choice.
		 */
		state.selectedPSK13 = false;
		ITlsSecret pskEarlySecret = null;
		Vector<object> clientShares = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetKeyShareClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions)), (Vector<object>)null);
		int[] serverSupportedGroups = null;
		KeyShareEntry clientShare;
		if (afterHelloRetryRequest) {
			if (state.retryGroup < 0) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			/*
			 * RFC 8446 4.2.3. If a server is authenticating via a certificate and the client has not sent
			 * a "signature_algorithms" extension, then the server MUST abort the handshake with a
			 * "missing_extension" alert. (Established from the first ClientHello, which RFC 8446 4.1.2 does
			 * not permit the second to change this part of.)
			 */
			if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null)) {
				throw new TlsFatalAlert(AlertDescription.missing_extension);
			}
			/*
			 * RFC 8446 4.2.2. When sending the new ClientHello, the client MUST copy the contents of the
			 * extension received in the HelloRetryRequest into a "cookie" extension in the new ClientHello.
			 * If the value does not match, this is not the answer to the HelloRetryRequest we sent.
			 */
			byte[] cookie = TlsExtensionsUtilities.GetCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			if (!Arrays.AreEqual(state.retryCookie, cookie)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Second ClientHello did not echo the HelloRetryRequest cookie");
			}
			state.retryCookie = null;
			/*
			 * RFC 8446 4.2.8. The client MUST replace the original "key_share" extension with one
			 * containing only a new KeyShareEntry for the group indicated in the selected_group field.
			 */
			clientShare = TlsUtilities.GetRetryKeyShare(clientShares, state.retryGroup);
			if (null == clientShare) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Second ClientHello did not carry the requested key_share");
			}
		}
		else {
			{
				securityParameters.serverRandom = TlsProtocol.CreateRandomBlock(false, serverContext);
				if (!serverVersion.Equals(ProtocolVersion.GetLatestDtls(server.ProtocolVersions))) {
					TlsUtilities.WriteDowngradeMarker(serverVersion, securityParameters.ServerRandom);
				}
			}
			securityParameters.secureRenegotiation = false;
			/*
			 * RFC 8446 4.2.3. If a server is authenticating via a certificate and the client has not sent
			 * a "signature_algorithms" extension, then the server MUST abort the handshake with a
			 * "missing_extension" alert. (A selected PSK would exempt it; none is ever selected yet.)
			 */
			if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null)) {
				throw new TlsFatalAlert(AlertDescription.missing_extension);
			}
			/*
			 * NOTE: Currently no server support for session resumption in (D)TLS 1.3.
			 */
			{
				CancelSession(state);
				securityParameters.resumedSession = false;
				state.tlsSession = TlsUtilities.ImportSession(TlsUtilities.EmptyBytes, null);
			}
			securityParameters.sessionID = state.tlsSession.SessionID;
			server.NotifySession(state.tlsSession);
			TlsUtilities.NegotiatedVersionDTLSServer(serverContext);
			{
				int cipherSuite = DtlsProtocol.ValidateSelectedCipherSuite(server.SelectedCipherSuite, AlertDescription.internal_error);
				if (!TlsUtilities.IsValidCipherSuiteSelection(clientHello.CipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, serverVersion)) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
			}
			securityParameters.serverSupportedGroups = server.SupportedGroups;
			int[] clientSupportedGroups = securityParameters.ClientSupportedGroups;
			serverSupportedGroups = securityParameters.ServerSupportedGroups;
			bool useServerOrder = server.PreferLocalSupportedGroups();
			int selectedGroup = TlsUtilities.SelectKeyShareGroup(crypto, serverVersion, clientSupportedGroups, serverSupportedGroups, useServerOrder);
			if (selectedGroup < 0) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			securityParameters.negotiatedGroup = selectedGroup;
			clientShare = TlsUtilities.FindEarlyKeyShare(clientShares, selectedGroup);
			if (null == clientShare) {
				/*
				 * RFC 8446 4.1.4. The client offered no share for the group we selected, so ask for one. The
				 * cookie that rides along is the retry token of RFC 8446 4.2.2: it is what the second
				 * ClientHello has to echo for us to accept it as the answer to this HelloRetryRequest. It is
				 * not address validation - that is what a DTLSVerifier front end does for DTLS 1.2, and
				 * doing it for DTLS 1.3 needs a front end of its own (see generate13HelloRetryRequest).
				 */
				state.retryGroup = selectedGroup;
				state.retryCookie = serverContext.NonceGenerator.GenerateNonce(16);
				return Generate13HelloRetryRequest(state);
			}
		}
		Hashtable<object, object> serverHelloExtensions = new Hashtable<object, object>();
		Hashtable<object, object> serverEncryptedExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(server.ServerExtensions, (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
		server.GetServerExtensionsForConnection(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions));
		/*
		 * RFC 8446 4.2.7. As of TLS 1.3, servers are permitted to send the "supported_groups" extension to
		 * the client. [..] If the server has a group it prefers to the ones in the "key_share" extension
		 * but is still willing to accept the ClientHello, it SHOULD send "supported_groups" to update the
		 * client's view of its preferences.
		 */
		if (!afterHelloRetryRequest) {
			if (!TlsUtilities.IsNullOrEmpty(serverSupportedGroups) && serverSupportedGroups[0] != securityParameters.NegotiatedGroup && !serverEncryptedExtensions.ContainsKey(TlsExtensionsUtilities.EXT_supported_groups)) {
				TlsExtensionsUtilities.AddSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions), serverSupportedGroups);
			}
		}
		ProtocolVersion serverLegacyVersion = ProtocolVersion.DTLSv12;
		TlsExtensionsUtilities.AddSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverVersion);
		/*
		 * RFC 8446 Appendix D. Because TLS 1.3 always hashes in the transcript up to the server Finished,
		 * implementations which support both TLS 1.3 and earlier versions SHOULD indicate the use of the
		 * Extended Master Secret extension in their APIs whenever TLS 1.3 is used.
		 */
		securityParameters.extendedMasterSecret = true;
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverEncryptedExtensions));
		securityParameters.applicationProtocolSet = true;
		if (!serverEncryptedExtensions.IsEmpty()) {
			securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
			securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension13(crypto, clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
			securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension13(crypto, clientHelloExtensions, serverEncryptedExtensions, AlertDescription.internal_error);
		}
		securityParameters.encryptThenMAC = false;
		securityParameters.truncatedHMac = false;
		/*
		 * RFC 8446 4.4.2.1. OCSP information is carried in an extension of the CertificateEntry the
		 * certificate it answers for is in, so there is nothing to echo here and nothing to send as a
		 * "certificate_status" message; a version of 1 records only that the client asked.
		 */
		securityParameters.statusRequestVersion = clientHelloExtensions.ContainsKey(TlsExtensionsUtilities.EXT_status_request) ? 1 : 0;
		state.expectSessionTicket = false;
		ITlsSecret sharedSecret;
		{
			int negotiatedGroup = securityParameters.NegotiatedGroup;
			if (clientShare.NamedGroup != negotiatedGroup) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			ITlsAgreement agreement = TlsUtilities.CreateKeyShare(crypto, negotiatedGroup, true);
			if (agreement == null) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			agreement.ReceivePeerValue(clientShare.KeyExchange);
			byte[] key_exchange = agreement.GenerateEphemeral();
			KeyShareEntry serverShare = new KeyShareEntry(negotiatedGroup, key_exchange);
			TlsExtensionsUtilities.AddKeyShareServerHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverShare);
			sharedSecret = agreement.CalculateSecret();
		}
		TlsUtilities.Establish13PhaseSecrets(serverContext, pskEarlySecret, sharedSecret);
		state.serverExtensions = serverEncryptedExtensions;
		DtlsProtocol.ApplyMaxFragmentLengthExtension(state.recordLayer, securityParameters.MaxFragmentLength);
		TlsUtilities.CheckExtensionData13(serverHelloExtensions, HandshakeType.server_hello, AlertDescription.internal_error);
		ServerHello serverHello = new ServerHello(serverLegacyVersion, securityParameters.ServerRandom, legacy_session_id, securityParameters.CipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions));
		state.clientHello = null;
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		serverHello.Encode(serverContext, buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.generate13HelloRetryRequest. A HelloRetryRequest is a ServerHello - same
	/// handshake type, 'random' set to the RFC 8446 4.1.3 magic value - and is sent through the ordinary
	/// flight machinery at epoch 0.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The "cookie" extension here is the RFC 8446 4.2.2 retry token, opaque to the client and echoed back in
	/// its second ClientHello, exactly as TlsServerProtocol's is. It is deliberately not the RFC 9147
	/// 5.1 denial-of-service countermeasure: that requires the cookie to be verifiable without any retained
	/// per-connection state, which cannot be done from inside accept() - the handshake object already exists
	/// by the time this runs. DTLS 1.2 gets that property from <see cref="DtlsVerifier"/> sitting in front of
	/// accept(), and DTLS 1.3 needs an equivalent front end, carrying the first ClientHello's transcript hash
	/// and the selected parameters in the cookie and reconstructing the transcript from the RFC 8446 4.4.1
	/// "message_hash".
	/// </para>
	///
	/// TODO[dtls13] A stateless HelloRetryRequest front end, as above.
	/// </remarks>
	protected virtual byte[] Generate13HelloRetryRequest(DtlsServerProtocol.ServerHandshakeState state) {
		if (state.retryGroup < 0) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * RFC 8446 4.1.4. A server MUST NOT send a HelloRetryRequest in response to a ClientHello that was
		 * itself in response to one. The decision to retry is only ever taken on the first ClientHello, so
		 * reaching this twice would be a routing defect rather than anything the peer did.
		 */
		if (state.helloRetryRequestSent) {
			throw new TlsFatalAlert(AlertDescription.internal_error, "Attempted to send a second HelloRetryRequest");
		}
		TlsServerContextImpl serverContext = state.serverContext;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		ProtocolVersion serverVersion = securityParameters.NegotiatedVersion;
		Hashtable<object, object> serverHelloExtensions = new Hashtable<object, object>();
		TlsExtensionsUtilities.AddSupportedVersionsExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), serverVersion);
		TlsExtensionsUtilities.AddKeyShareHelloRetryRequest(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), state.retryGroup);
		if (null != state.retryCookie) {
			TlsExtensionsUtilities.AddCookieExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverHelloExtensions), state.retryCookie);
		}
		TlsUtilities.CheckExtensionData13(serverHelloExtensions, HandshakeType.hello_retry_request, AlertDescription.internal_error);
		/*
		 * RFC 9147 5.3. 'legacy_version' is 0xFEFD (DTLS 1.2), not the TLS 1.3 value, and the selected
		 * version travels in "supported_versions".
		 */
		ServerHello helloRetryRequest = new ServerHello(ProtocolVersion.DTLSv12, state.clientHello.SessionID, securityParameters.CipherSuite, serverHelloExtensions);
		state.helloRetryRequestSent = true;
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		helloRetryRequest.Encode(serverContext, buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// RFC 8446 4.1.2. The second ClientHello must repeat the first without modification except for the
	/// "key_share", "early_data", "cookie", "pre_shared_key" and "padding" extensions, so none of the
	/// first-ClientHello processing is repeated: the fields checked here are the ones everything after this
	/// depends on having stayed put. The cookie itself is checked in
	/// <see cref="DtlsServerProtocol.Generate13ServerHello"/>, where the retry state is consumed.
	/// </summary>
	/// <remarks>
	/// <para>
	/// TODO[dtls13] Confirm the extensions in the ClientHello haven't changed either, which RFC 8446 4.1.2
	/// also makes a MUST. Only the outer fields are compared below; TlsServerProtocol.generate13ServerHello
	/// carries the same gap, under its own "TODO[tls13] Confirm fields in the ClientHello haven't changed".
	/// </para>
	/// <para>
	/// RFC 9147 5.3. The ClientHello's 'legacy_cookie' field exists for backwards compatibility with the DTLS
	/// 1.2 HelloVerifyRequest exchange; a DTLS 1.3 ClientHello must carry it empty, which
	/// generate13ServerHello enforces for this ClientHello as for the first.
	/// </para>
	/// </remarks>
	protected virtual void ProcessClientHelloRetry(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		ClientHello clientHello = ClientHello.Parse(buf, NullOutputStream.INSTANCE);
		ClientHello firstClientHello = state.clientHello;
		if (null == firstClientHello) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (!firstClientHello.Version.Equals(clientHello.Version) || !Arrays.AreEqual(firstClientHello.Random, clientHello.Random) || !Arrays.AreEqual(firstClientHello.SessionID, clientHello.SessionID) || !Arrays.AreEqual(firstClientHello.CipherSuites, clientHello.CipherSuites)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Second ClientHello did not repeat the first");
		}
		if (null == Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null)) {
			throw new TlsFatalAlert(AlertDescription.missing_extension);
		}
		state.clientHello = clientHello;
	}

	/// <summary>Mirrors TlsServerProtocol.send13EncryptedExtensionsMessage.</summary>
	protected virtual byte[] Generate13EncryptedExtensions(Hashtable<object, object> serverExtensions) {
		byte[] extBytes = TlsProtocol.WriteExtensionsData(serverExtensions);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		TlsUtilities.WriteOpaque16(extBytes, buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateCertificateVerify(DtlsServerProtocol.ServerHandshakeState state, DigitallySigned certificateVerify) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		certificateVerify.Encode(buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.receive13ClientCertificate. The message is parsed exactly as the DTLS 1.2
	/// path parses it; RFC 8446 4.4.2's extra rule is only that the client must not send one unasked.
	/// </summary>
	protected virtual void Receive13ClientCertificate(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		if (null == state.certificateRequest) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		ProcessClientCertificate(state, body);
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.receive13ClientCertificateVerify. The transcript passed in must exclude the
	/// CertificateVerify message itself, which is why it is read with a delayed digest.
	/// </summary>
	protected virtual void Receive13ClientCertificateVerify(DtlsServerProtocol.ServerHandshakeState state, byte[] body, ITlsHandshakeHash handshakeHash) {
		TlsServerContextImpl serverContext = state.serverContext;
		Certificate clientCertificate = serverContext.SecurityParametersHandshake.PeerCertificate;
		if (null == clientCertificate || clientCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		CertificateVerify certificateVerify = CertificateVerify.Parse(serverContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.Verify13CertificateVerifyClient(serverContext, handshakeHash, certificateVerify);
	}

	/// <summary>
	/// Mirrors TlsServerProtocol.receive13ClientFinished (TlsProtocol.process13FinishedMessage). The
	/// transcript passed in must exclude the Finished message itself.
	/// </summary>
	protected virtual void Receive13ClientFinished(DtlsServerProtocol.ServerHandshakeState state, byte[] body, ITlsHandshakeHash handshakeHash) {
		TlsServerContextImpl serverContext = state.serverContext;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(serverContext, handshakeHash, false);
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		byte[] verify_data = TlsUtilities.ReadFully(expected_verify_data.Length, buf);
		TlsProtocol.AssertEmpty(buf);
		if (!Arrays.ConstantTimeAreEqual(expected_verify_data, verify_data)) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
		securityParameters.peerVerifyData = expected_verify_data;
		securityParameters.tlsUnique = null;
	}

	protected virtual byte[] GenerateCertificateRequest(DtlsServerProtocol.ServerHandshakeState state, CertificateRequest certificateRequest) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		certificateRequest.Encode(state.serverContext, buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateCertificateStatus(DtlsServerProtocol.ServerHandshakeState state, CertificateStatus certificateStatus) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// TODO[tls13] Ensure this cannot happen for (D)TLS1.3+
		certificateStatus.Encode(buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateNewSessionTicket(DtlsServerProtocol.ServerHandshakeState state, NewSessionTicket newSessionTicket) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		newSessionTicket.Encode(buf);
		return buf.ToByteArray();
	}

	protected virtual byte[] GenerateServerHello(DtlsServerProtocol.ServerHandshakeState state) {
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		ProtocolVersion serverVersion;
		// NOT renegotiating
		{
			serverVersion = server.ServerVersion;
			if (!ProtocolVersion.Contains(serverContext.ClientSupportedVersions, serverVersion)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			// TODO[dtls13] Read draft/RFC for guidance on the legacy_record_version field
			//            ProtocolVersion legacy_record_version = server_version.isLaterVersionOf(ProtocolVersion.DTLSv12)
			//                ? ProtocolVersion.DTLSv12
			//                : server_version;
			//
			//            state.recordLayer.setWriteVersion(legacy_record_version);
			securityParameters.m_negotiatedVersion = serverVersion;
		}
		if (ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(serverVersion)) {
			/*
			 * RFC 9147 5.1. DTLS 1.3 has no HelloVerifyRequest at all: its denial-of-service cookie is
			 * carried by a HelloRetryRequest instead. A connection reached through DTLSVerifier has already
			 * had a HelloVerifyRequest sent on it, and DTLSClientProtocol rightly refuses a DTLS 1.3
			 * selection that arrives after one, so this handshake cannot complete. Fail here, where the cause
			 * is known, rather than leave the operator to diagnose their own configuration from an alert
			 * raised on the client.
			 *
			 * NOTE: Capping the offered versions at DTLS 1.2 instead is not an option: the RFC 8446 4.1.3
			 * downgrade sentinel written below is derived from server.getProtocolVersions(), not from the
			 * capped list, so a 1.3-capable client would abort on the sentinel regardless.
			 *
			 * TODO[dtls13] Support the RFC 9147 5.1 stateless HelloRetryRequest cookie exchange in
			 * DTLSVerifier, so that a DTLS 1.3 handshake can be fronted by a cookie exchange too.
			 */
			if (state.afterHelloVerifyRequest) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "DTLS 1.3 cannot be negotiated behind a HelloVerifyRequest front end");
			}
			/*
			 * RFC 9147 5.1. DTLS 1.3 records carry 'legacy_record_version' 0xfefd (DTLS 1.2) in the
			 * plaintext records that precede the first protected epoch.
			 *
			 * NOTE: RFC 9147 5 drops the TLS 1.3 "compatibility mode", so unlike TLS there is no
			 * change_cipher_spec to send or to ignore.
			 */
			state.recordLayer.SetReadVersion(ProtocolVersion.DTLSv12);
			state.recordLayer.SetWriteVersion(ProtocolVersion.DTLSv12);
			return Generate13ServerHello(state, false);
		}
		state.recordLayer.SetReadVersion(serverVersion);
		state.recordLayer.SetWriteVersion(serverVersion);
		{
			bool useGMTUnixTime = server.ShouldUseGmtUnixTime();
			securityParameters.serverRandom = TlsProtocol.CreateRandomBlock(useGMTUnixTime, serverContext);
			if (!serverVersion.Equals(ProtocolVersion.GetLatestDtls(server.ProtocolVersions))) {
				TlsUtilities.WriteDowngradeMarker(serverVersion, securityParameters.ServerRandom);
			}
		}
		server.NotifySecureRenegotiation(securityParameters.IsSecureRenegotiation);
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(state.clientHello.Extensions, (Hashtable<object, object>)null);
		ITlsSession sessionToResume = server.GetSessionToResume(state.clientHello.SessionID);
		bool resumedSession = EstablishSession(state, sessionToResume);
		if (resumedSession && !serverVersion.Equals(state.sessionParameters.NegotiatedVersion)) {
			resumedSession = false;
		}
		// TODO Check the session cipher suite is selectable by the same rules that getSelectedCipherSuite uses
		// TODO Check the resumed session has a peer certificate if we NEED client-auth
		// extended_master_secret
		{
			bool negotiateEMS = false;
			if (TlsUtilities.IsExtendedMasterSecretOptional(serverVersion) && server.ShouldUseExtendedMasterSecret()) {
				if (TlsExtensionsUtilities.HasExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions))) {
					negotiateEMS = true;
				}
				else if (server.RequiresExtendedMasterSecret()) {
					throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required");
				}
				else if (resumedSession) {
					if (state.sessionParameters.IsExtendedMasterSecret) {
						throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required for EMS session resumption");
					}
					if (!server.AllowLegacyResumption()) {
						throw new TlsFatalAlert(AlertDescription.handshake_failure, "Extended Master Secret extension is required for legacy session resumption");
					}
				}
			}
			if (resumedSession && negotiateEMS != state.sessionParameters.IsExtendedMasterSecret) {
				resumedSession = false;
			}
			securityParameters.extendedMasterSecret = negotiateEMS;
		}
		if (!resumedSession) {
			CancelSession(state);
			byte[] newSessionID = server.NewSessionID;
			if (null == newSessionID) {
				newSessionID = TlsUtilities.EmptyBytes;
			}
			state.tlsSession = TlsUtilities.ImportSession(newSessionID, null);
		}
		securityParameters.resumedSession = resumedSession;
		securityParameters.sessionID = state.tlsSession.SessionID;
		server.NotifySession(state.tlsSession);
		TlsUtilities.NegotiatedVersionDTLSServer(serverContext);
		{
			int cipherSuite = DtlsProtocol.ValidateSelectedCipherSuite(server.SelectedCipherSuite, AlertDescription.internal_error);
			if (!TlsUtilities.IsValidCipherSuiteSelection(state.clientHello.CipherSuites, cipherSuite) || !TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, securityParameters.NegotiatedVersion)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			TlsUtilities.NegotiatedCipherSuite(securityParameters, cipherSuite);
		}
		{
			Hashtable<object, object> sessionServerExtensions = resumedSession ? Org.BouncyCastle.Sharpen.NetCollections.From(state.sessionParameters.ReadServerExtensions(), (Hashtable<object, object>)null) : Org.BouncyCastle.Sharpen.NetCollections.From(server.ServerExtensions, (Hashtable<object, object>)null);
			state.serverExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(sessionServerExtensions)), (Hashtable<object, object>)null);
			if (resumedSession) {
				TlsExtensionsUtilities.RemoveStatusRequestExtensions(state.serverExtensions);
			}
		}
		server.GetServerExtensionsForConnection(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		// NOT renegotiating
		{
			/*
			 * RFC 5746 3.6. Server Behavior: Initial Handshake (both full and session-resumption)
			 */
			if (securityParameters.IsSecureRenegotiation) {
				bool noRenegExt = !TlsUtilities.HasExtension(state.serverExtensions, TlsProtocol.EXT_RenegotiationInfo);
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
					state.serverExtensions.Put(TlsProtocol.EXT_RenegotiationInfo, TlsProtocol.CreateRenegotiationInfo(TlsUtilities.EmptyBytes));
				}
			}
		}
		if (securityParameters.IsExtendedMasterSecret) {
			TlsExtensionsUtilities.AddExtendedMasterSecretExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		}
		else {
			state.serverExtensions.Remove(TlsExtensionsUtilities.EXT_extended_master_secret);
		}
		// Heartbeats
		if (null != state.heartbeat || HeartbeatMode.peer_allowed_to_send == state.heartbeatPolicy) {
			TlsExtensionsUtilities.AddHeartbeatExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions), new HeartbeatExtension(state.heartbeatPolicy));
		}
		securityParameters.applicationProtocol = TlsExtensionsUtilities.GetAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		securityParameters.applicationProtocolSet = true;
		// Connection ID
		if (ProtocolVersion.DTLSv12.Equals(securityParameters.NegotiatedVersion)) {
			/*
			 * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
			 * negotiated afresh.
			 */
			byte[] serverConnectionID = TlsExtensionsUtilities.GetConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
			if (serverConnectionID != null) {
				byte[] clientConnectionID = TlsExtensionsUtilities.GetConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
				if (clientConnectionID == null) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				securityParameters.connectionIDLocal = clientConnectionID;
				securityParameters.connectionIDPeer = serverConnectionID;
			}
		}
		if (!state.serverExtensions.IsEmpty()) {
			securityParameters.encryptThenMAC = TlsExtensionsUtilities.HasEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
			securityParameters.maxFragmentLength = TlsUtilities.ProcessMaxFragmentLengthExtension(resumedSession ? null : clientHelloExtensions, state.serverExtensions, AlertDescription.internal_error);
			securityParameters.truncatedHMac = TlsExtensionsUtilities.HasTruncatedHmacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
			if (!resumedSession) {
				if (TlsUtilities.HasExpectedEmptyExtensionData(state.serverExtensions, TlsExtensionsUtilities.EXT_status_request_v2, AlertDescription.internal_error)) {
					securityParameters.statusRequestVersion = 2;
				}
				else if (TlsUtilities.HasExpectedEmptyExtensionData(state.serverExtensions, TlsExtensionsUtilities.EXT_status_request, AlertDescription.internal_error)) {
					securityParameters.statusRequestVersion = 1;
				}
				ITlsCrypto crypto = serverContext.Crypto;
				securityParameters.clientCertificateType = TlsUtilities.ProcessClientCertificateTypeExtension(crypto, clientHelloExtensions, state.serverExtensions, AlertDescription.internal_error);
				securityParameters.serverCertificateType = TlsUtilities.ProcessServerCertificateTypeExtension(crypto, clientHelloExtensions, state.serverExtensions, AlertDescription.internal_error);
				state.expectSessionTicket = TlsUtilities.HasExpectedEmptyExtensionData(state.serverExtensions, TlsProtocol.EXT_SessionTicket, AlertDescription.internal_error);
			}
		}
		ServerHello serverHello = new ServerHello(serverVersion, securityParameters.ServerRandom, securityParameters.SessionID, securityParameters.CipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(state.serverExtensions));
		state.clientHello = null;
		DtlsProtocol.ApplyMaxFragmentLengthExtension(state.recordLayer, securityParameters.MaxFragmentLength);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		serverHello.Encode(serverContext, buf);
		return buf.ToByteArray();
	}

	protected virtual void CancelSession(DtlsServerProtocol.ServerHandshakeState state) {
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

	protected virtual bool EstablishSession(DtlsServerProtocol.ServerHandshakeState state, ITlsSession sessionToResume) {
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
		ITlsCrypto crypto = state.serverContext.Crypto;
		ITlsSecret sessionMasterSecret = TlsUtilities.GetSessionMasterSecret(crypto, sessionParameters.MasterSecret);
		if (null == sessionMasterSecret) {
			return false;
		}
		state.tlsSession = sessionToResume;
		state.sessionParameters = sessionParameters;
		state.sessionMasterSecret = sessionMasterSecret;
		return true;
	}

	protected virtual void InvalidateSession(DtlsServerProtocol.ServerHandshakeState state) {
		if (state.tlsSession != null) {
			state.tlsSession.Invalidate();
		}
		CancelSession(state);
	}

	protected virtual void NotifyClientCertificate(DtlsServerProtocol.ServerHandshakeState state, Certificate clientCertificate) {
		TlsUtilities.ProcessClientCertificate(state.serverContext, clientCertificate, state.keyExchange, state.server);
	}

	protected virtual void ProcessClientCertificate(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		Certificate.ParseOptions options = (new Certificate.ParseOptions()).SetCertificateType(state.serverContext.SecurityParametersHandshake.ClientCertificateType).SetMaxChainLength(state.server.MaxCertificateChainLength);
		Certificate clientCertificate = Certificate.Parse(options, state.serverContext, buf, (System.IO.Stream)null);
		TlsProtocol.AssertEmpty(buf);
		NotifyClientCertificate(state, clientCertificate);
	}

	protected virtual void ProcessCertificateVerify(DtlsServerProtocol.ServerHandshakeState state, byte[] body, ITlsHandshakeHash handshakeHash) {
		if (state.certificateRequest == null) {
			throw new System.InvalidOperationException();
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		TlsServerContextImpl serverContext = state.serverContext;
		DigitallySigned certificateVerify = DigitallySigned.Parse(serverContext, buf);
		TlsProtocol.AssertEmpty(buf);
		TlsUtilities.VerifyCertificateVerifyClient(serverContext, state.certificateRequest, certificateVerify, handshakeHash);
	}

	protected virtual void ProcessClientHello(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		ClientHello clientHello = ClientHello.Parse(buf, NullOutputStream.INSTANCE);
		ProcessClientHello(state, clientHello);
	}

	protected virtual void ProcessClientHello(DtlsServerProtocol.ServerHandshakeState state, ClientHello clientHello) {
		state.recordLayer.SetWriteVersion(ProtocolVersion.DTLSv10);
		state.clientHello = clientHello;
		// TODO Read RFCs for guidance on the expected record layer version number
		ProtocolVersion legacy_version = clientHello.Version;
		int[] offeredCipherSuites = clientHello.CipherSuites;
		Hashtable<object, object> clientHelloExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(clientHello.Extensions, (Hashtable<object, object>)null);
		ITlsServer server = state.server;
		TlsServerContextImpl serverContext = state.serverContext;
		SecurityParameters securityParameters = serverContext.SecurityParametersHandshake;
		if (!legacy_version.IsDtls) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		serverContext.SetRsaPreMasterSecretVersion(legacy_version);
		serverContext.SetClientSupportedVersions(TlsExtensionsUtilities.GetSupportedVersionsExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions)));
		ProtocolVersion client_version = legacy_version;
		if (null == serverContext.ClientSupportedVersions) {
			if (client_version.IsLaterVersionOf(ProtocolVersion.DTLSv12)) {
				client_version = ProtocolVersion.DTLSv12;
			}
			serverContext.SetClientSupportedVersions(client_version.DownTo(ProtocolVersion.DTLSv10));
		}
		else {
			client_version = ProtocolVersion.GetLatestDtls(serverContext.ClientSupportedVersions);
		}
		if (!ProtocolVersion.SERVER_EARLIEST_SUPPORTED_DTLS.IsEqualOrEarlierVersionOf(client_version)) {
			throw new TlsFatalAlert(AlertDescription.protocol_version);
		}
		serverContext.SetClientVersion(client_version);
		server.NotifyClientVersion(serverContext.ClientVersion);
		securityParameters.clientRandom = clientHello.Random;
		server.NotifyFallback(Arrays.Contains(offeredCipherSuites, CipherSuite.TlsFallbackScsv));
		server.NotifyOfferedCipherSuites(offeredCipherSuites);
		/*
		 * TODO[resumption] Check RFC 7627 5.4. for required behaviour
		 */
		byte[] clientRenegExtData = TlsUtilities.GetExtensionData(clientHelloExtensions, TlsProtocol.EXT_RenegotiationInfo);
		// NOT renegotiatiing
		{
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
			if (Arrays.Contains(offeredCipherSuites, CipherSuite.TlsEmptyRenegotiationInfoScsv)) {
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
		/*
		 * NOTE: server.notifySecureRenegotiation is called from generateServerHello, in the
		 * DTLS-1.2-and-below portion past the point where the DTLS 1.3 path has returned. That mirrors the
		 * version gating of TlsServerProtocol.generateServerHello, which likewise notifies only once a
		 * version at or below 1.2 has been selected. It does NOT mirror its ordering relative to the other
		 * TlsServer callbacks: DTLS selects the version in generateServerHello, so by the time the
		 * notification is made here establishClientSigAlgs and server.processClientExtensions have already
		 * run from processClientHello, whereas TlsServerProtocol notifies before both.
		 *
		 * RFC 8446 / RFC 9147 remove renegotiation, so a client offering only DTLS 1.3 (or later)
		 * legitimately sends neither the "renegotiation_info" extension nor the SCSV - see the matching
		 * 'offeringDTLSv12Minus' gate in DTLSClientProtocol.generateClientHello - and gating on the selected
		 * version rather than on the client's offer is what keeps a {1.3, 1.2} offer with neither of them
		 * acceptable.
		 */
		if (clientHelloExtensions != null) {
			// NOTE: Validates the padding extension data, if present
			TlsExtensionsUtilities.GetPaddingExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			securityParameters.clientServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions)), (Vector<object>)null);
			/*
			 * RFC 5246 7.4.1.4.1. Note: this extension is not meaningful for TLS versions prior
			 * to 1.2. Clients MUST NOT offer it if they are offering prior versions.
			 */
			if (TlsUtilities.IsSignatureAlgorithmsExtensionAllowed(client_version)) {
				TlsUtilities.EstablishClientSigAlgs(securityParameters, clientHelloExtensions);
			}
			securityParameters.clientSupportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			// Heartbeats
			{
				HeartbeatExtension heartbeatExtension = TlsExtensionsUtilities.GetHeartbeatExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
				if (null != heartbeatExtension) {
					if (HeartbeatMode.peer_allowed_to_send == heartbeatExtension.Mode) {
						state.heartbeat = server.Heartbeat;
					}
					state.heartbeatPolicy = server.HeartbeatPolicy;
				}
			}
			server.ProcessClientExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
		}
	}

	protected virtual void ProcessClientKeyExchange(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		state.keyExchange.ProcessClientKeyExchange(buf);
		TlsProtocol.AssertEmpty(buf);
	}

	protected virtual void ProcessClientSupplementalData(DtlsServerProtocol.ServerHandshakeState state, byte[] body) {
		ByteArrayInputStream buf = new ByteArrayInputStream(body);
		Vector<object> clientSupplementalData = TlsProtocol.ReadSupplementalDataMessage(buf);
		state.server.ProcessClientSupplementalData(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SupplementalDataEntry>(clientSupplementalData));
	}

	protected virtual bool ExpectCertificateVerifyMessage(DtlsServerProtocol.ServerHandshakeState state) {
		if (null == state.certificateRequest) {
			return false;
		}
		Certificate clientCertificate = state.serverContext.SecurityParametersHandshake.PeerCertificate;
		return null != clientCertificate && !clientCertificate.IsEmpty && (null == state.keyExchange || state.keyExchange.RequiresCertificateVerify);
	}

	protected internal partial class ServerHandshakeState {
		internal ITlsServer server = null;

		internal TlsServerContextImpl serverContext = null;

		internal DtlsRecordLayer recordLayer = null;

		internal ITlsSession tlsSession = null;

		internal SessionParameters sessionParameters = null;

		internal ITlsSecret sessionMasterSecret = null;

		internal SessionParameters.Builder sessionParametersBuilder = null;

		internal ClientHello clientHello = null;

		internal Hashtable<object, object> serverExtensions = null;

		internal bool expectSessionTicket = false;

		internal bool helloRetryRequestSent = false;

		internal bool afterHelloVerifyRequest = false;

		internal byte[] retryCookie = null;

		internal int retryGroup = -1;

		internal ITlsKeyExchange keyExchange = null;

		internal CertificateRequest certificateRequest = null;

		internal bool selectedPSK13 = false;

		internal ITlsHeartbeat heartbeat = null;

		internal short heartbeatPolicy = HeartbeatMode.peer_not_allowed_to_send;
	}
}
