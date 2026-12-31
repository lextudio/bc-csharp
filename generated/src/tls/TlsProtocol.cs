namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public abstract partial class TlsProtocol : ITlsCloseable {
	protected internal static readonly int? EXT_RenegotiationInfo = Integers.ValueOf(ExtensionType.renegotiation_info);

	protected internal static readonly int? EXT_SessionTicket = Integers.ValueOf(ExtensionType.session_ticket);

	/*
	 * Connection States.
	 *
	 * NOTE: Redirection of handshake messages to TLS 1.3 handlers assumes CS_START, CS_CLIENT_HELLO
	 * are lower than any of the other values.
	 */
	protected const short CsStart = 0;

	protected const short CsClientHello = 1;

	protected const short CsServerHelloRetryRequest = 2;

	protected const short CsClientHelloRetry = 3;

	protected const short CsServerHello = 4;

	protected const short CsServerEncryptedExtensions = 5;

	protected const short CsServerSupplementalData = 6;

	protected const short CsServerCertificate = 7;

	protected const short CsServerCertificateStatus = 8;

	protected const short CsServerCertificateVerify = 9;

	protected const short CsServerKeyExchange = 10;

	protected const short CsServerCertificateRequest = 11;

	protected const short CsServerHelloDone = 12;

	protected const short CsClientEndOfEarlyData = 13;

	protected const short CsClientSupplementalData = 14;

	protected const short CsClientCertificate = 15;

	protected const short CsClientKeyExchange = 16;

	protected const short CsClientCertificateVerify = 17;

	protected const short CsClientFinished = 18;

	protected const short CsServerSessionTicket = 19;

	protected const short CsServerFinished = 20;

	protected const short CsEnd = 21;

	protected virtual bool IsLegacyConnectionState {
		get {
			switch (connection_state) {
			case CsStart:
			case CsClientHello:
			case CsServerHello:
			case CsServerSupplementalData:
			case CsServerCertificate:
			case CsServerCertificateStatus:
			case CsServerKeyExchange:
			case CsServerCertificateRequest:
			case CsServerHelloDone:
			case CsClientSupplementalData:
			case CsClientCertificate:
			case CsClientKeyExchange:
			case CsClientCertificateVerify:
			case CsClientFinished:
			case CsServerSessionTicket:
			case CsServerFinished:
			case CsEnd:
				return true;
			case CsServerHelloRetryRequest:
			case CsClientHelloRetry:
			case CsServerEncryptedExtensions:
			case CsServerCertificateVerify:
			case CsClientEndOfEarlyData:
			default:
				return false;
			}
		}
	}

	protected virtual bool IsTlsV13ConnectionState {
		get {
			switch (connection_state) {
			case CsStart:
			case CsClientHello:
			case CsServerHelloRetryRequest:
			case CsClientHelloRetry:
			case CsServerHello:
			case CsServerEncryptedExtensions:
			case CsServerCertificateRequest:
			case CsServerCertificate:
			case CsServerCertificateVerify:
			case CsServerFinished:
			case CsClientEndOfEarlyData:
			case CsClientCertificate:
			case CsClientCertificateVerify:
			case CsClientFinished:
			case CsEnd:
				return true;
			case CsServerSupplementalData:
			case CsServerCertificateStatus:
			case CsServerKeyExchange:
			case CsServerHelloDone:
			case CsClientSupplementalData:
			case CsClientKeyExchange:
			case CsServerSessionTicket:
			default:
				return false;
			}
		}
	}

	/*
	 * Different modes to handle the known IV weakness
	 */
	protected const short ADS_MODE_1_Nsub1 = 0;

	// 1/n-1 record splitting
	protected const short AdsMode0N = 1;

	// 0/n record splitting
	protected const short AdsMode0NFirstonly = 2;

	// 0/n record splitting on first data fragment only
	/*
	 * Queues for data from some protocols.
	 */
	private ByteQueue applicationDataQueue = new ByteQueue(0);

	private ByteQueue alertQueue = new ByteQueue(2);

	private ByteQueue handshakeQueue = new ByteQueue(0);

	//    private ByteQueue heartbeatQueue = new ByteQueue();
	/*
	 * Non-blocking mode only: an inbound handshake message whose dispatch was deferred (see
	 * shouldDeferHandshakeMessage) and is waiting for processDeferredHandshake().
	 */
	private short deferredHandshakeType = unchecked((short)(-1));

	private HandshakeMessageInput deferredHandshakeMessage = null;

	internal readonly RecordStream recordStream;

	internal readonly object recordWriteLock = new object();

	private int maxHandshakeMessageSize = -1;

	private Timeout handshakeTimeout = null;

	internal ITlsHandshakeHash handshakeHash;

	private TlsInputStream tlsInputStream = null;

	private TlsOutputStream tlsOutputStream = null;

	private volatile bool closed = false;

	private volatile bool failed = false;

	private volatile bool appDataReady = false;

	private volatile bool appDataSplitEnabled = true;

	private volatile bool keyUpdateEnabled = false;

	//    private volatile boolean keyUpdatePendingReceive = false;
	private volatile bool keyUpdatePendingSend = false;

	private volatile bool resumableHandshake = false;

	private volatile int appDataSplitMode = ADS_MODE_1_Nsub1;

	protected ITlsSession m_tlsSession = null;

	protected SessionParameters m_sessionParameters = null;

	protected ITlsSecret m_sessionMasterSecret = null;

	protected byte[] m_retryCookie = null;

	// TODO[api] Remove and manage via SecurityParameters.negotiatedGroup
	protected int m_retryGroup = -1;

	protected Hashtable<object, object> m_clientExtensions = null;

	protected Hashtable<object, object> m_serverExtensions = null;

	protected short connection_state = CsStart;

	protected bool selectedPSK13 = false;

	protected bool m_receivedChangeCipherSpec = false;

	protected bool m_expectSessionTicket = false;

	protected bool m_blocking;

	protected ByteQueueInputStream m_inputBuffers;

	protected ByteQueueOutputStream m_outputBuffer;

	protected TlsProtocol() {
		this.m_blocking = false;
		this.m_inputBuffers = new ByteQueueInputStream();
		this.m_outputBuffer = new ByteQueueOutputStream();
		this.recordStream = new RecordStream(this, m_inputBuffers, m_outputBuffer);
	}

	protected TlsProtocol(System.IO.Stream input, System.IO.Stream output) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		this.m_blocking = true;
		this.recordStream = new RecordStream(this, input_, output_);
	}

	//    public boolean renegotiate() throws IOException
	//    {
	//        TlsContext context = getContext();
	//        if (null == context.getSecurityParametersConnection() || isClosed())
	//        {
	//            throw new IllegalStateException("No connection");
	//        }
	//        if (!appDataReady)
	//        {
	//            throw new IllegalStateException("Initial handshake in progress");
	//        }
	//        return null == context.getSecurityParametersHandshake() && CS_END == connection_state;
	//    }
	public virtual void ResumeHandshake() {
		if (!m_blocking) {
			throw new System.InvalidOperationException("Cannot use resumeHandshake() in non-blocking mode!");
		}
		if (!IsHandshaking) {
			throw new System.InvalidOperationException("No handshake in progress");
		}
		BlockForHandshake();
	}

	protected virtual void CloseConnection() {
		recordStream.Close();
	}

	protected abstract ITlsContext Context { get; }

	internal abstract AbstractTlsContext GetContextAdmin();

	protected abstract ITlsPeer Peer { get; }

	protected virtual int RenegotiationPolicy {
		get {
			return global::Org.BouncyCastle.Tls.RenegotiationPolicy.Deny;
		}
	}

	protected virtual void HandleAlertMessage(short alertLevel, short alertDescription) {
		Peer.NotifyAlertReceived(alertLevel, alertDescription);
		if (alertLevel == AlertLevel.warning) {
			HandleAlertWarningMessage(alertDescription);
		}
		else {
			HandleFailure();
			throw new TlsFatalAlertReceived(alertDescription);
		}
	}

	protected virtual void HandleAlertWarningMessage(short alertDescription) {
		switch (alertDescription) {
		/*
		 * RFC 5246 7.2.1. The other party MUST respond with a close_notify alert of its own
		 * and close down the connection immediately, discarding any pending writes.
		 */
		case AlertDescription.close_notify:
			{
				if (!appDataReady) {
					throw new TlsFatalAlert(AlertDescription.handshake_failure);
				}
				HandleClose(false);
				break;
			}
		case AlertDescription.no_certificate:
			{
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
		case AlertDescription.no_renegotiation:
			{
				// TODO[reneg] Give peer the option to tolerate this
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
		}
	}

	protected virtual void HandleChangeCipherSpecMessage() {
	}

	protected virtual void HandleClose(bool user_canceled) {
		if (!closed) {
			this.closed = true;
			if (!appDataReady) {
				CleanupHandshake();
				if (user_canceled) {
					RaiseAlertWarning(AlertDescription.user_canceled, "User canceled handshake");
				}
			}
			RaiseAlertWarning(AlertDescription.close_notify, "Connection closed");
			CloseConnection();
			Peer.NotifyConnectionClosed();
		}
	}

	protected virtual void HandleException(short alertDescription, string message, System.Exception e) {
		if ((appDataReady || IsResumableHandshake) && (e is InterruptedIOException)) {
			return;
		}
		if (!closed) {
			RaiseAlertFatal(alertDescription, message, e);
			HandleFailure();
		}
	}

	protected virtual void HandleFailure() {
		this.closed = true;
		this.failed = true;
		/*
		 * RFC 2246 7.2.1. The session becomes unresumable if any connection is terminated
		 * without proper close_notify messages with level equal to warning.
		 */
		// TODO This isn't quite in the right place. Also, as of TLS 1.1 the above is obsolete.
		InvalidateSession();
		if (!appDataReady) {
			CleanupHandshake();
		}
		CloseConnection();
		Peer.NotifyConnectionClosed();
	}

	protected abstract void HandleHandshakeMessage(short type, HandshakeMessageInput buf);

	protected virtual bool HandleRenegotiation() {
		int renegotiationPolicy = global::Org.BouncyCastle.Tls.RenegotiationPolicy.Deny;
		/*
		 * Never renegotiate without secure renegotiation and server certificate authentication. Also, per RFC
		 * 7627 5.4, renegotiation MUST be disabled for session resumption without extended_master_secret.
		 */
		{
			SecurityParameters securityParameters = Context.SecurityParametersConnection;
			if (null != securityParameters && securityParameters.IsSecureRenegotiation && (!securityParameters.IsResumedSession || securityParameters.IsExtendedMasterSecret)) {
				Certificate serverCertificate = ConnectionEnd.server == securityParameters.Entity ? securityParameters.LocalCertificate : securityParameters.PeerCertificate;
				if (null != serverCertificate && !serverCertificate.IsEmpty) {
					renegotiationPolicy = this.RenegotiationPolicy;
				}
			}
		}
		switch (renegotiationPolicy) {
		case global::Org.BouncyCastle.Tls.RenegotiationPolicy.Accept:
			{
				BeginHandshake(true);
				return true;
			}
		case global::Org.BouncyCastle.Tls.RenegotiationPolicy.Ignore:
			{
				return false;
			}
		case global::Org.BouncyCastle.Tls.RenegotiationPolicy.Deny:
		default:
			{
				RefuseRenegotiation();
				return false;
			}
		}
	}

	protected virtual void ApplyMaxFragmentLengthExtension(short maxFragmentLength) {
		if (maxFragmentLength >= 0) {
			if (!MaxFragmentLength.IsValid(maxFragmentLength)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			int plainTextLimit = 1 << (8 + maxFragmentLength);
			recordStream.SetPlaintextLimit(plainTextLimit);
		}
	}

	protected virtual void CheckReceivedChangeCipherSpec(bool expected) {
		if (expected != m_receivedChangeCipherSpec) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	protected virtual void BlockForHandshake() {
		while (this.connection_state != CsEnd) {
			if (IsClosed) {
				// NOTE: Any close during the handshake should have raised an exception.
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			CheckHandshakeTimeout();
			SafeReadRecord();
		}
	}

	/// <summary>
	/// Abandon the handshake once <see cref="ITlsPeer.GetHandshakeTimeoutMillis"/> has elapsed since
	/// <see cref="TlsProtocol.BeginHandshake"/>.
	/// </summary>
	/// <remarks>
	/// NOTE: this bounds the handshake at record boundaries only. A plain <c>InputStream</c> has no
	/// timed read, so a peer that stalls part way through a record blocks in the read itself, where
	/// only the transport's own read timeout can intervene (the (BC)JSSE provider supplies one for
	/// blocking sockets, shrinking SO_TIMEOUT to the remaining handshake budget).
	/// </remarks>
	private void CheckHandshakeTimeout() {
		if (Timeout.HasExpired(handshakeTimeout, JavaSystem.CurrentTimeMillis())) {
			TlsTimeoutException cause = new TlsTimeoutException("Handshake timed out");
			HandleException(AlertDescription.internal_error, "Handshake timed out", cause);
			throw cause;
		}
	}

	protected virtual void BeginHandshake(bool renegotiation) {
		AbstractTlsContext context = GetContextAdmin();
		ITlsPeer peer = Peer;
		this.maxHandshakeMessageSize = TlsUtilities.GetMaxHandshakeMessageSize(peer);
		this.handshakeTimeout = Timeout.ForWaitMillis(peer.GetHandshakeTimeoutMillis(), JavaSystem.CurrentTimeMillis());
		this.handshakeHash = new DeferredHash(context);
		this.connection_state = CsStart;
		this.selectedPSK13 = false;
		context.HandshakeBeginning(peer);
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		if (renegotiation != securityParameters.IsRenegotiating) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		securityParameters.extendedPadding = peer.ShouldUseExtendedPadding();
	}

	protected virtual void CleanupHandshake() {
		ITlsContext context = Context;
		if (null != context) {
			SecurityParameters securityParameters = context.SecurityParameters;
			if (null != securityParameters) {
				securityParameters.Clear();
			}
		}
		this.m_tlsSession = null;
		this.m_sessionParameters = null;
		this.m_sessionMasterSecret = null;
		this.m_retryCookie = null;
		this.m_retryGroup = -1;
		this.m_clientExtensions = null;
		this.m_serverExtensions = null;
		this.selectedPSK13 = false;
		this.m_receivedChangeCipherSpec = false;
		this.m_expectSessionTicket = false;
		this.handshakeTimeout = null;
		this.deferredHandshakeType = unchecked((short)(-1));
		this.deferredHandshakeMessage = null;
	}

	protected virtual void CompleteHandshake() {
		try {
			AbstractTlsContext context = GetContextAdmin();
			SecurityParameters securityParameters = context.SecurityParametersHandshake;
			if (!context.IsHandshaking || null == securityParameters.LocalVerifyData || null == securityParameters.PeerVerifyData) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			this.recordStream.FinaliseHandshake();
			this.connection_state = CsEnd;
			// TODO Prefer to set to null, but would need guards elsewhere
			this.handshakeHash = new DeferredHash(context);
			this.alertQueue.Shrink();
			this.handshakeQueue.Shrink();
			ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
			this.appDataSplitEnabled = !TlsUtilities.IsTlsV11(negotiatedVersion);
			this.appDataReady = true;
			this.keyUpdateEnabled = TlsUtilities.IsTlsV13(negotiatedVersion);
			if (m_blocking) {
				this.tlsInputStream = new TlsInputStream(this);
				this.tlsOutputStream = new TlsOutputStream(this);
			}
			if (this.m_sessionParameters == null) {
				this.m_sessionMasterSecret = securityParameters.MasterSecret;
				this.m_sessionParameters = (new SessionParameters.Builder()).SetCipherSuite(securityParameters.CipherSuite).SetExtendedMasterSecret(securityParameters.IsExtendedMasterSecret).SetLocalCertificate(securityParameters.LocalCertificate).SetMasterSecret(context.Crypto.AdoptSecret(this.m_sessionMasterSecret)).SetNegotiatedVersion(securityParameters.NegotiatedVersion).SetPeerCertificate(securityParameters.PeerCertificate).SetPskIdentity(securityParameters.PskIdentity).SetSrpIdentity(securityParameters.SrpIdentity).SetServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(this.m_serverExtensions)).Build();
				this.m_tlsSession = TlsUtilities.ImportSession(securityParameters.SessionID, this.m_sessionParameters);
			}
			else {
				securityParameters.localCertificate = m_sessionParameters.LocalCertificate;
				securityParameters.peerCertificate = m_sessionParameters.PeerCertificate;
				securityParameters.pskIdentity = m_sessionParameters.PskIdentity;
				securityParameters.srpIdentity = m_sessionParameters.SrpIdentity;
			}
			context.HandshakeComplete(Peer, this.m_tlsSession);
		}
		finally {
			CleanupHandshake();
		}
	}

	protected internal virtual void ProcessRecord(short protocol, byte[] buf, int off, int len) {
		/*
		 * Have a look at the protocol type, and add it to the correct queue.
		 */
		switch (protocol) {
		case ContentType.alert:
			{
				alertQueue.AddData(buf, off, len);
				ProcessAlertQueue();
				break;
			}
		case ContentType.application_data:
			{
				if (!appDataReady) {
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				applicationDataQueue.AddData(buf, off, len);
				//            processApplicationDataQueue();
				break;
			}
		case ContentType.change_cipher_spec:
			{
				ProcessChangeCipherSpec(buf, off, len);
				break;
			}
		case ContentType.handshake:
			{
				if (handshakeQueue.Available > 0) {
					handshakeQueue.AddData(buf, off, len);
					ProcessHandshakeQueue(handshakeQueue);
				}
				else {
					ByteQueue tmpQueue = new ByteQueue(buf, off, len);
					ProcessHandshakeQueue(tmpQueue);
					int remaining = tmpQueue.Available;
					if (remaining > 0) {
						handshakeQueue.AddData(buf, off + len - remaining, remaining);
					}
				}
				break;
			}
		//        case ContentType.heartbeat:
		//        {
		//            if (!appDataReady)
		//            {
		//                throw new TlsFatalAlert(AlertDescription.unexpected_message);
		//            }
		//            // TODO[RFC 6520]
		// //            heartbeatQueue.addData(buf, off, len);
		// //            processHeartbeatQueue();
		//            break;
		//        }
		default:
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	private void ProcessHandshakeQueue(ByteQueue queue) {
		/*
		 * We need the first 4 bytes, they contain type and length of the message.
		 */
		while (queue.Available >= 4) {
			int header = queue.ReadInt32();
			short type = (short)(header >>> 24);
			if (!HandshakeType.IsRecognized(type)) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message, "Handshake message of unrecognized type: " + type);
			}
			int length = header & 0x00FFFFFF;
			if (length > maxHandshakeMessageSize) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "Handshake message length exceeds the maximum: " + HandshakeType.GetText(type) + ", " + length + " > " + maxHandshakeMessageSize);
			}
			int totalLength = 4 + length;
			if (queue.Available < totalLength) {
				// Not enough bytes in the buffer to read the full message.
				break;
			}
			HandshakeMessageInput buf = queue.ReadHandshakeMessage(totalLength);
			if (!m_blocking && ShouldDeferHandshakeMessage(type)) {
				/*
				 * Hold a copy, since 'buf' may be a view of the record buffer. Any further messages stay
				 * in the queue until processDeferredHandshake() dispatches this one: its handler may be
				 * the one that installs the read keys the following record needs.
				 */
				this.deferredHandshakeType = type;
				this.deferredHandshakeMessage = buf.Copy();
				break;
			}
			DispatchHandshakeMessage(type, buf);
		}
	}

	private void DispatchHandshakeMessage(short type, HandshakeMessageInput buf) {
		/*
		 * Check ChangeCipherSpec status
		 */
		switch (type) {
		case HandshakeType.hello_request:
			break;
		default:
			{
				ProtocolVersion negotiatedVersion = Context.ServerVersion;
				if (null != negotiatedVersion && TlsUtilities.IsTlsV13(negotiatedVersion)) {
					break;
				}
				CheckReceivedChangeCipherSpec(HandshakeType.finished == type);
				break;
			}
		}
		switch (type) {
		/*
		 * These message types aren't included in the transcript.
		 */
		case HandshakeType.hello_request:
		case HandshakeType.key_update:
			break;
		/*
		 * Not included in the transcript for (D)TLS 1.3+
		 */
		case HandshakeType.new_session_ticket:
			{
				ProtocolVersion negotiatedVersion = Context.ServerVersion;
				if (null != negotiatedVersion && !TlsUtilities.IsTlsV13(negotiatedVersion)) {
					buf.UpdateHash(handshakeHash);
				}
				break;
			}
		/*
		 * These message types are deferred to the handler to explicitly update the transcript.
		 */
		case HandshakeType.certificate_verify:
		case HandshakeType.client_hello:
		case HandshakeType.finished:
		case HandshakeType.server_hello:
			break;
		/*
		 * For all others we automatically update the transcript immediately.
		 */
		default:
			{
				buf.UpdateHash(handshakeHash);
				break;
			}
		}
		buf.Skip(4);
		HandleHandshakeMessage(type, buf);
	}

	private void ProcessAlertQueue() {
		while (alertQueue.Available >= 2) {
			/*
			 * An alert is always 2 bytes. Read the alert.
			 */
			byte[] alert = alertQueue.RemoveData(2, 0);
			short alertLevel = (sbyte)alert[0];
			short alertDescription = (sbyte)alert[1];
			HandleAlertMessage(alertLevel, alertDescription);
		}
	}

	/// <summary>This method is called, when a change cipher spec message is received.</summary>
	/// <remarks>
	/// Throws <c>IOException</c> If the message has an invalid content or the handshake is not in the correct
	/// state.
	/// </remarks>
	private void ProcessChangeCipherSpec(byte[] buf, int off, int len) {
		ProtocolVersion negotiatedVersion = Context.ServerVersion;
		if (null == negotiatedVersion || TlsUtilities.IsTlsV13(negotiatedVersion)) {
			// See RFC 8446 D.4.
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		for (int i = 0; i < len; ++i) {
			short message = TlsUtilities.ReadUint8(buf, off + i);
			if (message != ChangeCipherSpec.change_cipher_spec) {
				throw new TlsFatalAlert(AlertDescription.decode_error);
			}
			if (this.m_receivedChangeCipherSpec || alertQueue.Available > 0 || handshakeQueue.Available > 0) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			recordStream.NotifyChangeCipherSpecReceived();
			this.m_receivedChangeCipherSpec = true;
			HandleChangeCipherSpecMessage();
		}
	}

	public virtual int ApplicationDataAvailable {
		get {
			return applicationDataQueue.Available;
		}
	}

	/// <summary>
	/// Read data from the network. The method will return immediately, if there is still some data left in the
	/// buffer, or block until some application data has been read from the network.
	/// </summary>
	/// <param name="buf">The buffer where the data will be copied to.</param>
	/// <param name="off">The position where the data will be placed in the buffer.</param>
	/// <param name="len">The maximum number of bytes to read.</param>
	/// <returns>The number of bytes read.</returns>
	/// <remarks>Throws <c>IOException</c> If something goes wrong during reading data.</remarks>
	public virtual int ReadApplicationData(byte[] buf, int off, int len) {
		// TODO Use method once available in bc-fips-java
		//        Streams.validateBufferArguments(buf, off, len);
		{
			if (buf == null) {
				throw new System.ArgumentNullException();
			}
			int available = buf.Length - off;
			int remaining = available - len;
			if ((off | len | available | remaining) < 0) {
				throw new System.IndexOutOfRangeException();
			}
		}
		/*
		 * A connection that closed or failed during the initial handshake is reported below (EOF or IOException), not
		 * as a premature call.
		 */
		if (!appDataReady && !closed) {
			throw new System.InvalidOperationException("Cannot read application data until initial handshake completed.");
		}
		if (len < 1) {
			return 0;
		}
		while (applicationDataQueue.Available < 1) {
			if (this.closed) {
				if (this.failed) {
					throw new System.IO.IOException("Cannot read application data on failed TLS connection");
				}
				return -1;
			}
			/*
			 * NOTE: Only called more than once when empty records are received, so no special
			 * InterruptedIOException handling is necessary.
			 */
			SafeReadRecord();
		}
		len = JavaMath.Min(len, applicationDataQueue.Available);
		applicationDataQueue.RemoveData(buf, off, len, 0);
		return len;
	}

	protected virtual RecordPreview SafePreviewRecordHeader(byte[] recordHeader) {
		try {
			return recordStream.PreviewRecordHeader(recordHeader);
		}
		catch (TlsFatalAlert e) {
			HandleException(e.AlertDescription, "Failed to read record", e);
			throw e;
		}
		catch (System.IO.IOException e) {
			HandleException(AlertDescription.internal_error, "Failed to read record", e);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			HandleException(AlertDescription.internal_error, "Failed to read record", e);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	protected virtual void SafeReadRecord() {
		try {
			if (recordStream.ReadRecord()) {
				return;
			}
			if (!appDataReady) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			if (!Peer.RequiresCloseNotify()) {
				HandleClose(false);
				return;
			}
		}
		catch (TlsFatalAlertReceived e) {
			//            assert isFailed();
			throw e;
		}
		catch (TlsFatalAlert e) {
			HandleException(e.AlertDescription, "Failed to read record", e);
			throw e;
		}
		catch (System.IO.IOException e) {
			HandleException(AlertDescription.internal_error, "Failed to read record", e);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			HandleException(AlertDescription.internal_error, "Failed to read record", e);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		HandleFailure();
		throw new TlsNoCloseNotifyException();
	}

	protected virtual bool SafeReadFullRecord(byte[] input, int inputOff, int inputLen) {
		try {
			return recordStream.ReadFullRecord(input, inputOff, inputLen);
		}
		catch (TlsFatalAlertReceived e) {
			//            assert isFailed();
			throw e;
		}
		catch (TlsFatalAlert e) {
			HandleException(e.AlertDescription, "Failed to process record", e);
			throw e;
		}
		catch (System.IO.IOException e) {
			HandleException(AlertDescription.internal_error, "Failed to process record", e);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			HandleException(AlertDescription.internal_error, "Failed to process record", e);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	protected virtual void SafeWriteRecord(short type, byte[] buf, int offset, int len) {
		try {
			WriteRecord(type, buf, offset, len);
		}
		catch (TlsFatalAlert e) {
			HandleException(e.AlertDescription, "Failed to write record", e);
			throw e;
		}
		catch (System.IO.IOException e) {
			HandleException(AlertDescription.internal_error, "Failed to write record", e);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			HandleException(AlertDescription.internal_error, "Failed to write record", e);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	protected virtual void WriteRecord(short type, byte[] buf, int off, int len) {
		recordStream.WriteRecord(type, buf, off, len);
	}

	/// <summary>
	/// Write some application data. Fragmentation is handled internally. Usable in both blocking/non-blocking
	/// modes.
	///
	/// In blocking mode, the output will be automatically sent via the underlying transport. In non-blocking
	/// mode, call <see cref="TlsProtocol.ReadOutput"/> to get the output bytes to send to the peer.
	///
	/// This method must not be called until after the initial handshake is complete. Attempting to call it
	/// earlier will result in an <c>IllegalStateException</c>, unless the connection has already closed or
	/// failed, which results in an <c>IOException</c>.
	/// </summary>
	/// <param name="buf">The buffer containing application data to send</param>
	/// <param name="off">The offset at which the application data begins</param>
	/// <param name="len">The number of bytes of application data</param>
	/// <remarks>
	/// <para>Throws <c>IllegalStateException</c> If called before the initial handshake has completed, on an open connection.</para><para>Throws <c>IOException</c> If connection is already closed, or for encryption or transport errors.</para>
	/// </remarks>
	public virtual void WriteApplicationData(byte[] buf, int off, int len) {
		// TODO Use method once available in bc-fips-java
		//      Streams.validateBufferArguments(buf, off, len);
		{
			if (buf == null) {
				throw new System.ArgumentNullException();
			}
			int available = buf.Length - off;
			int remaining = available - len;
			if ((off | len | available | remaining) < 0) {
				throw new System.IndexOutOfRangeException();
			}
		}
		/*
		 * A connection that closed or failed during the initial handshake is reported below as an IOException, not
		 * as a premature call.
		 */
		if (!appDataReady && !closed) {
			throw new System.InvalidOperationException("Cannot write application data until initial handshake completed.");
		}
		lock (recordWriteLock) {
			while (len > 0) {
				if (closed) {
					throw new System.IO.IOException("Cannot write application data on closed/failed TLS connection");
				}
				/*
				 * RFC 5246 6.2.1. Zero-length fragments of Application data MAY be sent as they are
				 * potentially useful as a traffic analysis countermeasure.
				 *
				 * NOTE: Actually, implementations appear to have settled on 1/n-1 record splitting.
				 */
				if (appDataSplitEnabled) {
					/*
					 * Protect against known IV attack!
					 *
					 * DO NOT REMOVE THIS CODE, EXCEPT YOU KNOW EXACTLY WHAT YOU ARE DOING HERE.
					 */
					switch (appDataSplitMode) {
					case AdsMode0NFirstonly:
						{
							this.appDataSplitEnabled = false;
							// NB: Fall through to next case label
						}
						goto case AdsMode0N;
					case AdsMode0N:
						{
							SafeWriteRecord(ContentType.application_data, TlsUtilities.EmptyBytes, 0, 0);
							break;
						}
					case ADS_MODE_1_Nsub1:
					default:
						{
							if (len > 1) {
								SafeWriteRecord(ContentType.application_data, buf, off, 1);
								++off;
								--len;
							}
							break;
						}
					}
				}
				else if (keyUpdateEnabled) {
					if (keyUpdatePendingSend) {
						Send13KeyUpdate(false);
					}
					else if (recordStream.NeedsKeyUpdate()) {
						Send13KeyUpdate(true);
					}
				}
				// Fragment data according to the current fragment limit.
				int toWrite = JavaMath.Min(len, recordStream.PlaintextLimit);
				SafeWriteRecord(ContentType.application_data, buf, off, toWrite);
				off += toWrite;
				len -= toWrite;
			}
		}
	}

	public virtual int AppDataSplitMode {
		get {
			return appDataSplitMode;
		}
	}

	public virtual void SetAppDataSplitMode(int appDataSplitMode) {
		if (appDataSplitMode < ADS_MODE_1_Nsub1 || appDataSplitMode > AdsMode0NFirstonly) {
			throw new System.ArgumentException("Illegal appDataSplitMode mode: " + appDataSplitMode);
		}
		this.appDataSplitMode = appDataSplitMode;
	}

	public virtual bool IsResumableHandshake {
		get {
			return resumableHandshake;
		}
	}

	public virtual void SetResumableHandshake(bool resumableHandshake) {
		this.resumableHandshake = resumableHandshake;
	}

	internal virtual void WriteHandshakeMessage(byte[] buf, int off, int len) {
		if (len < 4) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		short type = TlsUtilities.ReadUint8(buf, off);
		switch (type) {
		/*
		 * These message types aren't included in the transcript.
		 */
		case HandshakeType.hello_request:
		case HandshakeType.key_update:
			break;
		/*
		 * Not included in the transcript for (D)TLS 1.3+
		 */
		case HandshakeType.new_session_ticket:
			{
				ProtocolVersion negotiatedVersion = Context.ServerVersion;
				if (null != negotiatedVersion && !TlsUtilities.IsTlsV13(negotiatedVersion)) {
					handshakeHash.Update(buf, off, len);
				}
				break;
			}
		/*
		 * These message types are deferred to the writer to explicitly update the transcript.
		 */
		case HandshakeType.client_hello:
			break;
		/*
		 * For all others we automatically update the transcript.
		 */
		default:
			{
				handshakeHash.Update(buf, off, len);
				break;
			}
		}
		int total = 0;
		do {
			// Fragment data according to the current fragment limit.
			int toWrite = JavaMath.Min(len - total, recordStream.PlaintextLimit);
			SafeWriteRecord(ContentType.handshake, buf, off + total, toWrite);
			total += toWrite;
		} while (total < len);
	}

	/// <value>An OutputStream which can be used to send data. Only allowed in blocking mode.</value>
	public virtual OutputStream OutputStream {
		get {
			if (!m_blocking) {
				throw new System.InvalidOperationException("Cannot use OutputStream in non-blocking mode! Use offerOutput() instead.");
			}
			return this.tlsOutputStream;
		}
	}

	/// <value>An InputStream which can be used to read data. Only allowed in blocking mode.</value>
	public virtual InputStream InputStream {
		get {
			if (!m_blocking) {
				throw new System.InvalidOperationException("Cannot use InputStream in non-blocking mode! Use offerInput() instead.");
			}
			return this.tlsInputStream;
		}
	}

	/// <summary>Should be called in non-blocking mode when the input data reaches EOF.</summary>
	public virtual void CloseInput() {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use closeInput() in blocking mode!");
		}
		if (closed) {
			return;
		}
		if (m_inputBuffers.Available > 0) {
			throw new System.IO.EndOfStreamException();
		}
		if (!appDataReady) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		if (!Peer.RequiresCloseNotify()) {
			HandleClose(false);
			return;
		}
		HandleFailure();
		throw new TlsNoCloseNotifyException();
	}

	public virtual RecordPreview PreviewInputRecord(byte[] recordHeader) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use previewInputRecord() in blocking mode!");
		}
		if (m_inputBuffers.Available != 0) {
			throw new System.InvalidOperationException("Can only use previewInputRecord() for record-aligned input.");
		}
		if (closed) {
			throw new System.IO.IOException("Connection is closed, cannot accept any more input");
		}
		return SafePreviewRecordHeader(recordHeader);
	}

	public virtual int PreviewOutputRecord() {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use previewOutputRecord() in blocking mode!");
		}
		ByteQueue buffer = m_outputBuffer.Buffer;
		int available = buffer.Available;
		if (available < 1) {
			return 0;
		}
		if (available >= RecordFormat.FragmentOffset) {
			int length = buffer.ReadUint16(RecordFormat.LengthOffset);
			int recordSize = RecordFormat.FragmentOffset + length;
			if (available >= recordSize) {
				return recordSize;
			}
		}
		throw new System.InvalidOperationException("Can only use previewOutputRecord() for record-aligned output.");
	}

	public virtual RecordPreview PreviewOutputRecord(int applicationDataSize) {
		if (!appDataReady) {
			throw new System.InvalidOperationException("Cannot use previewOutputRecord() until initial handshake completed.");
		}
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use previewOutputRecord() in blocking mode!");
		}
		if (m_outputBuffer.Buffer.Available != 0) {
			throw new System.InvalidOperationException("Can only use previewOutputRecord() for record-aligned output.");
		}
		if (closed) {
			throw new System.IO.IOException("Connection is closed, cannot produce any more output");
		}
		if (applicationDataSize < 1) {
			return new RecordPreview(0, 0);
		}
		if (appDataSplitEnabled) {
			switch (appDataSplitMode) {
			case AdsMode0NFirstonly:
			case AdsMode0N:
				{
					RecordPreview a = recordStream.PreviewOutputRecord(0);
					RecordPreview b = recordStream.PreviewOutputRecord(applicationDataSize);
					return RecordPreview.CombineAppData(a, b);
				}
			case ADS_MODE_1_Nsub1:
			default:
				{
					RecordPreview a = recordStream.PreviewOutputRecord(1);
					if (applicationDataSize > 1) {
						RecordPreview b = recordStream.PreviewOutputRecord(applicationDataSize - 1);
						a = RecordPreview.CombineAppData(a, b);
					}
					return a;
				}
			}
		}
		else {
			RecordPreview a = recordStream.PreviewOutputRecord(applicationDataSize);
			if (keyUpdateEnabled && (keyUpdatePendingSend || recordStream.NeedsKeyUpdate())) {
				int keyUpdateLength = HandshakeMessageOutput.GetLength(1);
				int recordSize = recordStream.PreviewOutputRecordSize(keyUpdateLength);
				a = RecordPreview.ExtendRecordSize(a, recordSize);
			}
			return a;
		}
	}

	/// <summary>Equivalent to <c>offerInput(input, 0, input.length)</c></summary>
	/// <seealso cref="TlsProtocol.OfferInput"/>
	/// <param name="input">The input buffer to offer</param>
	/// <remarks>Throws <c>IOException</c> If an error occurs while decrypting or processing a record</remarks>
	public virtual void OfferInput(byte[] input) {
		OfferInput(input, 0, input.Length);
	}

	/// <summary>
	/// Offer input from an arbitrary source. Only allowed in non-blocking mode.
	///
	/// This method will decrypt and process all records that are fully available.
	/// If only part of a record is available, the buffer will be retained until the
	/// remainder of the record is offered.
	///
	/// If any records containing application data were processed, the decrypted data
	/// can be obtained using <see cref="TlsProtocol.ReadInput"/>. If any records
	/// containing protocol data were processed, a response may have been generated.
	/// You should always check to see if there is any available output after calling
	/// this method by calling <see cref="TlsProtocol.AvailableOutputBytes"/>.
	/// </summary>
	/// <param name="input">The input buffer to offer</param>
	/// <param name="inputOff">The offset within the input buffer that input begins</param>
	/// <param name="inputLen">The number of bytes of input being offered</param>
	/// <remarks>Throws <c>IOException</c> If an error occurs while decrypting or processing a record</remarks>
	public virtual void OfferInput(byte[] input, int inputOff, int inputLen) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use offerInput() in blocking mode! Use getInputStream() instead.");
		}
		if (closed) {
			throw new System.IO.IOException("Connection is closed, cannot accept any more input");
		}
		if (HasDeferredHandshake()) {
			throw new System.InvalidOperationException("Cannot accept input while a deferred handshake is pending! Use processDeferredHandshake() first.");
		}
		// Fast path if the input is arriving one record at a time
		if (m_inputBuffers.Available == 0 && SafeReadFullRecord(input, inputOff, inputLen)) {
			if (closed) {
				if (!appDataReady) {
					// NOTE: Any close during the handshake should have raised an exception.
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
			}
			return;
		}
		m_inputBuffers.AddBytes(input, inputOff, inputLen);
		ProcessInputBuffers();
	}

	private void ProcessInputBuffers() {
		// loop while there are enough bytes to read the length of the next record
		while (m_inputBuffers.Available >= RecordFormat.FragmentOffset) {
			byte[] recordHeader = new byte[RecordFormat.FragmentOffset];
			if (RecordFormat.FragmentOffset != m_inputBuffers.Peek(recordHeader)) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			RecordPreview preview = SafePreviewRecordHeader(recordHeader);
			if (m_inputBuffers.Available < preview.RecordSize) {
				// not enough bytes to read a whole record
				break;
			}
			// NOTE: This is actually reading from inputBuffers, so InterruptedIOException shouldn't be possible
			SafeReadRecord();
			if (closed) {
				if (!appDataReady) {
					// NOTE: Any close during the handshake should have raised an exception.
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				break;
			}
			if (HasDeferredHandshake()) {
				// The deferred handler may install the read keys the next record needs
				break;
			}
		}
	}

	/// <summary>
	/// Non-blocking mode only. Whether the dispatch of an inbound handshake message of the given type should
	/// be deferred. A deferred message is held, and no further input is accepted, until
	/// <see cref="TlsProtocol.ProcessDeferredHandshake"/> dispatches it; that lets the handshake work for the message -
	/// typically the expensive part: certificate validation, signature generation or verification, key
	/// agreement, and the response flight - run on a thread of the caller's choosing (as for
	/// <c>SSLEngine.getDelegatedTask()</c>). The default is never to defer.
	/// </summary>
	/// <param name="handshakeType">the <see cref="HandshakeType"/> of the message about to be dispatched.</param>
	/// <returns>true to defer the message, false to dispatch it immediately.</returns>
	protected virtual bool ShouldDeferHandshakeMessage(short handshakeType) {
		return false;
	}

	/// <summary>
	/// Non-blocking mode only. Whether a deferred handshake step is pending; while one is, <see cref="TlsProtocol.OfferInput"/>
	/// refuses further input until <see cref="TlsProtocol.ProcessDeferredHandshake"/> has been called.
	/// </summary>
	public virtual bool HasDeferredHandshake() {
		return !closed && this.IsDeferredHandshakePending;
	}

	protected virtual bool IsDeferredHandshakePending {
		get {
			return null != deferredHandshakeMessage;
		}
	}

	/// <summary>
	/// Non-blocking mode only. Perform the pending deferred handshake step (see
	/// <see cref="TlsProtocol.ShouldDeferHandshakeMessage"/>), including any handshake messages that it generates, then
	/// continue processing any input already buffered. May be called from any thread, but never concurrently
	/// with any other method of this protocol.
	/// </summary>
	/// <remarks>
	/// <para>Throws <c>IOException</c> if the handshake fails (as for <see cref="TlsProtocol.OfferInput"/>, any alert has already been
	///         queued for output).</para><para>Throws <c>IllegalStateException</c> if in blocking mode, or no deferred handshake step is pending.</para>
	/// </remarks>
	public virtual void ProcessDeferredHandshake() {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use processDeferredHandshake() in blocking mode!");
		}
		if (!HasDeferredHandshake()) {
			throw new System.InvalidOperationException("No deferred handshake is pending");
		}
		try {
			DispatchDeferredHandshake();
		}
		catch (TlsFatalAlertReceived e) {
			//            assert isFailed();
			throw e;
		}
		catch (TlsFatalAlert e) {
			HandleException(e.AlertDescription, "Failed to process deferred handshake", e);
			throw e;
		}
		catch (System.IO.IOException e) {
			HandleException(AlertDescription.internal_error, "Failed to process deferred handshake", e);
			throw e;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			HandleException(AlertDescription.internal_error, "Failed to process deferred handshake", e);
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		if (closed) {
			if (!appDataReady) {
				// NOTE: Any close during the handshake should have raised an exception.
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			return;
		}
		if (!HasDeferredHandshake()) {
			ProcessInputBuffers();
		}
	}

	protected virtual void DispatchDeferredHandshake() {
		short type = deferredHandshakeType;
		HandshakeMessageInput buf = deferredHandshakeMessage;
		if (null == buf) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.deferredHandshakeType = unchecked((short)(-1));
		this.deferredHandshakeMessage = null;
		DispatchHandshakeMessage(type, buf);
		// Any further messages from the same record were left queued behind the deferred one
		ProcessHandshakeQueue(handshakeQueue);
	}

	public virtual int ApplicationDataLimit {
		get {
			return recordStream.PlaintextLimit;
		}
	}

	/// <summary>
	/// Gets the amount of received application data. A call to <see cref="TlsProtocol.ReadInput"/>
	/// is guaranteed to be able to return at least this much data.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <value>The number of bytes of available application data</value>
	public virtual int AvailableInputBytes {
		get {
			if (m_blocking) {
				throw new System.InvalidOperationException("Cannot use getAvailableInputBytes() in blocking mode! Use getInputStream().available() instead.");
			}
			return ApplicationDataAvailable;
		}
	}

	/// <summary>
	/// Retrieves received application data. Use <see cref="TlsProtocol.AvailableInputBytes"/> to check
	/// how much application data is currently available. This method functions similarly to
	/// <c>InputStream.read(byte[], int, int)</c>, except that it never blocks. If no data
	/// is available, nothing will be copied and zero will be returned.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <param name="buffer">The buffer to hold the application data</param>
	/// <param name="offset">The start offset in the buffer at which the data is written</param>
	/// <param name="length">The maximum number of bytes to read</param>
	/// <returns>
	/// The total number of bytes copied to the buffer. May be less than the
	///          length specified if the length was greater than the amount of available data.
	/// </returns>
	public virtual int ReadInput(byte[] buffer, int offset, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readInput() in blocking mode! Use getInputStream() instead.");
		}
		length = JavaMath.Min(length, applicationDataQueue.Available);
		if (length < 1) {
			return 0;
		}
		applicationDataQueue.RemoveData(buffer, offset, length, 0);
		return length;
	}

	/// <summary>
	/// Retrieves received application data into a <c>ByteBuffer</c>. Use <see cref="TlsProtocol.AvailableInputBytes"/> to
	/// check how much application data is currently available. This method functions similarly to
	/// <c>InputStream.read(byte[], int, int)</c>, except that it never blocks. If no data is available,
	/// nothing will be copied and zero will be returned.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <param name="buffer">The <c>ByteBuffer</c> to hold the application data</param>
	/// <param name="length">The maximum number of bytes to read</param>
	/// <returns>
	/// The total number of bytes copied to the buffer. May be less than the length specified if the
	///         length was greater than the amount of available data.
	/// </returns>
	public virtual int ReadInput(ByteBuffer buffer, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readInput() in blocking mode! Use getInputStream() instead.");
		}
		length = JavaMath.Min(length, applicationDataQueue.Available);
		if (length < 1) {
			return 0;
		}
		applicationDataQueue.RemoveData(buffer, length, 0);
		return length;
	}

	/// <summary>
	/// Gets the amount of encrypted data available to be sent. A call to
	/// <see cref="TlsProtocol.ReadOutput"/> is guaranteed to be able to return at
	/// least this much data.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <value>The number of bytes of available encrypted data</value>
	public virtual int AvailableOutputBytes {
		get {
			if (m_blocking) {
				throw new System.InvalidOperationException("Cannot use getAvailableOutputBytes() in blocking mode! Use getOutputStream() instead.");
			}
			return m_outputBuffer.Buffer.Available;
		}
	}

	/// <summary>
	/// Retrieves encrypted data to be sent. Use <see cref="TlsProtocol.AvailableOutputBytes"/> to check
	/// how much encrypted data is currently available. This method functions similarly to
	/// <c>InputStream.read(byte[], int, int)</c>, except that it never blocks. If no data
	/// is available, nothing will be copied and zero will be returned.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <param name="buffer">The buffer to hold the encrypted data</param>
	/// <param name="offset">The start offset in the buffer at which the data is written</param>
	/// <param name="length">The maximum number of bytes to read</param>
	/// <returns>
	/// The total number of bytes copied to the buffer. May be less than the
	///          length specified if the length was greater than the amount of available data.
	/// </returns>
	public virtual int ReadOutput(byte[] buffer, int offset, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readOutput() in blocking mode! Use getOutputStream() instead.");
		}
		int bytesToRead = JavaMath.Min(AvailableOutputBytes, length);
		m_outputBuffer.Buffer.RemoveData(buffer, offset, bytesToRead, 0);
		return bytesToRead;
	}

	/// <summary>
	/// Retrieves encrypted data to be sent. Use <see cref="TlsProtocol.AvailableOutputBytes"/> to check
	/// how much encrypted data is currently available. This method functions similarly to
	/// <c>InputStream.read(byte[], int, int)</c>, except that it never blocks. If no data
	/// is available, nothing will be copied and zero will be returned.
	///
	/// Only allowed in non-blocking mode.
	/// </summary>
	/// <param name="buffer">The <c>ByteBuffer</c> to hold the encrypted data</param>
	/// <param name="length">The maximum number of bytes to read</param>
	/// <returns>
	/// The total number of bytes copied to the buffer. May be less than the
	///          length specified if the length was greater than the amount of available data.
	/// </returns>
	public virtual int ReadOutput(ByteBuffer buffer, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readOutput() in blocking mode! Use getOutputStream() instead.");
		}
		int bytesToRead = JavaMath.Min(AvailableOutputBytes, length);
		m_outputBuffer.Buffer.RemoveData(buffer, bytesToRead, 0);
		return bytesToRead;
	}

	protected virtual bool EstablishSession(ITlsSession sessionToResume) {
		this.m_tlsSession = null;
		this.m_sessionParameters = null;
		this.m_sessionMasterSecret = null;
		if (null == sessionToResume || !sessionToResume.IsResumable) {
			return false;
		}
		SessionParameters sessionParameters = sessionToResume.ExportSessionParameters();
		if (null == sessionParameters) {
			return false;
		}
		ProtocolVersion sessionVersion = sessionParameters.NegotiatedVersion;
		if (null == sessionVersion || !sessionVersion.IsTls) {
			return false;
		}
		if (!TlsUtilities.IsExtendedMasterSecretOptional(sessionVersion)) {
			if (sessionParameters.IsExtendedMasterSecret == sessionVersion.IsSsl) {
				return false;
			}
		}
		ITlsCrypto crypto = Context.Crypto;
		ITlsSecret sessionMasterSecret = TlsUtilities.GetSessionMasterSecret(crypto, sessionParameters.MasterSecret);
		if (null == sessionMasterSecret) {
			return false;
		}
		this.m_tlsSession = sessionToResume;
		this.m_sessionParameters = sessionParameters;
		this.m_sessionMasterSecret = sessionMasterSecret;
		return true;
	}

	protected virtual void CancelSession() {
		if (this.m_sessionMasterSecret != null) {
			this.m_sessionMasterSecret.Destroy();
			this.m_sessionMasterSecret = null;
		}
		if (this.m_sessionParameters != null) {
			this.m_sessionParameters.Clear();
			this.m_sessionParameters = null;
		}
		this.m_tlsSession = null;
	}

	protected virtual void InvalidateSession() {
		if (this.m_tlsSession != null) {
			this.m_tlsSession.Invalidate();
		}
		CancelSession();
	}

	protected virtual void ProcessFinishedMessage(ByteArrayInputStream buf) {
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		bool isServerContext = context.IsServer;
		byte[] verify_data = TlsUtilities.ReadFully(securityParameters.VerifyDataLength, buf);
		AssertEmpty(buf);
		byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, !isServerContext);
		/*
		 * Compare both checksums.
		 */
		if (!Arrays.ConstantTimeAreEqual(expected_verify_data, verify_data)) {
			/*
			 * Wrong checksum in the finished message.
			 */
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
		securityParameters.peerVerifyData = expected_verify_data;
		if (!securityParameters.IsResumedSession || securityParameters.IsExtendedMasterSecret) {
			if (null == securityParameters.LocalVerifyData) {
				securityParameters.tlsUnique = expected_verify_data;
			}
		}
	}

	protected virtual void Process13FinishedMessage(ByteArrayInputStream buf) {
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		bool isServerContext = context.IsServer;
		byte[] verify_data = TlsUtilities.ReadFully(securityParameters.VerifyDataLength, buf);
		AssertEmpty(buf);
		byte[] expected_verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, !isServerContext);
		/*
		 * Compare both checksums.
		 */
		if (!Arrays.ConstantTimeAreEqual(expected_verify_data, verify_data)) {
			/*
			 * Wrong checksum in the finished message.
			 */
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
		securityParameters.peerVerifyData = expected_verify_data;
		securityParameters.tlsUnique = null;
	}

	protected virtual void RaiseAlertFatal(short alertDescription, string message, System.Exception cause) {
		Peer.NotifyAlertRaised(AlertLevel.fatal, alertDescription, message, cause);
		byte[] alert = new byte[] { unchecked((byte)AlertLevel.fatal), (byte)alertDescription };
		try {
			WriteRecord(ContentType.alert, alert, 0, 2);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			// We are already processing an exception, so just ignore this
		}
	}

	protected virtual void RaiseAlertWarning(short alertDescription, string message) {
		Peer.NotifyAlertRaised(AlertLevel.warning, alertDescription, message, null);
		byte[] alert = new byte[] { unchecked((byte)AlertLevel.warning), (byte)alertDescription };
		SafeWriteRecord(ContentType.alert, alert, 0, 2);
	}

	protected virtual void Receive13KeyUpdate(ByteArrayInputStream buf) {
		// TODO[tls13] This is interesting enough to notify the TlsPeer for possible logging/vetting
		if (!(appDataReady && keyUpdateEnabled)) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		short requestUpdate = TlsUtilities.ReadUint8(buf);
		AssertEmpty(buf);
		if (!KeyUpdateRequest.IsValid(requestUpdate)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		bool updateRequested = (KeyUpdateRequest.update_requested == requestUpdate);
		TlsUtilities.Update13TrafficSecretPeer(Context);
		recordStream.NotifyKeyUpdateReceived();
		//        this.keyUpdatePendingReceive &= updateRequested;
		this.keyUpdatePendingSend |= updateRequested;
	}

	protected virtual void SendCertificateMessage(Certificate certificate, System.IO.Stream endPointHash) {
		OutputStream endPointHash_ = Org.BouncyCastle.Sharpen.OutputStream.From(endPointHash);
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		if (null != securityParameters.LocalCertificate) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (null == certificate) {
			certificate = Certificate.EmptyChain;
		}
		if (certificate.IsEmpty && !context.IsServer && securityParameters.NegotiatedVersion.IsSsl) {
			string message = "SSLv3 client didn't provide credentials";
			RaiseAlertWarning(AlertDescription.no_certificate, message);
		}
		else {
			HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate);
			certificate.Encode(context, message, endPointHash_);
			message.Send(this);
		}
		securityParameters.localCertificate = certificate;
	}

	protected virtual void Send13CertificateMessage(Certificate certificate) {
		if (null == certificate) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		if (null != securityParameters.LocalCertificate) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate);
		certificate.Encode(context, message, (System.IO.Stream)null);
		message.Send(this);
		securityParameters.localCertificate = certificate;
	}

	protected virtual void Send13CertificateVerifyMessage(DigitallySigned certificateVerify) {
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate_verify);
		certificateVerify.Encode(message);
		message.Send(this);
	}

	protected virtual void SendChangeCipherSpec() {
		SendChangeCipherSpecMessage();
		recordStream.EnablePendingCipherWrite();
	}

	protected virtual void SendChangeCipherSpecMessage() {
		byte[] message = new byte[] { 1 };
		SafeWriteRecord(ContentType.change_cipher_spec, message, 0, message.Length);
	}

	protected virtual void SendFinishedMessage() {
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		bool isServerContext = context.IsServer;
		byte[] verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, isServerContext);
		securityParameters.localVerifyData = verify_data;
		if (!securityParameters.IsResumedSession || securityParameters.IsExtendedMasterSecret) {
			if (null == securityParameters.PeerVerifyData) {
				securityParameters.tlsUnique = verify_data;
			}
		}
		HandshakeMessageOutput.Send(this, HandshakeType.finished, verify_data);
	}

	protected virtual void Send13FinishedMessage() {
		ITlsContext context = Context;
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		bool isServerContext = context.IsServer;
		byte[] verify_data = TlsUtilities.CalculateVerifyData(context, handshakeHash, isServerContext);
		securityParameters.localVerifyData = verify_data;
		securityParameters.tlsUnique = null;
		HandshakeMessageOutput.Send(this, HandshakeType.finished, verify_data);
	}

	protected virtual void Send13KeyUpdate(bool updateRequested) {
		// TODO[tls13] This is interesting enough to notify the TlsPeer for possible logging/vetting
		if (!(appDataReady && keyUpdateEnabled)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		short requestUpdate = updateRequested ? KeyUpdateRequest.update_requested : KeyUpdateRequest.update_not_requested;
		HandshakeMessageOutput.Send(this, HandshakeType.key_update, TlsUtilities.EncodeUint8(requestUpdate));
		TlsUtilities.Update13TrafficSecretLocal(Context);
		recordStream.NotifyKeyUpdateSent();
		//        this.keyUpdatePendingReceive |= updateRequested;
		this.keyUpdatePendingSend &= updateRequested;
	}

	protected virtual void SendSupplementalDataMessage(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> supplementalData) {
		Vector<object> supplementalData_ = Org.BouncyCastle.Sharpen.NetCollections.From(supplementalData, (Vector<object>)null);
		HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.supplemental_data);
		WriteSupplementalData(message, supplementalData_);
		message.Send(this);
	}

	/// <summary>Closes this connection.</summary>
	/// <remarks>Throws <c>IOException</c> If something goes wrong during closing.</remarks>
	public virtual void Close() {
		HandleClose(true);
	}

	public virtual void Flush() {
	}

	internal virtual bool IsApplicationDataReady() {
		return appDataReady;
	}

	public virtual bool IsClosed {
		get {
			return closed;
		}
	}

	public virtual bool IsConnected {
		get {
			if (closed) {
				return false;
			}
			AbstractTlsContext context = GetContextAdmin();
			return null != context && context.IsConnected;
		}
	}

	public virtual bool IsFailed {
		get {
			return failed;
		}
	}

	public virtual bool IsHandshaking {
		get {
			if (closed) {
				return false;
			}
			AbstractTlsContext context = GetContextAdmin();
			return null != context && context.IsHandshaking;
		}
	}

	/// <remarks>Deprecated. Will be removed.</remarks>
	protected virtual short ProcessMaxFragmentLengthExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> clientExtensions, System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions, short alertDescription) {
		Hashtable<object, object> clientExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientExtensions, (Hashtable<object, object>)null);
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		return TlsUtilities.ProcessMaxFragmentLengthExtension(clientExtensions_, serverExtensions_, alertDescription);
	}

	protected virtual void RefuseRenegotiation() {
		/*
		 * RFC 5746 4.5 SSLv3 clients [..] SHOULD use a fatal handshake_failure alert.
		 */
		if (TlsUtilities.IsSsl(Context)) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		RaiseAlertWarning(AlertDescription.no_renegotiation, "Renegotiation not supported");
	}

	/// <summary>Make sure the InputStream 'buf' now empty. Fail otherwise.</summary>
	/// <param name="buf">The InputStream to check.</param>
	/// <remarks>Throws <c>IOException</c> If 'buf' is not empty.</remarks>
	protected internal static void AssertEmpty(ByteArrayInputStream buf) {
		if (buf.Available() > 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
	}

	protected internal static byte[] CreateRandomBlock(bool useGMTUnixTime, ITlsContext context) {
		byte[] result = context.NonceGenerator.GenerateNonce(32);
		if (useGMTUnixTime) {
			TlsUtilities.WriteGmtUnixTime(result, 0);
		}
		return result;
	}

	protected internal static byte[] CreateRenegotiationInfo(byte[] renegotiated_connection) {
		return TlsUtilities.EncodeOpaque8(renegotiated_connection);
	}

	protected internal static void EstablishMasterSecret(ITlsContext context, ITlsKeyExchange keyExchange) {
		ITlsSecret preMasterSecret = keyExchange.GeneratePreMasterSecret();
		if (preMasterSecret == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		try {
			context.SecurityParametersHandshake.masterSecret = TlsUtilities.CalculateMasterSecret(context, preMasterSecret);
		}
		finally {
			/*
			 * RFC 2246 8.1. The pre_master_secret should be deleted from memory once the
			 * master_secret has been computed.
			 */
			preMasterSecret.Destroy();
		}
	}

	protected internal static Hashtable<object, object> ReadExtensions(ByteArrayInputStream input) {
		if (input.Available() < 1) {
			return null;
		}
		byte[] extBytes = TlsUtilities.ReadOpaque16(input);
		AssertEmpty(input);
		return ReadExtensionsData(extBytes);
	}

	protected static Hashtable<object, object> ReadExtensionsData(byte[] extBytes) {
		// Integer -> byte[]
		Hashtable<object, object> extensions = new Hashtable<object, object>();
		if (extBytes.Length > 0) {
			ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);
			do {
				int extension_type = TlsUtilities.ReadUint16(buf);
				byte[] extension_data = TlsUtilities.ReadOpaque16(buf);
				/*
				 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
				 */
				if (null != extensions.Put(Integers.ValueOf(extension_type), extension_data)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Repeated extension: " + ExtensionType.GetText(extension_type));
				}
			} while (buf.Available() > 0);
		}
		return extensions;
	}

	protected internal static Hashtable<object, object> ReadExtensionsData13(int handshakeType, byte[] extBytes) {
		// Integer -> byte[]
		Hashtable<object, object> extensions = new Hashtable<object, object>();
		if (extBytes.Length > 0) {
			ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);
			do {
				int extension_type = TlsUtilities.ReadUint16(buf);
				if (!TlsUtilities.IsPermittedExtensionType13(handshakeType, extension_type)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Invalid extension: " + ExtensionType.GetText(extension_type));
				}
				byte[] extension_data = TlsUtilities.ReadOpaque16(buf);
				/*
				 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
				 */
				if (null != extensions.Put(Integers.ValueOf(extension_type), extension_data)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Repeated extension: " + ExtensionType.GetText(extension_type));
				}
			} while (buf.Available() > 0);
		}
		return extensions;
	}

	protected internal static Hashtable<object, object> ReadExtensionsDataClientHello(byte[] extBytes) {
		/*
		 * TODO[tls13] We are currently allowing any extensions to appear in ClientHello. It is
		 * somewhat complicated to restrict what can appear based on the specific set of versions
		 * the client is offering, and anyway could be fragile since clients may take a
		 * "kitchen sink" approach to adding extensions independently of the offered versions.
		 */
		// Integer -> byte[]
		Hashtable<object, object> extensions = new Hashtable<object, object>();
		if (extBytes.Length > 0) {
			ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);
			int extension_type = -1;
			bool pre_shared_key_found = false;
			do {
				extension_type = TlsUtilities.ReadUint16(buf);
				byte[] extension_data = TlsUtilities.ReadOpaque16(buf);
				/*
				 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
				 */
				if (null != extensions.Put(Integers.ValueOf(extension_type), extension_data)) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter, "Repeated extension: " + ExtensionType.GetText(extension_type));
				}
				pre_shared_key_found |= (ExtensionType.pre_shared_key == extension_type);
			} while (buf.Available() > 0);
			if (pre_shared_key_found && (ExtensionType.pre_shared_key != extension_type)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter, "'pre_shared_key' MUST be last in ClientHello");
			}
		}
		return extensions;
	}

	protected internal static Vector<object> ReadSupplementalDataMessage(ByteArrayInputStream input) {
		byte[] supp_data = TlsUtilities.ReadOpaque24(input, 1);
		AssertEmpty(input);
		ByteArrayInputStream buf = new ByteArrayInputStream(supp_data);
		Vector<object> supplementalData = new Vector<object>();
		while (buf.Available() > 0) {
			int supp_data_type = TlsUtilities.ReadUint16(buf);
			byte[] data = TlsUtilities.ReadOpaque16(buf);
			supplementalData.AddElement(new SupplementalDataEntry(supp_data_type, data));
		}
		return supplementalData;
	}

	protected internal static void WriteExtensions(OutputStream output, Hashtable<object, object> extensions) {
		WriteExtensions(output, extensions, 0);
	}

	protected internal static void WriteExtensions(OutputStream output, Hashtable<object, object> extensions, int bindersSize) {
		if (null == extensions || extensions.IsEmpty()) {
			return;
		}
		byte[] extBytes = WriteExtensionsData(extensions, bindersSize);
		int lengthWithBinders = extBytes.Length + bindersSize;
		TlsUtilities.CheckUint16(lengthWithBinders);
		TlsUtilities.WriteUint16(lengthWithBinders, output);
		output.Write(extBytes);
	}

	protected internal static byte[] WriteExtensionsData(Hashtable<object, object> extensions) {
		return WriteExtensionsData(extensions, 0);
	}

	protected static byte[] WriteExtensionsData(Hashtable<object, object> extensions, int bindersSize) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		WriteExtensionsData(extensions, bindersSize, buf);
		return buf.ToByteArray();
	}

	protected static void WriteExtensionsData(Hashtable<object, object> extensions, int bindersSize, ByteArrayOutputStream buf) {
		/*
		 * NOTE: There are reports of servers that don't accept a zero-length extension as the last
		 * one, so we write out any zero-length ones first as a best-effort workaround.
		 */
		WriteSelectedExtensions(buf, extensions, true);
		WriteSelectedExtensions(buf, extensions, false);
		WritePreSharedKeyExtension(buf, extensions, bindersSize);
	}

	protected static void WritePreSharedKeyExtension(OutputStream output, Hashtable<object, object> extensions, int bindersSize) {
		byte[] extension_data = (byte[])extensions.Get(TlsExtensionsUtilities.EXT_pre_shared_key);
		if (null != extension_data) {
			TlsUtilities.CheckUint16(ExtensionType.pre_shared_key);
			TlsUtilities.WriteUint16(ExtensionType.pre_shared_key, output);
			int lengthWithBinders = extension_data.Length + bindersSize;
			TlsUtilities.CheckUint16(lengthWithBinders);
			TlsUtilities.WriteUint16(lengthWithBinders, output);
			output.Write(extension_data);
		}
	}

	protected static void WriteSelectedExtensions(OutputStream output, Hashtable<object, object> extensions, bool selectEmpty) {
		Enumeration<object> keys = extensions.Keys();
		while (keys.HasMoreElements()) {
			int? key = (int?)keys.NextElement();
			int extension_type = key.IntValue();
			// NOTE: Must be last; handled by 'writePreSharedKeyExtension'
			if (ExtensionType.pre_shared_key == extension_type) {
				continue;
			}
			byte[] extension_data = (byte[])extensions.Get(key);
			if (selectEmpty == (extension_data.Length == 0)) {
				TlsUtilities.CheckUint16(extension_type);
				TlsUtilities.WriteUint16(extension_type, output);
				TlsUtilities.WriteOpaque16(extension_data, output);
			}
		}
	}

	protected internal static void WriteSupplementalData(OutputStream output, Vector<object> supplementalData) {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		for (int i = 0; i < supplementalData.Size(); ++i) {
			SupplementalDataEntry entry = (SupplementalDataEntry)supplementalData.ElementAt(i);
			int supp_data_type = entry.DataType;
			TlsUtilities.CheckUint16(supp_data_type);
			TlsUtilities.WriteUint16(supp_data_type, buf);
			TlsUtilities.WriteOpaque16(entry.Data, buf);
		}
		byte[] supp_data = buf.ToByteArray();
		TlsUtilities.WriteOpaque24(supp_data, output);
	}
}
