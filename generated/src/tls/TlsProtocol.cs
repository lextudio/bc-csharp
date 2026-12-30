namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

public abstract partial class TlsProtocol : TlsCloseable {
	protected internal static readonly int? EXT_RenegotiationInfo = Integers.ValueOf(ExtensionType.renegotiation_info);

	protected internal static readonly int? EXT_SessionTicket = Integers.ValueOf(ExtensionType.session_ticket);

	/*
	 * Connection States.
	 *
	 * NOTE: Redirection of handshake messages to TLS 1.3 handlers assumes CS_START, CS_CLIENT_HELLO
	 * are lower than any of the other values.
	 */
	protected const short CS_START = 0;

	protected const short CS_CLIENT_HELLO = 1;

	protected const short CS_SERVER_HELLO_RETRY_REQUEST = 2;

	protected const short CS_CLIENT_HELLO_RETRY = 3;

	protected const short CS_SERVER_HELLO = 4;

	protected const short CS_SERVER_ENCRYPTED_EXTENSIONS = 5;

	protected const short CS_SERVER_SUPPLEMENTAL_DATA = 6;

	protected const short CS_SERVER_CERTIFICATE = 7;

	protected const short CS_SERVER_CERTIFICATE_STATUS = 8;

	protected const short CS_SERVER_CERTIFICATE_VERIFY = 9;

	protected const short CS_SERVER_KEY_EXCHANGE = 10;

	protected const short CS_SERVER_CERTIFICATE_REQUEST = 11;

	protected const short CS_SERVER_HELLO_DONE = 12;

	protected const short CS_CLIENT_END_OF_EARLY_DATA = 13;

	protected const short CS_CLIENT_SUPPLEMENTAL_DATA = 14;

	protected const short CS_CLIENT_CERTIFICATE = 15;

	protected const short CS_CLIENT_KEY_EXCHANGE = 16;

	protected const short CS_CLIENT_CERTIFICATE_VERIFY = 17;

	protected const short CS_CLIENT_FINISHED = 18;

	protected const short CS_SERVER_SESSION_TICKET = 19;

	protected const short CS_SERVER_FINISHED = 20;

	protected const short CS_END = 21;

	protected virtual bool IsLegacyConnectionState() {
		switch (connection_state) {
		case CS_START:
		case CS_CLIENT_HELLO:
		case CS_SERVER_HELLO:
		case CS_SERVER_SUPPLEMENTAL_DATA:
		case CS_SERVER_CERTIFICATE:
		case CS_SERVER_CERTIFICATE_STATUS:
		case CS_SERVER_KEY_EXCHANGE:
		case CS_SERVER_CERTIFICATE_REQUEST:
		case CS_SERVER_HELLO_DONE:
		case CS_CLIENT_SUPPLEMENTAL_DATA:
		case CS_CLIENT_CERTIFICATE:
		case CS_CLIENT_KEY_EXCHANGE:
		case CS_CLIENT_CERTIFICATE_VERIFY:
		case CS_CLIENT_FINISHED:
		case CS_SERVER_SESSION_TICKET:
		case CS_SERVER_FINISHED:
		case CS_END:
			return true;
		case CS_SERVER_HELLO_RETRY_REQUEST:
		case CS_CLIENT_HELLO_RETRY:
		case CS_SERVER_ENCRYPTED_EXTENSIONS:
		case CS_SERVER_CERTIFICATE_VERIFY:
		case CS_CLIENT_END_OF_EARLY_DATA:
		default:
			return false;
		}
	}

	protected virtual bool IsTlsV13ConnectionState() {
		switch (connection_state) {
		case CS_START:
		case CS_CLIENT_HELLO:
		case CS_SERVER_HELLO_RETRY_REQUEST:
		case CS_CLIENT_HELLO_RETRY:
		case CS_SERVER_HELLO:
		case CS_SERVER_ENCRYPTED_EXTENSIONS:
		case CS_SERVER_CERTIFICATE_REQUEST:
		case CS_SERVER_CERTIFICATE:
		case CS_SERVER_CERTIFICATE_VERIFY:
		case CS_SERVER_FINISHED:
		case CS_CLIENT_END_OF_EARLY_DATA:
		case CS_CLIENT_CERTIFICATE:
		case CS_CLIENT_CERTIFICATE_VERIFY:
		case CS_CLIENT_FINISHED:
		case CS_END:
			return true;
		case CS_SERVER_SUPPLEMENTAL_DATA:
		case CS_SERVER_CERTIFICATE_STATUS:
		case CS_SERVER_KEY_EXCHANGE:
		case CS_SERVER_HELLO_DONE:
		case CS_CLIENT_SUPPLEMENTAL_DATA:
		case CS_CLIENT_KEY_EXCHANGE:
		case CS_SERVER_SESSION_TICKET:
		default:
			return false;
		}
	}

	/*
	 * Different modes to handle the known IV weakness
	 */
	protected const short ADS_MODE_1_Nsub1 = 0;

	// 1/n-1 record splitting
	protected const short ADS_MODE_0_N = 1;

	// 0/n record splitting
	protected const short ADS_MODE_0_N_FIRSTONLY = 2;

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

	internal TlsHandshakeHash handshakeHash;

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

	protected TlsSession m_tlsSession = null;

	protected SessionParameters m_sessionParameters = null;

	protected TlsSecret m_sessionMasterSecret = null;

	protected byte[] m_retryCookie = null;

	// TODO[api] Remove and manage via SecurityParameters.negotiatedGroup
	protected int m_retryGroup = -1;

	protected Hashtable<object, object> m_clientExtensions = null;

	protected Hashtable<object, object> m_serverExtensions = null;

	protected short connection_state = CS_START;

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

	protected abstract TlsContext Context { get; }

	internal abstract AbstractTlsContext GetContextAdmin();

	protected abstract TlsPeer Peer { get; }

	protected virtual int GetRenegotiationPolicy() {
		return RenegotiationPolicy.DENY;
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
		int renegotiationPolicy = RenegotiationPolicy.DENY;
		/*
		 * Never renegotiate without secure renegotiation and server certificate authentication. Also, per RFC
		 * 7627 5.4, renegotiation MUST be disabled for session resumption without extended_master_secret.
		 */
		{
			SecurityParameters securityParameters = Context.GetSecurityParametersConnection();
			if (null != securityParameters && securityParameters.IsSecureRenegotiation && (!securityParameters.IsResumedSession || securityParameters.IsExtendedMasterSecret)) {
				Certificate serverCertificate = ConnectionEnd.server == securityParameters.Entity ? securityParameters.LocalCertificate : securityParameters.PeerCertificate;
				if (null != serverCertificate && !serverCertificate.IsEmpty) {
					renegotiationPolicy = GetRenegotiationPolicy();
				}
			}
		}
		switch (renegotiationPolicy) {
		case RenegotiationPolicy.ACCEPT:
			{
				BeginHandshake(true);
				return true;
			}
		case RenegotiationPolicy.IGNORE:
			{
				return false;
			}
		case RenegotiationPolicy.DENY:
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
		while (this.connection_state != CS_END) {
			if (IsClosed) {
				// NOTE: Any close during the handshake should have raised an exception.
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			CheckHandshakeTimeout();
			SafeReadRecord();
		}
	}

	/*
	 * Abandon the handshake once {@link TlsPeer#getHandshakeTimeoutMillis()} has elapsed since
	 * {@link #beginHandshake(boolean)}.
	 * <p>
	 * NOTE: this bounds the handshake at record boundaries only. A plain {@link InputStream} has no
	 * timed read, so a peer that stalls part way through a record blocks in the read itself, where
	 * only the transport's own read timeout can intervene (the (BC)JSSE provider supplies one for
	 * blocking sockets, shrinking SO_TIMEOUT to the remaining handshake budget).
	 */
	private void CheckHandshakeTimeout() {
		if (Timeout.HasExpired(handshakeTimeout, JavaSystem.CurrentTimeMillis())) {
			TlsTimeoutException cause = new TlsTimeoutException("Handshake timed out");
			HandleException(AlertDescription.internal_error, "Handshake timed out", cause);
			throw cause;
		}
	}

	protected virtual void BeginHandshake(bool renegotiation) {
		AbstractTlsContext context = GetContextAdmin();
		TlsPeer peer = Peer;
		this.maxHandshakeMessageSize = TlsUtilities.GetMaxHandshakeMessageSize(peer);
		this.handshakeTimeout = Timeout.ForWaitMillis(peer.GetHandshakeTimeoutMillis(), JavaSystem.CurrentTimeMillis());
		this.handshakeHash = new DeferredHash(context);
		this.connection_state = CS_START;
		this.selectedPSK13 = false;
		context.HandshakeBeginning(peer);
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		if (renegotiation != securityParameters.IsRenegotiating()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		securityParameters.extendedPadding = peer.ShouldUseExtendedPadding();
	}

	protected virtual void CleanupHandshake() {
		TlsContext context = Context;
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
			SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
			if (!context.IsHandshaking || null == securityParameters.LocalVerifyData || null == securityParameters.PeerVerifyData) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			this.recordStream.FinaliseHandshake();
			this.connection_state = CS_END;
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

	/*
	 * This method is called, when a change cipher spec message is received.
	 *
	 * @throws IOException If the message has an invalid content or the handshake is not in the correct
	 * state.
	 */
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

	/*
	 * Read data from the network. The method will return immediately, if there is still some data left in the
	 * buffer, or block until some application data has been read from the network.
	 *
	 * @param buf The buffer where the data will be copied to.
	 * @param off The position where the data will be placed in the buffer.
	 * @param len The maximum number of bytes to read.
	 * @return The number of bytes read.
	 * @throws IOException If something goes wrong during reading data.
	 */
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

	/*
	 * Write some application data. Fragmentation is handled internally. Usable in both blocking/non-blocking
	 * modes.<br>
	 * <br>
	 * In blocking mode, the output will be automatically sent via the underlying transport. In non-blocking
	 * mode, call {@link #readOutput(byte[], int, int)} to get the output bytes to send to the peer.<br>
	 * <br>
	 * This method must not be called until after the initial handshake is complete. Attempting to call it
	 * earlier will result in an {@link IllegalStateException}, unless the connection has already closed or
	 * failed, which results in an {@link IOException}.
	 *
	 * @param buf The buffer containing application data to send
	 * @param off The offset at which the application data begins
	 * @param len The number of bytes of application data
	 * @throws IllegalStateException If called before the initial handshake has completed, on an open connection.
	 * @throws IOException           If connection is already closed, or for encryption or transport errors.
	 */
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
					case ADS_MODE_0_N_FIRSTONLY:
						{
							this.appDataSplitEnabled = false;
							// NB: Fall through to next case label
						}
						goto case ADS_MODE_0_N;
					case ADS_MODE_0_N:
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
		if (appDataSplitMode < ADS_MODE_1_Nsub1 || appDataSplitMode > ADS_MODE_0_N_FIRSTONLY) {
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

	/*
	 * @return An OutputStream which can be used to send data. Only allowed in blocking mode.
	 */
	public virtual OutputStream GetOutputStream() {
		if (!m_blocking) {
			throw new System.InvalidOperationException("Cannot use OutputStream in non-blocking mode! Use offerOutput() instead.");
		}
		return this.tlsOutputStream;
	}

	/*
	 * @return An InputStream which can be used to read data. Only allowed in blocking mode.
	 */
	public virtual InputStream GetInputStream() {
		if (!m_blocking) {
			throw new System.InvalidOperationException("Cannot use InputStream in non-blocking mode! Use offerInput() instead.");
		}
		return this.tlsInputStream;
	}

	/*
	 * Should be called in non-blocking mode when the input data reaches EOF.
	 */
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
			case ADS_MODE_0_N_FIRSTONLY:
			case ADS_MODE_0_N:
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

	/*
	 * Equivalent to <code>offerInput(input, 0, input.length)</code>
	 * @see TlsProtocol#offerInput(byte[], int, int)
	 * @param input The input buffer to offer
	 * @throws IOException If an error occurs while decrypting or processing a record
	 */
	public virtual void OfferInput(byte[] input) {
		OfferInput(input, 0, input.Length);
	}

	/*
	 * Offer input from an arbitrary source. Only allowed in non-blocking mode.<br>
	 * <br>
	 * This method will decrypt and process all records that are fully available.
	 * If only part of a record is available, the buffer will be retained until the
	 * remainder of the record is offered.<br>
	 * <br>
	 * If any records containing application data were processed, the decrypted data
	 * can be obtained using {@link #readInput(byte[], int, int)}. If any records
	 * containing protocol data were processed, a response may have been generated.
	 * You should always check to see if there is any available output after calling
	 * this method by calling {@link #getAvailableOutputBytes()}.
	 * @param input The input buffer to offer
	 * @param inputOff The offset within the input buffer that input begins
	 * @param inputLen The number of bytes of input being offered
	 * @throws IOException If an error occurs while decrypting or processing a record
	 */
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

	/*
	 * Non-blocking mode only. Whether the dispatch of an inbound handshake message of the given type should
	 * be deferred. A deferred message is held, and no further input is accepted, until
	 * {@link #processDeferredHandshake()} dispatches it; that lets the handshake work for the message -
	 * typically the expensive part: certificate validation, signature generation or verification, key
	 * agreement, and the response flight - run on a thread of the caller's choosing (as for
	 * <code>SSLEngine.getDelegatedTask()</code>). The default is never to defer.
	 *
	 * @param handshakeType the {@link HandshakeType} of the message about to be dispatched.
	 * @return true to defer the message, false to dispatch it immediately.
	 */
	protected virtual bool ShouldDeferHandshakeMessage(short handshakeType) {
		return false;
	}

	/*
	 * Non-blocking mode only. Whether a deferred handshake step is pending; while one is, {@link #offerInput}
	 * refuses further input until {@link #processDeferredHandshake()} has been called.
	 */
	public virtual bool HasDeferredHandshake() {
		return !closed && IsDeferredHandshakePending();
	}

	protected virtual bool IsDeferredHandshakePending() {
		return null != deferredHandshakeMessage;
	}

	/*
	 * Non-blocking mode only. Perform the pending deferred handshake step (see
	 * {@link #shouldDeferHandshakeMessage(short)}), including any handshake messages that it generates, then
	 * continue processing any input already buffered. May be called from any thread, but never concurrently
	 * with any other method of this protocol.
	 *
	 * @throws IOException if the handshake fails (as for {@link #offerInput}, any alert has already been
	 *         queued for output).
	 * @throws IllegalStateException if in blocking mode, or no deferred handshake step is pending.
	 */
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

	/*
	 * Gets the amount of received application data. A call to {@link #readInput(byte[], int, int)}
	 * is guaranteed to be able to return at least this much data.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 * @return The number of bytes of available application data
	 */
	public virtual int GetAvailableInputBytes() {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use getAvailableInputBytes() in blocking mode! Use getInputStream().available() instead.");
		}
		return ApplicationDataAvailable;
	}

	/*
	 * Retrieves received application data. Use {@link #getAvailableInputBytes()} to check
	 * how much application data is currently available. This method functions similarly to
	 * {@link InputStream#read(byte[], int, int)}, except that it never blocks. If no data
	 * is available, nothing will be copied and zero will be returned.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 * @param buffer The buffer to hold the application data
	 * @param offset The start offset in the buffer at which the data is written
	 * @param length The maximum number of bytes to read
	 * @return The total number of bytes copied to the buffer. May be less than the
	 *          length specified if the length was greater than the amount of available data.
	 */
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

	/*
	 * Retrieves received application data into a {@link ByteBuffer}. Use {@link #getAvailableInputBytes()} to
	 * check how much application data is currently available. This method functions similarly to
	 * {@link InputStream#read(byte[], int, int)}, except that it never blocks. If no data is available,
	 * nothing will be copied and zero will be returned.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 *
	 * @param buffer The {@link ByteBuffer} to hold the application data
	 * @param length The maximum number of bytes to read
	 * @return The total number of bytes copied to the buffer. May be less than the length specified if the
	 *         length was greater than the amount of available data.
	 */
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

	/*
	 * Gets the amount of encrypted data available to be sent. A call to
	 * {@link #readOutput(byte[], int, int)} is guaranteed to be able to return at
	 * least this much data.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 * @return The number of bytes of available encrypted data
	 */
	public virtual int GetAvailableOutputBytes() {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use getAvailableOutputBytes() in blocking mode! Use getOutputStream() instead.");
		}
		return m_outputBuffer.Buffer.Available;
	}

	/*
	 * Retrieves encrypted data to be sent. Use {@link #getAvailableOutputBytes()} to check
	 * how much encrypted data is currently available. This method functions similarly to
	 * {@link InputStream#read(byte[], int, int)}, except that it never blocks. If no data
	 * is available, nothing will be copied and zero will be returned.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 * @param buffer The buffer to hold the encrypted data
	 * @param offset The start offset in the buffer at which the data is written
	 * @param length The maximum number of bytes to read
	 * @return The total number of bytes copied to the buffer. May be less than the
	 *          length specified if the length was greater than the amount of available data.
	 */
	public virtual int ReadOutput(byte[] buffer, int offset, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readOutput() in blocking mode! Use getOutputStream() instead.");
		}
		int bytesToRead = JavaMath.Min(GetAvailableOutputBytes(), length);
		m_outputBuffer.Buffer.RemoveData(buffer, offset, bytesToRead, 0);
		return bytesToRead;
	}

	/*
	 * Retrieves encrypted data to be sent. Use {@link #getAvailableOutputBytes()} to check
	 * how much encrypted data is currently available. This method functions similarly to
	 * {@link InputStream#read(byte[], int, int)}, except that it never blocks. If no data
	 * is available, nothing will be copied and zero will be returned.<br>
	 * <br>
	 * Only allowed in non-blocking mode.
	 * @param buffer The {@link ByteBuffer} to hold the encrypted data
	 * @param length The maximum number of bytes to read
	 * @return The total number of bytes copied to the buffer. May be less than the
	 *          length specified if the length was greater than the amount of available data.
	 */
	public virtual int ReadOutput(ByteBuffer buffer, int length) {
		if (m_blocking) {
			throw new System.InvalidOperationException("Cannot use readOutput() in blocking mode! Use getOutputStream() instead.");
		}
		int bytesToRead = JavaMath.Min(GetAvailableOutputBytes(), length);
		m_outputBuffer.Buffer.RemoveData(buffer, bytesToRead, 0);
		return bytesToRead;
	}

	protected virtual bool EstablishSession(TlsSession sessionToResume) {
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
		TlsCrypto crypto = Context.Crypto;
		TlsSecret sessionMasterSecret = TlsUtilities.GetSessionMasterSecret(crypto, sessionParameters.MasterSecret);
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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
		TlsContext context = Context;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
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

	/*
	 * Closes this connection.
	 *
	 * @throws IOException If something goes wrong during closing.
	 */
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

	/*
	 * @deprecated Will be removed.
	 */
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

	/*
	 * Make sure the InputStream 'buf' now empty. Fail otherwise.
	 *
	 * @param buf The InputStream to check.
	 * @throws IOException If 'buf' is not empty.
	 */
	protected internal static void AssertEmpty(ByteArrayInputStream buf) {
		if (buf.Available() > 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
	}

	protected internal static byte[] CreateRandomBlock(bool useGMTUnixTime, TlsContext context) {
		byte[] result = context.NonceGenerator.GenerateNonce(32);
		if (useGMTUnixTime) {
			TlsUtilities.WriteGmtUnixTime(result, 0);
		}
		return result;
	}

	protected internal static byte[] CreateRenegotiationInfo(byte[] renegotiated_connection) {
		return TlsUtilities.EncodeOpaque8(renegotiated_connection);
	}

	protected internal static void EstablishMasterSecret(TlsContext context, TlsKeyExchange keyExchange) {
		TlsSecret preMasterSecret = keyExchange.GeneratePreMasterSecret();
		if (preMasterSecret == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		try {
			context.GetSecurityParametersHandshake().masterSecret = TlsUtilities.CalculateMasterSecret(context, preMasterSecret);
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
