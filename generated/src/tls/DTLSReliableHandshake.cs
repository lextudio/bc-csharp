namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;

public partial class DtlsReliableHandshake {
	internal const int MessageHeaderLength = 12;

	// RFC 8446 4: msg_type (uint8) and length (uint24), which is what a DTLS 1.3 transcript hashes
	internal const int TLS_MESSAGE_HEADER_LENGTH = 4;

	private const int MAX_RECEIVE_AHEAD = 16;

	/// <summary>RFC 9147 5.8.2: the retransmit timer doubles "up to no less than 60 seconds".</summary>
	internal const int MAX_RESEND_MILLIS = 60000;

	internal static ByteArrayInputStream ReceiveClientHelloMessage(byte[] msg, int msgOff, int msgLen) {
		// TODO Support the possibility of a fragmented ClientHello datagram
		if (msgLen < MessageHeaderLength) {
			return null;
		}
		short msgType = TlsUtilities.ReadUint8(msg, msgOff);
		if (HandshakeType.client_hello != msgType) {
			return null;
		}
		int length = TlsUtilities.ReadUint24(msg, msgOff + 1);
		if (msgLen != MessageHeaderLength + length) {
			return null;
		}
		// TODO Consider stricter HelloVerifyRequest-related checks
		//        int messageSeq = TlsUtils.readUint16(msg, msgOff + 4);
		//        if (messageSeq > 1)
		//        {
		//            return null;
		//        }
		int fragmentOffset = TlsUtilities.ReadUint24(msg, msgOff + 6);
		if (0 != fragmentOffset) {
			return null;
		}
		int fragmentLength = TlsUtilities.ReadUint24(msg, msgOff + 9);
		if (length != fragmentLength) {
			return null;
		}
		return new ByteArrayInputStream(msg, msgOff + MessageHeaderLength, length);
	}

	internal static void SendHelloVerifyRequest(IDatagramSender sender, long recordSeq, byte[] cookie) {
		TlsUtilities.CheckUint8(cookie.Length);
		int length = 3 + cookie.Length;
		byte[] message = new byte[MessageHeaderLength + length];
		TlsUtilities.WriteUint8(HandshakeType.hello_verify_request, message, 0);
		TlsUtilities.WriteUint24(length, message, 1);
		//        TlsUtils.writeUint16(0, message, 4);
		//        TlsUtils.writeUint24(0, message, 6);
		TlsUtilities.WriteUint24(length, message, 9);
		// HelloVerifyRequest fields
		TlsUtilities.WriteVersion(ProtocolVersion.DTLSv10, message, MessageHeaderLength + 0);
		TlsUtilities.WriteOpaque8(cookie, message, MessageHeaderLength + 2);
		DtlsRecordLayer.SendHelloVerifyRequestRecord(sender, recordSeq, message);
	}

	/*
	 * No 'final' modifiers so that it works in earlier JDKs
	 */
	private ITlsContext context;

	private DtlsRecordLayer m_recordLayer;

	private Timeout m_handshakeTimeout;

	private ITlsHandshakeHash m_handshakeHash;

	/*
	 * RFC 9147 5.2. "In DTLS 1.3, the message transcript is computed over the original TLS 1.3-style
	 * Handshake messages without the message_seq, fragment_offset, and fragment_length values." DTLS 1.2
	 * hashes the full 12-byte DTLS header instead.
	 *
	 * The negotiated version is not known when the ClientHello is hashed, nor (for a client) when the
	 * ServerHello is, so messages are held here until it is and only then encoded. Choosing the encoding
	 * per message as it arrives would hash the ClientHello in one form and everything after it in the
	 * other; both peers would do that identically, so no handshake between two of these would ever fail
	 * and the transcript would still be wrong on the wire.
	 */
	private Vector<object> undecidedTranscript = new Vector<object>();

	private bool transcriptDecided = false;

	private bool transcriptDTLS13 = false;

	private Hashtable<object, object> m_currentInboundFlight = new Hashtable<object, object>();

	private Hashtable<object, object> m_previousInboundFlight = null;

	private Vector<object> m_outboundFlight = new Vector<object>();

	private Dtls13FlightTracker flightTracker = new Dtls13FlightTracker();

	private bool flightOpen = false;

	private int m_initialResendMillis;

	private int m_resendMillis = -1;

	private Timeout m_resendTimeout = null;

	private int m_next_send_seq = 0;

	private int m_next_receive_seq = 0;

	/*
	 * RFC 9147 7.1. The record numbers of the handshake records of the current inbound flight that were
	 * processed or buffered, and the two triggers for acknowledging them.
	 */
	private Vector<object> ackRecordNumbers = new Vector<object>();

	private Timeout ackTimeout = null;

	private bool ackRequested = false;

	private int m_maxHandshakeMessageSize;

	internal DtlsReliableHandshake(ITlsContext context, DtlsRecordLayer transport, int timeoutMillis, int initialResendMillis, DtlsRequest request, int maxHandshakeMessageSize) {
		long currentTimeMillis = JavaSystem.CurrentTimeMillis();
		this.context = context;
		this.m_recordLayer = transport;
		this.m_handshakeHash = new DeferredHash(context);
		this.m_handshakeTimeout = Timeout.ForWaitMillis(timeoutMillis, currentTimeMillis);
		this.m_initialResendMillis = initialResendMillis;
		this.m_maxHandshakeMessageSize = maxHandshakeMessageSize;
		if (null != request) {
			m_resendMillis = initialResendMillis;
			m_resendTimeout = new Timeout(m_resendMillis, currentTimeMillis);
			long recordSeq = request.GetRecordSeq();
			int messageSeq = request.GetMessageSeq();
			byte[] message = request.GetMessage();
			m_recordLayer.ResetAfterHelloVerifyRequestServer(recordSeq);
			// Simulate a previous flight consisting of the request ClientHello
			DtlsReassembler reassembler = new DtlsReassembler(HandshakeType.client_hello, message.Length - MessageHeaderLength);
			m_currentInboundFlight.Put(Integers.ValueOf(messageSeq), reassembler);
			// We sent HelloVerifyRequest with (message) sequence number 0
			m_next_send_seq = 1;
			m_next_receive_seq = messageSeq + 1;
			/*
			 * NOTE: Deferred like any other message, since the negotiated version is not known yet. The
			 * DTLS 1.2 encoding of this reproduces 'message' exactly: DTLSVerifier only accepts an
			 * unfragmented ClientHello, so its fragment_offset is 0 and its fragment_length is its length.
			 */
			byte[] clientHelloBody = TlsUtilities.CopyOfRangeExact(message, MessageHeaderLength, message.Length);
			undecidedTranscript.AddElement(new DtlsReliableHandshake.Message(messageSeq, HandshakeType.client_hello, clientHelloBody));
		}
		m_recordLayer.SetAckListener(new IDtlsAckListener_4(this));
	}

	internal virtual void ResetAfterHelloVerifyRequestClient() {
		m_currentInboundFlight = new Hashtable<object, object>();
		m_previousInboundFlight = null;
		m_outboundFlight = new Vector<object>();
		flightTracker.Reset();
		m_resendMillis = -1;
		m_resendTimeout = null;
		// We're waiting for ServerHello, always with (message) sequence number 1
		m_next_receive_seq = 1;
		undecidedTranscript.RemoveAllElements();
		transcriptDecided = false;
		transcriptDTLS13 = false;
		m_handshakeHash.Reset();
	}

	internal virtual ITlsHandshakeHash HandshakeHash {
		get {
			// NOTE: Nothing may read the transcript while any message is still held undecided
			CheckTranscriptDecided();
			/*
			 * A transcript that is still undecided has written nothing to the digest yet, so handing the hash
			 * out here would silently yield a transcript missing every buffered message. That must never
			 * happen: fail loudly instead of computing a verify_data or a signature over the wrong bytes.
			 */
			if (!transcriptDecided && !undecidedTranscript.IsEmpty()) {
				throw new System.InvalidOperationException("DTLS handshake transcript requested before the negotiated " + "version was known, with " + undecidedTranscript.Size() + " message(s) still buffered");
			}
			return m_handshakeHash;
		}
	}

	internal virtual void PrepareToFinish() {
		CheckTranscriptDecided();
		m_handshakeHash.StopTracking();
	}

	internal virtual void SendMessage(short msg_type, byte[] body) {
		TlsUtilities.CheckUint24(body.Length);
		/*
		 * draft-ietf-tls-rfc9147bis: message_seq is a uint16 and "MUST NOT wrap"; writeUint16 would
		 * silently truncate and reuse the sequence number of an earlier message.
		 */
		if (m_next_send_seq > 0xFFFF) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (null != m_resendTimeout) {
			CheckInboundFlight();
			m_resendMillis = -1;
			m_resendTimeout = null;
			m_outboundFlight.RemoveAllElements();
			flightTracker.Reset();
		}
		BeginOutboundFlight();
		DtlsReliableHandshake.Message message = new DtlsReliableHandshake.Message(m_next_send_seq++, msg_type, body);
		m_outboundFlight.AddElement(message);
		WriteMessage(message);
		UpdateHandshakeMessagesDigest(message);
	}

	internal virtual DtlsReliableHandshake.Message ReceiveMessage() {
		DtlsReliableHandshake.Message message = ImplReceiveMessage();
		UpdateHandshakeMessagesDigest(message);
		return message;
	}

	internal virtual byte[] ReceiveMessageBody(short msg_type) {
		DtlsReliableHandshake.Message message = ImplReceiveMessage();
		if (message.Type != msg_type) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		UpdateHandshakeMessagesDigest(message);
		return message.Body;
	}

	/// <summary>
	/// Receive the next message without digesting it, leaving that to a later call to
	/// <c>updateHandshakeMessagesDigest(Message)</c>. For a message whose type is not known in advance but
	/// which may need something else hashed ahead of it: RFC 8446 4.4.1's synthetic "message_hash" message
	/// replaces the first ClientHello in the transcript before a HelloRetryRequest is hashed after it, and a
	/// HelloRetryRequest is only recognisable once its body has been read.
	/// </summary>
	internal virtual DtlsReliableHandshake.Message ReceiveMessageDelayedDigest() {
		return ImplReceiveMessage();
	}

	internal virtual DtlsReliableHandshake.Message ReceiveMessageDelayedDigest(short msg_type) {
		DtlsReliableHandshake.Message message = ImplReceiveMessage();
		if (message.Type != msg_type) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		return message;
	}

	internal virtual void UpdateHandshakeMessagesDigest(DtlsReliableHandshake.Message message) {
		switch (message.Type) {
		case HandshakeType.hello_request:
		case HandshakeType.hello_verify_request:
		case HandshakeType.key_update:
			return;
		// TODO[dtls13] Not included in the transcript for (D)TLS 1.3+
		case HandshakeType.new_session_ticket:
		default:
			break;
		}
		if (!transcriptDecided) {
			undecidedTranscript.AddElement(message);
			// NOTE: Flushes this message too, once the negotiated version is known
			CheckTranscriptDecided();
			return;
		}
		WriteTranscriptMessage(message);
	}

	/// <summary>
	/// Encode the pending messages as soon as the negotiated version says which header form the transcript
	/// uses. Until then nothing has been written to the digest, and a caller that reads the transcript before
	/// that point would see an empty one; every caller goes through <c>getHandshakeHash()</c>, which calls
	/// this first, and on both sides the version is known before the transcript is ever read.
	/// </summary>
	private void CheckTranscriptDecided() {
		if (transcriptDecided) {
			return;
		}
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		if (null == securityParameters) {
			return;
		}
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (null == negotiatedVersion) {
			return;
		}
		this.transcriptDTLS13 = TlsUtilities.IsTlsV13(negotiatedVersion);
		this.transcriptDecided = true;
		int count = undecidedTranscript.Size();
		for (int i = 0; i < count; ++i) {
			WriteTranscriptMessage((DtlsReliableHandshake.Message)undecidedTranscript.ElementAt(i));
		}
		undecidedTranscript.RemoveAllElements();
	}

	private void WriteTranscriptMessage(DtlsReliableHandshake.Message message) {
		short msg_type = message.Type;
		byte[] body = message.Body;
		byte[] buf;
		if (transcriptDTLS13) {
			/*
			 * RFC 9147 5.2. The TLS 1.3-style header only: msg_type and the body length.
			 */
			buf = new byte[TLS_MESSAGE_HEADER_LENGTH];
			TlsUtilities.WriteUint8(msg_type, buf, 0);
			TlsUtilities.WriteUint24(body.Length, buf, 1);
		}
		else {
			buf = new byte[MessageHeaderLength];
			TlsUtilities.WriteUint8(msg_type, buf, 0);
			TlsUtilities.WriteUint24(body.Length, buf, 1);
			TlsUtilities.WriteUint16(message.Seq, buf, 4);
			TlsUtilities.WriteUint24(0, buf, 6);
			TlsUtilities.WriteUint24(body.Length, buf, 9);
		}
		m_handshakeHash.Update(buf, 0, buf.Length);
		m_handshakeHash.Update(body, 0, body.Length);
	}

	internal sealed class DtlsHandshakeRetransmit_1 : DtlsHandshakeRetransmit {
		internal DtlsHandshakeRetransmit_1(DtlsReliableHandshake outer_, Hashtable<object, object> val_finalFlight, int val_finalFlightEpoch, Vector<object> val_finalFlightAck) {
			this.outer_ = outer_;
			this.val_finalFlight = val_finalFlight;
			this.val_finalFlightEpoch = val_finalFlightEpoch;
			this.val_finalFlightAck = val_finalFlightAck;
		}

		public void ReceivedHandshakeRecord(int epoch, byte[] buf, int off, int len) {
			if (DtlsReliableHandshake.MatchesFlight(val_finalFlight, val_finalFlightEpoch, epoch, buf, off, len)) {
				outer_.SendAck(val_finalFlightAck);
			}
		}

		internal readonly Hashtable<object, object> val_finalFlight;

		internal readonly int val_finalFlightEpoch;

		internal readonly Vector<object> val_finalFlightAck;

		internal readonly DtlsReliableHandshake outer_;
	}

	internal sealed class DtlsHandshakeRetransmit_2 : DtlsHandshakeRetransmit {
		internal DtlsHandshakeRetransmit_2(DtlsReliableHandshake outer_, Dtls13FinalFlight val_finalFlight) {
			this.outer_ = outer_;
			this.val_finalFlight = val_finalFlight;
		}

		public void ReceivedHandshakeRecord(int epoch, byte[] buf, int off, int len) {
			val_finalFlight.ReceivedHandshakeRecord(epoch, buf, off, len);
		}

		internal readonly Dtls13FinalFlight val_finalFlight;

		internal readonly DtlsReliableHandshake outer_;
	}

	internal sealed class DtlsHandshakeRetransmit_3 : DtlsHandshakeRetransmit {
		internal DtlsHandshakeRetransmit_3(DtlsReliableHandshake outer_) {
			this.outer_ = outer_;
		}

		public void ReceivedHandshakeRecord(int epoch, byte[] buf, int off, int len) {
			outer_.ProcessRecord(0, epoch, buf, off, len);
		}

		internal readonly DtlsReliableHandshake outer_;
	}

	internal virtual void Finish() {
		EndOutboundFlight();
		DtlsHandshakeRetransmit retransmit = null;
		if (m_recordLayer.IsDTLS13()) {
			/*
			 * RFC 9147 5.8.4 and 7. Post-handshake ACKs belong to the post-handshake state machines, not to
			 * this flight tracker, so the listener is handed over rather than dropped. The message_seq
			 * counters go with it: post-handshake messages continue the same sequence space in both
			 * directions, and restarting either at zero would be wrong on the wire while still interoperating
			 * perfectly with another peer built from this code.
			 */
			m_recordLayer.InitPostHandshake(m_next_send_seq, m_next_receive_seq, m_maxHandshakeMessageSize);
			if (null != m_resendTimeout) {
				// The peer sent the final flight (the server's position)
				CheckInboundFlight();
				if (!ackRecordNumbers.IsEmpty()) {
					/*
					 * RFC 9147 7.1. We have just received the peer's final flight. No flight of ours follows
					 * it, so nothing acknowledges it implicitly and it must be acknowledged explicitly.
					 */
					Vector<object> finalFlightAck = ackRecordNumbers;
					Hashtable<object, object> finalFlight = SummarizeFlight(m_currentInboundFlight);
					/*
					 * RFC 9147 5.8.1. The epoch that flight was protected under, taken from the record layer
					 * - which is about to retain exactly that epoch for reading - rather than assumed to be
					 * the handshake epoch's current number.
					 */
					int finalFlightEpoch = m_recordLayer.GetRetiredEpoch();
					SendPendingAck();
					/*
					 * RFC 9147 5.8.1. If that ACK is lost the peer retransmits its final flight, and the
					 * answer is another ACK of the same records - not a retransmitted flight, since no flight
					 * of ours follows. The record layer retains the handshake epoch so the retransmission can
					 * still be read, and the ACK goes out at the current (application) write epoch, which the
					 * peer has by now installed for reading.
					 *
					 * Only a record that plausibly carries that flight is answered. Anything else arriving
					 * with a handshake content type - at worst an unauthenticated record, since the record
					 * layer also retains epoch 0 on the side that needs to read it - would otherwise draw an
					 * ACK out of us.
					 */
					retransmit = new DtlsHandshakeRetransmit_1(this, finalFlight, finalFlightEpoch, finalFlightAck);
				}
			}
			else {
				/*
				 * RFC 9147 5.8.1. We sent the final flight (the client's position), and nothing answers it but
				 * an ACK (RFC 9147 5.7 and 7.1), so this side stays in WAITING with its retransmit timer
				 * running until that ACK arrives. The flight, its tracker and a summary of the peer's flight
				 * go to a DTLS13FinalFlight, which the post-handshake owner drives from the record layer's
				 * receive loop; the hook below is that state machine's third exit, the peer's flight read
				 * again at the handshake epoch.
				 *
				 * The DTLS 1.2 rule - resend only once the peer's whole flight has been re-received - cannot
				 * serve here: once the peer has been acknowledged for part of its flight it retransmits only
				 * the rest (RFC 9147 7.2), and the whole flight would never be seen again.
				 *
				 * The summary is taken before prepareInboundFlight resets the reassemblers, which is where
				 * the bodies it needs would otherwise go. The timer starts from the configured value: nothing
				 * was measured during the handshake that RFC 9147 5.8.2 would have it adjusted to.
				 */
				Dtls13FinalFlight finalFlight = new Dtls13FinalFlight(m_recordLayer, m_outboundFlight, flightTracker, SummarizeFlight(m_currentInboundFlight), m_recordLayer.GetRetiredEpoch(), m_initialResendMillis);
				PrepareInboundFlight(null);
				retransmit = new DtlsHandshakeRetransmit_2(this, finalFlight);
				// The ACK that ends it arrives at the post-handshake owner, which also runs its timer
				m_recordLayer.GetPostHandshake().SetFinalFlight(finalFlight);
			}
		}
		else {
			if (null != m_resendTimeout) {
				CheckInboundFlight();
			}
			else {
				PrepareInboundFlight(null);
				if (m_previousInboundFlight != null) {
					/*
					 * RFC 6347 4.2.4. In addition, for at least twice the default MSL defined for [TCP],
					 * when in the FINISHED state, the node that transmits the last flight (the server in an
					 * ordinary handshake or the client in a resumed handshake) MUST respond to a retransmit
					 * of the peer's last flight with a retransmit of the last flight.
					 */
					retransmit = new DtlsHandshakeRetransmit_3(this);
				}
			}
			/*
			 * The listener was installed in the constructor, before the version was known, because a DTLS
			 * 1.3 ACK can arrive before the ServerHello decides it (RFC 9147 7.1, a partial ClientHello).
			 * DTLS 1.2 has no ACK, so it was never called and is dropped here rather than keep this object
			 * reachable from the record layer for the life of the connection.
			 */
			m_recordLayer.SetAckListener(null);
		}
		m_recordLayer.HandshakeSuccessful(retransmit);
	}

	internal static int BackOff(int timeoutMillis) {
		/*
		 * TODO[DTLS] implementations SHOULD back off handshake packet size during the
		 * retransmit backoff.
		 */
		return JavaMath.Min(timeoutMillis * 2, MAX_RESEND_MILLIS);
	}

	/// <summary>
	/// The message_seq, msg_type and length of each complete message of a flight, which is all that is needed
	/// to recognise a retransmission of it. The reassemblers themselves are deliberately not retained: their
	/// bodies are the largest thing the handshake holds, and this summary outlives the handshake.
	/// </summary>
	internal static Hashtable<object, object> SummarizeFlight(Hashtable<object, object> inboundFlight) {
		Hashtable<object, object> summary = new Hashtable<object, object>();
		Enumeration<object> e = inboundFlight.Keys();
		while (e.HasMoreElements()) {
			int? key = (int?)e.NextElement();
			DtlsReassembler reassembler = (DtlsReassembler)inboundFlight.Get(key);
			byte[] body = reassembler.GetBodyIfComplete();
			if (null != body) {
				summary.Put(key, new int[] { reassembler.MsgType, body.Length });
			}
		}
		return summary;
	}

	/// <summary>
	/// RFC 9147 5.8.1. Whether a handshake record that arrived after the handshake completed plausibly carries
	/// a retransmission of the flight summarized by <c>summarizeFlight(Hashtable)</c>, which is the only
	/// thing a retransmitted ACK answers.
	/// </summary>
	/// <remarks>
	/// The framing checks are those <c>processRecord(int, int, byte[], int, int)</c> makes, which is the
	/// model for how much gating is enough: the epoch must be the one that flight was protected under, and
	/// every fragment in the record must belong to a message that flight was made of. Without this, any record
	/// whose decoded content type is handshake would draw an ACK, including an unauthenticated one on the side
	/// that retains epoch 0 for reading.
	/// </remarks>
	internal static bool MatchesFlight(Hashtable<object, object> flight, int flightEpoch, int epoch, byte[] buf, int off, int len) {
		/*
		 * RFC 9147 6.1. The flight this answers is the peer's final flight, and 'flightEpoch' is the epoch it
		 * was protected under - the handshake epoch, which the record layer has retained for reading. A
		 * record at any other epoch carries none of it, the unauthenticated epoch 0 included; a flightEpoch
		 * of -1 means no epoch was retired, so there is nothing to recognise.
		 */
		if (flightEpoch < 0 || flightEpoch != epoch || len < MessageHeaderLength) {
			return false;
		}
		while (len >= MessageHeaderLength) {
			short msg_type = TlsUtilities.ReadUint8(buf, off + 0);
			int length = TlsUtilities.ReadUint24(buf, off + 1);
			int message_seq = TlsUtilities.ReadUint16(buf, off + 4);
			int fragment_offset = TlsUtilities.ReadUint24(buf, off + 6);
			int fragment_length = TlsUtilities.ReadUint24(buf, off + 9);
			int message_length = MessageHeaderLength + fragment_length;
			if (len < message_length || fragment_offset + fragment_length > length) {
				// NOTE: Truncated or malformed - not something the peer sent us before
				return false;
			}
			int[] expected = (int[])flight.Get(Integers.ValueOf(message_seq));
			if (null == expected || expected[0] != msg_type || expected[1] != length) {
				return false;
			}
			off += message_length;
			len -= message_length;
		}
		return true;
	}

	/// <summary>Check that there are no "extra" messages left in the current inbound flight</summary>
	private void CheckInboundFlight() {
		Enumeration<object> e = m_currentInboundFlight.Keys();
		while (e.HasMoreElements()) {
			int? key = (int?)e.NextElement();
			if (key.IntValue() >= m_next_receive_seq) {
				// TODO Should this be considered an error?
			}
		}
	}

	private DtlsReliableHandshake.Message GetPendingMessage() {
		DtlsReassembler next = (DtlsReassembler)m_currentInboundFlight.Get(Integers.ValueOf(m_next_receive_seq));
		if (next != null) {
			byte[] body = next.GetBodyIfComplete();
			if (body != null) {
				m_previousInboundFlight = null;
				return new DtlsReliableHandshake.Message(m_next_receive_seq++, next.MsgType, body);
			}
		}
		return null;
	}

	private DtlsReliableHandshake.Message ImplReceiveMessage() {
		EndOutboundFlight();
		long currentTimeMillis = JavaSystem.CurrentTimeMillis();
		if (null == m_resendTimeout) {
			m_resendMillis = m_initialResendMillis;
			m_resendTimeout = new Timeout(m_resendMillis, currentTimeMillis);
			PrepareInboundFlight(new Hashtable<object, object>());
		}
		byte[] buf = null;
		for (; ; ) {
			if (m_recordLayer.IsClosed) {
				throw new TlsFatalAlert(AlertDescription.user_canceled);
			}
			if (m_recordLayer.IsDTLS13() && (ackRequested || Timeout.HasExpired(ackTimeout, currentTimeMillis))) {
				SendPendingAck();
			}
			DtlsReliableHandshake.Message pending = GetPendingMessage();
			if (pending != null) {
				return pending;
			}
			if (Timeout.HasExpired(m_handshakeTimeout, currentTimeMillis)) {
				throw new TlsTimeoutException("Handshake timed out");
			}
			int waitMillis = Timeout.GetWaitMillis(m_handshakeTimeout, currentTimeMillis);
			waitMillis = Timeout.ConstrainWaitMillis(waitMillis, m_resendTimeout, currentTimeMillis);
			waitMillis = Timeout.ConstrainWaitMillis(waitMillis, ackTimeout, currentTimeMillis);
			// NOTE: Ensure a finite wait, of at least 1ms
			if (waitMillis < 1) {
				waitMillis = 1;
			}
			int receiveLimit = m_recordLayer.ReceiveLimit;
			if (buf == null || buf.Length < receiveLimit) {
				buf = new byte[receiveLimit];
			}
			int received = m_recordLayer.Receive(buf, 0, receiveLimit, waitMillis);
			// Taken after the wait, so the ACK timer below is armed from the record's arrival
			currentTimeMillis = JavaSystem.CurrentTimeMillis();
			if (received < 0) {
				ResendOutboundFlight();
			}
			else {
				bool accepted = ProcessRecord(MAX_RECEIVE_AHEAD, m_recordLayer.LastReceivedEpoch, buf, 0, received);
				if (accepted && m_recordLayer.IsDTLS13()) {
					/*
					 * RFC 9147 7.1. Only a record that was processed or buffered may be acknowledged.
					 */
					DtlsRecordNumber recordNumber = m_recordLayer.GetLastReceivedRecordNumber();
					if (null != recordNumber && ackRecordNumbers.Size() < MaxAckRecordNumbers()) {
						ackRecordNumbers.AddElement(recordNumber);
					}
					if (null == ackTimeout) {
						/*
						 * RFC 9147 7.1. Part of a flight has arrived: ACK it if the rest does not follow
						 * within a quarter of the current retransmit timer.
						 */
						ackTimeout = new Timeout(JavaMath.Max(1, m_resendMillis / 4), currentTimeMillis);
					}
				}
			}
		}
	}

	private void PrepareInboundFlight(Hashtable<object, object> nextFlight) {
		/*
		 * RFC 9147 7.1. During the handshake an ACK covers only the flight being received, so the
		 * accumulated record numbers and both triggers are dropped at every flight boundary.
		 */
		ackRecordNumbers = new Vector<object>();
		ackTimeout = null;
		ackRequested = false;
		ResetAll(m_currentInboundFlight);
		m_previousInboundFlight = m_currentInboundFlight;
		m_currentInboundFlight = nextFlight;
	}

	/// <returns>
	/// true only if the record carried at least one handshake fragment and every fragment it carried
	///         was processed or buffered, which is the RFC 9147 7.1 condition for including the record's
	///         number in an ACK. A record too short to hold a fragment header carried nothing and is not
	///         acknowledged (the record layer has already dropped an empty one), and a record with a fragment
	///         cut short, or with trailing bytes too few to be a fragment header, is malformed (RFC 9147 4.5.2)
	///         and is not acknowledged either, though what it did carry intact stays. A fragment discarded because
	///         a previous copy had been received still counts as processed, and RFC 9147 7.1 says so
	///         explicitly; a fragment that was rejected does not, and acknowledging its record would tell the
	///         peer not to retransmit something we dropped. Nor does a fragment of the previous flight: ACKs
	///         cover only the current flight (RFC 9147 7), and a retransmitted previous flight is answered by
	///         retransmitting our own.
	/// </returns>
	private bool ProcessRecord(int windowSize, int epoch, byte[] buf, int off, int len) {
		bool accepted = false;
		bool dropped = false;
		bool checkPreviousFlight = false;
		while (len > 0) {
			if (len < MessageHeaderLength) {
				/*
				 * NOTE: Truncated fragment header - ignore it, as a truncated fragment is ignored below
				 *
				 * TODO[dtls13] Review, outside this series, whether a malformed handshake record should
				 * instead be discarded whole, below the handshake state machine, as RFC 9147 4.5.2 describes.
				 */
				dropped = true;
				break;
			}
			int fragment_length = TlsUtilities.ReadUint24(buf, off + 9);
			int message_length = fragment_length + MessageHeaderLength;
			if (len < message_length) {
				// NOTE: Truncated message - ignore it
				dropped = true;
				break;
			}
			int length = TlsUtilities.ReadUint24(buf, off + 1);
			int fragment_offset = TlsUtilities.ReadUint24(buf, off + 6);
			if (fragment_offset + fragment_length > length) {
				// NOTE: Malformed fragment - ignore it and the rest of the record
				dropped = true;
				break;
			}
			if (length > m_maxHandshakeMessageSize) {
				// NOTE: Declared message length exceeds the configured maximum - ignore it (and
				// the rest of the record) rather than committing a reassembly buffer of that size.
				// The reassembler is sized from this attacker-controlled length before any
				// signature/Finished verification, so an unbounded value is a memory-exhaustion DoS.
				dropped = true;
				break;
			}
			/*
			 * NOTE: This very simple epoch check will only work until we want to support
			 * renegotiation (and we're not likely to do that anyway).
			 */
			short msg_type = TlsUtilities.ReadUint8(buf, off + 0);
			int expectedEpoch;
			if (m_recordLayer.IsDTLS13()) {
				/*
				 * RFC 9147 6.1. Epoch 0 carries the unencrypted ClientHello, ServerHello and
				 * HelloRetryRequest; every other message of the main handshake is protected under the
				 * handshake traffic keys at epoch 2. Post-handshake messages arrive at epoch 3 and above
				 * and are not part of this flight.
				 */
				expectedEpoch = (HandshakeType.client_hello == msg_type || HandshakeType.server_hello == msg_type) ? 0 : 2;
			}
			else {
				expectedEpoch = msg_type == HandshakeType.finished ? 1 : 0;
			}
			if (epoch != expectedEpoch) {
				dropped = true;
				break;
			}
			if (m_recordLayer.IsDTLS13() && HandshakeType.key_update == msg_type) {
				/*
				 * RFC 9846 4.7.3. "Implementations that receive a KeyUpdate message prior to receiving a
				 * Finished message MUST terminate the connection with an "unexpected_message" alert." Dropping
				 * it quietly as a message at the wrong epoch would not be the same thing: a KeyUpdate before
				 * the keys it updates exist is an error, and a peer that sent one must be told so rather than
				 * left retransmitting it.
				 *
				 * This check must stay after the epoch check, so that it only ever sees a record that was
				 * decrypted under the handshake keys (epoch 2) and so certainly came from the peer. A record at
				 * epoch 0 is unencrypted plaintext that anyone on the path could have sent, and the client
				 * keeps reading epoch 0 after the handshake (RFC 9147 5.8.1), so a KeyUpdate arriving there
				 * is just an invalid record, to be discarded silently (RFC 9147 4.5.2), not a peer error.
				 */
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			int message_seq = TlsUtilities.ReadUint16(buf, off + 4);
			if (message_seq >= (m_next_receive_seq + windowSize)) {
				// NOTE: Too far ahead - ignore
				dropped = true;
			}
			else if (message_seq >= m_next_receive_seq) {
				DtlsReassembler reassembler = (DtlsReassembler)m_currentInboundFlight.Get(Integers.ValueOf(message_seq));
				if (reassembler == null) {
					reassembler = new DtlsReassembler(msg_type, length);
					m_currentInboundFlight.Put(Integers.ValueOf(message_seq), reassembler);
				}
				int nextExpectedOffset = reassembler.GetNextExpectedOffset();
				if (nextExpectedOffset >= 0 && fragment_offset != nextExpectedOffset) {
					/*
					 * RFC 9147 7.1. This is not the next piece of the message, whether because an earlier
					 * fragment was lost or because this one is a fresh message beginning past its own start;
					 * either way something was lost, so ACK what we have.
					 *
					 * A negative next expected offset means the message is already complete, so the fragment
					 * is a duplicate rather than evidence of loss. It is still accumulated below (RFC 9147
					 * 7.1 acknowledges records whose messages were discarded as duplicates), but forcing an
					 * ACK for it would let a peer replaying one fragment draw one ACK per copy; the quarter
					 * timer batches it instead.
					 */
					ackRequested = true;
				}
				if (message_seq != m_next_receive_seq) {
					// RFC 9147 7.1. A message ahead of the next expected one is a sign of loss; ACK what we have.
					ackRequested = true;
				}
				if (reassembler.ContributeFragment(msg_type, length, buf, off + MessageHeaderLength, fragment_offset, fragment_length) || reassembler.AcceptsFragment(msg_type, length, fragment_offset, fragment_length)) {
					/*
					 * RFC 9147 7.1. Contributed, or discarded because a previous copy had been received;
					 * both count as processed, so the record carrying it may be acknowledged.
					 */
					accepted = true;
				}
				else {
					dropped = true;
				}
			}
			else if (m_previousInboundFlight != null) {
				/*
				 * NOTE: If we receive the previous flight of incoming messages in full again,
				 * retransmit our last flight
				 */
				DtlsReassembler reassembler = (DtlsReassembler)m_previousInboundFlight.Get(Integers.ValueOf(message_seq));
				if (reassembler != null) {
					if (reassembler.ContributeFragment(msg_type, length, buf, off + MessageHeaderLength, fragment_offset, fragment_length) || reassembler.AcceptsFragment(msg_type, length, fragment_offset, fragment_length)) {
						/*
						 * Deliberately NOT 'accepted = true', unlike the current-flight case above. RFC 9147
						 * 7: "During the handshake, ACKs only cover the current outstanding flight", and the
						 * answer to a retransmission of the previous flight is a retransmission of our own
						 * (RFC 9147 5.8.1), not an ACK. Counting the record as accepted would put its number
						 * in the ACK list and arm the ACK timer.
						 */
					}
					else {
						dropped = true;
					}
					checkPreviousFlight = true;
				}
				else {
					// NOTE: Already delivered, so a duplicate, which RFC 9147 7.1 counts as processed
					accepted = true;
				}
			}
			else {
				// NOTE: Already delivered, so a duplicate, which RFC 9147 7.1 counts as processed
				accepted = true;
			}
			off += message_length;
			len -= message_length;
		}
		if (checkPreviousFlight && CheckAll(m_previousInboundFlight)) {
			ResendOutboundFlight();
			ResetAll(m_previousInboundFlight);
		}
		return accepted && !dropped;
	}

	/// <summary>
	/// RFC 9147 7.1: "The ACK message ... SHOULD include as many received records as fit into the ACK
	/// record", and when there is not room for all of them "the implementation SHOULD favor including
	/// records which have not yet been acknowledged".
	/// </summary>
	/// <remarks>
	/// So the bound on an ACK is what a datagram will carry, not a fixed count: any count large enough to
	/// be useful puts the body over a typical path MTU, and an ACK that is itself fragmented or dropped
	/// cannot do the one thing it is for, which is to stop the peer retransmitting. The record layer's send
	/// limit is the plaintext body it can carry, so the ACK's own uint16 length prefix comes off it and what
	/// is left divides by the 16 bytes of one RecordNumber. It is computed per ACK rather than cached,
	/// because the send limit moves with the write epoch's cipher overhead and with the path MTU. The floor
	/// is zero, not one: on an implausibly small send limit an empty ACK is still legal (RFC 9147 7.1) and
	/// still shortcuts the peer's retransmit timer, whereas one record number would not fit and the record
	/// would exceed the limit.
	/// </remarks>
	private int MaxAckRecordNumbers() {
		return JavaMath.Max(0, (m_recordLayer.SendLimit - 2) / DtlsAck.RECORD_NUMBER_LENGTH);
	}

	private void SendPendingAck() {
		ackRequested = false;
		ackTimeout = null;
		SendAck(ackRecordNumbers);
	}

	private void SendAck(Vector<object> recordNumbers) {
		Vector<object> toSend = recordNumbers;
		int maxRecordNumbers = MaxAckRecordNumbers();
		if (toSend.Size() > maxRecordNumbers) {
			/*
			 * RFC 9147 7.1 asks that the records favoured be the ones not yet acknowledged. The receive
			 * side does not track which of these already went out in an earlier ACK of this flight, so the
			 * earliest entries are kept instead: being the oldest, they are the ones the peer is most
			 * likely to still be retransmitting. Omitting the rest is safe - the only cost is a
			 * retransmission of the records left out.
			 */
			Vector<object> trimmed = new Vector<object>(maxRecordNumbers);
			for (int i = 0; i < maxRecordNumbers; ++i) {
				trimmed.AddElement(toSend.ElementAt(i));
			}
			toSend = trimmed;
		}
		// RFC 9147 7.1. An ACK with no record numbers is legal and shortcuts the peer's retransmit timer.
		m_recordLayer.SendAck(toSend);
	}

	private void ResendOutboundFlight() {
		if (!m_recordLayer.IsDTLS13()) {
			/*
			 * DTLS 1.2 only: this restores the write epoch to the epoch of the flight being retransmitted.
			 * DTLS 1.3 never registers the legacy retransmit, and resetting here could move the write epoch
			 * back from a pending epoch that only the write direction has switched to.
			 */
			m_recordLayer.ResetWriteEpoch();
		}
		BeginOutboundFlight();
		if (m_recordLayer.IsDTLS13() && !flightTracker.IsEmpty()) {
			/*
			 * RFC 9147 5.8.1 and 7.2. Retransmit only the fragments that have not been acknowledged; a
			 * record that appeared in any ACK counts as delivered. Once every fragment of the flight has
			 * been acknowledged, getOutstanding() is empty and this loop writes and flushes nothing,
			 * which is exactly RFC 9147 7.2's requirement to cancel all retransmission of that flight.
			 */
			Vector<object> outstanding = flightTracker.GetOutstanding();
			for (int i = 0; i < outstanding.Size(); ++i) {
				Dtls13FlightTracker.Fragment fragment = (Dtls13FlightTracker.Fragment)outstanding.ElementAt(i);
				DtlsReliableHandshake.Message message = GetOutboundMessage(fragment.GetMessageSeq());
				if (null != message) {
					/*
					 * RFC 9147 5.8.1. Each fragment goes back out at the epoch it was first sent at: a DTLS 1.3
					 * flight straddles an epoch change, and after the handshake has completed the write epoch
					 * has moved on to keys the peer cannot read while it is still retransmitting.
					 */
					RetransmitHandshakeFragment(message, fragment.GetFragmentOffset(), fragment.GetFragmentLength(), fragment.GetEpoch());
				}
			}
		}
		else {
			for (int i = 0; i < m_outboundFlight.Size(); ++i) {
				WriteMessage((DtlsReliableHandshake.Message)m_outboundFlight.ElementAt(i));
			}
		}
		EndOutboundFlight();
		m_resendMillis = BackOff(m_resendMillis);
		m_resendTimeout = new Timeout(m_resendMillis);
	}

	private DtlsReliableHandshake.Message GetOutboundMessage(int messageSeq) {
		for (int i = 0; i < m_outboundFlight.Size(); ++i) {
			DtlsReliableHandshake.Message message = (DtlsReliableHandshake.Message)m_outboundFlight.ElementAt(i);
			if (message.Seq == messageSeq) {
				return message;
			}
		}
		return null;
	}

	private void BeginOutboundFlight() {
		if (!flightOpen) {
			// github #1487. Pack this flight's records into as few datagrams as the MTU allows.
			m_recordLayer.BeginFlight();
			flightOpen = true;
		}
	}

	private void EndOutboundFlight() {
		if (flightOpen) {
			m_recordLayer.EndFlight();
			flightOpen = false;
		}
	}

	/// <summary>For the reliable-handshake tests: close the current outbound flight.</summary>
	internal virtual void EndFlightForTest() {
		EndOutboundFlight();
	}

	/// <summary>For the reliable-handshake tests: deliver an ACK as the record layer's listener would.</summary>
	internal virtual void AcknowledgeForTest(Vector<object> recordNumbers) {
		flightTracker.Acknowledge(recordNumbers);
	}

	/// <summary>For the reliable-handshake tests: position the send counter, e.g. at the uint16 limit.</summary>
	internal virtual void SetNextSendSeqForTest(int nextSendSeq) {
		m_next_send_seq = nextSendSeq;
	}

	/// <summary>For the reliable-handshake tests: drive the retransmission path directly.</summary>
	internal virtual void ResendOutboundFlightForTest() {
		ResendOutboundFlight();
	}

	private void WriteMessage(DtlsReliableHandshake.Message message) {
		int sendLimit = m_recordLayer.SendLimit;
		int fragmentLimit = sendLimit - MessageHeaderLength;
		// TODO Support a higher minimum fragment size?
		if (fragmentLimit < 1) {
			// TODO Should we be throwing an exception here?
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		int length = message.Body.Length;
		// NOTE: Must still send a fragment if body is empty
		int fragment_offset = 0;
		do {
			int fragment_length = JavaMath.Min(length - fragment_offset, fragmentLimit);
			WriteHandshakeFragment(message, fragment_offset, fragment_length);
			fragment_offset += fragment_length;
		} while (fragment_offset < length);
	}

	private void WriteHandshakeFragment(DtlsReliableHandshake.Message message, int fragment_offset, int fragment_length) {
		ImplWriteHandshakeFragment(message, fragment_offset, fragment_length, -1);
	}

	private void RetransmitHandshakeFragment(DtlsReliableHandshake.Message message, int fragment_offset, int fragment_length, int epoch) {
		if (epoch < 0) {
			/*
			 * A tracked fragment always has an epoch: DTLS13FlightTracker.register records one from the record
			 * number that carried the fragment, and implWriteHandshakeFragment only registers a fragment when
			 * the record layer returned a record number. A fragment without one would be retransmitted at the
			 * current write epoch, which is the very defect the per-fragment epoch exists to prevent, so it is
			 * raised rather than written.
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ImplWriteHandshakeFragment(message, fragment_offset, fragment_length, epoch);
	}

	/// <param name="epoch">the epoch to send at, or a negative value to use the record layer's current write epoch.</param>
	private void ImplWriteHandshakeFragment(DtlsReliableHandshake.Message message, int fragment_offset, int fragment_length, int epoch) {
		byte[] fragment = EncodeFragment(message, fragment_offset, fragment_length);
		DtlsRecordNumber recordNumber = epoch < 0 ? m_recordLayer.SendReturningRecordNumber(fragment, 0, fragment.Length) : m_recordLayer.SendHandshakeRecordAtEpoch(epoch, fragment, 0, fragment.Length);
		if (null != recordNumber) {
			/*
			 * RFC 9147 7.2. Remember which record carried this fragment so an ACK can retire it.
			 *
			 * Registered for both versions rather than only when isDTLS13(): a DTLS 1.3 flight can straddle
			 * the point at which the record layer switches to the 1.3 format, because initPendingEpoch sets
			 * that flag only after ServerHello has been written. A fragment written before the switch would
			 * otherwise be absent from the tracker and silently omitted from the retransmitted flight, which
			 * could then never complete. Only the consumption of the tracker is gated on isDTLS13(), so
			 * DTLS 1.2 pays for the entries and never reads them.
			 */
			flightTracker.Register(recordNumber, message.Seq, fragment_offset, fragment_length);
		}
	}

	/// <summary>
	/// RFC 9147 5.2. One fragment of a handshake message as it goes on the wire: the 12-byte DTLS handshake
	/// header followed by that slice of the body. Shared with <see cref="Dtls13FinalFlight"/>, which retransmits
	/// fragments of the final flight after this class has finished with them.
	/// </summary>
	internal static byte[] EncodeFragment(DtlsReliableHandshake.Message message, int fragment_offset, int fragment_length) {
		byte[] body = message.Body;
		byte[] fragment = new byte[MessageHeaderLength + fragment_length];
		TlsUtilities.WriteUint8(message.Type, fragment, 0);
		TlsUtilities.WriteUint24(body.Length, fragment, 1);
		TlsUtilities.WriteUint16(message.Seq, fragment, 4);
		TlsUtilities.WriteUint24(fragment_offset, fragment, 6);
		TlsUtilities.WriteUint24(fragment_length, fragment, 9);
		JavaSystem.Arraycopy(body, fragment_offset, fragment, MessageHeaderLength, fragment_length);
		return fragment;
	}

	private static bool CheckAll(Hashtable<object, object> inboundFlight) {
		Enumeration<object> e = inboundFlight.Elements();
		while (e.HasMoreElements()) {
			if (((DtlsReassembler)e.NextElement()).GetBodyIfComplete() == null) {
				return false;
			}
		}
		return true;
	}

	private static void ResetAll(Hashtable<object, object> inboundFlight) {
		Enumeration<object> e = inboundFlight.Elements();
		while (e.HasMoreElements()) {
			((DtlsReassembler)e.NextElement()).Reset();
		}
	}

	internal partial class Message {
		internal readonly int m_message_seq;

		internal readonly short m_msg_type;

		internal readonly byte[] m_body;

		internal Message(int message_seq, short msg_type, byte[] body) {
			this.m_message_seq = message_seq;
			this.m_msg_type = msg_type;
			this.m_body = body;
		}

		public virtual int Seq {
			get {
				return m_message_seq;
			}
		}

		public virtual short Type {
			get {
				return m_msg_type;
			}
		}

		public virtual byte[] Body {
			get {
				return m_body;
			}
		}
	}

	internal sealed class IDtlsAckListener_4 : IDtlsAckListener {
		internal IDtlsAckListener_4(DtlsReliableHandshake outer_) {
			this.outer_ = outer_;
		}

		public void ReceivedAck(Vector<object> recordNumbers) {
			// RFC 9147 7.2. Retire the acknowledged fragments; retransmission consults the tracker.
			outer_.flightTracker.Acknowledge(recordNumbers);
		}

		internal readonly DtlsReliableHandshake outer_;
	}
}
