namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsDtls13Cipher = Org.BouncyCastle.Tls.Crypto.ITlsDtls13Cipher;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsNullNullCipher = Org.BouncyCastle.Tls.Crypto.TlsNullNullCipher;

public partial class DtlsRecordLayer : IDatagramTransport {
	internal const int RecordHeaderLength = 13;

	/// <summary>
	/// RFC 9147 4. Returned by <c>getDTLS13RecordLength(byte[], int, int)</c> for a record without the L bit:
	/// the record runs to the end of the datagram, whose true length only the caller knows.
	/// </summary>
	private const int RECORD_LENGTH_REST_OF_DATAGRAM = -2;

	private const int MAX_FRAGMENT_LENGTH = 1 << 14;

	/// <summary>
	/// RFC 9147 8 and RFC 8446 5.5. The write sequence number at which a key update is started automatically.
	/// This is the same threshold the TLS record layer applies to its own write sequence number - see
	/// <c>RecordStream.needsKeyUpdate()</c> - restated here rather than shared, because the two record
	/// layers have no common base and RecordStream is one of the files this series leaves untouched.
	/// </summary>
	private const long KEY_UPDATE_SEQUENCE_LIMIT = 1L << 20;

	/// <summary>
	/// The number of slots <c>getLiveReadEpoch(int)</c> holds; see <c>getLiveReadEpochs()</c> for what
	/// their ordering means and why every epoch resolution walks them rather than a collection.
	/// </summary>
	private const int LIVE_READ_EPOCH_SLOTS = 4;

	private const long TCP_MSL = 1000L * 60 * 2;

	private const long RETRANSMIT_TIMEOUT = TCP_MSL * 2;

	internal static int ReceiveClientHelloRecord(byte[] data, int dataOff, int dataLen) {
		if (dataLen < RecordHeaderLength) {
			return -1;
		}
		short contentType = TlsUtilities.ReadUint8(data, dataOff + 0);
		if (ContentType.handshake != contentType) {
			return -1;
		}
		ProtocolVersion version = TlsUtilities.ReadVersion(data, dataOff + 1);
		if (!ProtocolVersion.DTLSv10.IsEqualOrEarlierVersionOf(version)) {
			return -1;
		}
		int epoch = TlsUtilities.ReadUint16(data, dataOff + 3);
		if (0 != epoch) {
			return -1;
		}
		//        long sequenceNumber = TlsUtils.readUint48(data, dataOff + 5);
		int length = TlsUtilities.ReadUint16(data, dataOff + 11);
		if (length < 1 || length > MAX_FRAGMENT_LENGTH) {
			return -1;
		}
		if (dataLen < RecordHeaderLength + length) {
			return -1;
		}
		short msgType = TlsUtilities.ReadUint8(data, dataOff + RecordHeaderLength);
		if (HandshakeType.client_hello != msgType) {
			return -1;
		}
		// NOTE: We ignore/drop any data after the first record
		return length;
	}

	internal static void SendHelloVerifyRequestRecord(IDatagramSender sender, long recordSeq, byte[] message) {
		TlsUtilities.CheckUint16(message.Length);
		byte[] record = new byte[RecordHeaderLength + message.Length];
		TlsUtilities.WriteUint8(ContentType.handshake, record, 0);
		TlsUtilities.WriteVersion(ProtocolVersion.DTLSv10, record, 1);
		TlsUtilities.WriteUint16(0, record, 3);
		TlsUtilities.WriteUint48(recordSeq, record, 5);
		TlsUtilities.WriteUint16(message.Length, record, 11);
		JavaSystem.Arraycopy(message, 0, record, RecordHeaderLength, message.Length);
		SendDatagram(sender, record, 0, record.Length);
	}

	private static void SendDatagram(IDatagramSender sender, byte[] buf, int off, int len) {
		try {
			sender.Send(buf, off, len);
		}
		catch (InterruptedIOException e) {
			e.bytesTransferred = 0;
			throw e;
		}
	}

	private readonly ITlsContext m_context;

	private readonly ITlsPeer m_peer;

	private readonly IDatagramTransport m_transport;

	private readonly ByteQueue m_recordQueue = new ByteQueue();

	/*
	 * Guards the write path, which a send and a receive thread may reach at once.
	 *
	 * LOCK ORDER: every DTLS13PostHandshake method is synchronized on that object, and its work reaches back
	 * into this class and takes writeLock. So the only permitted order is the post-handshake monitor first,
	 * writeLock second. Never call into postHandshake from inside a synchronized (writeLock) block: that is
	 * the reverse order and two threads taking the two orders at once would deadlock.
	 */
	private readonly object m_writeLock = new object();

	// github #1487. While a flight is open, records are packed into as few datagrams as the MTU allows.
	private byte[] flightBuffer = null;

	private int flightBufferPos = 0;

	private int flightSendLimit = 0;

	private bool inFlight = false;

	private volatile bool m_closed = false;

	private volatile bool m_failed = false;

	// TODO[dtls13] Review the draft/RFC (legacy_record_version) to see if readVersion can be removed
	private volatile ProtocolVersion m_readVersion = null;

	private volatile ProtocolVersion m_writeVersion = null;

	private volatile bool m_inConnection;

	// Package-private: the reliable-handshake and aggregation tests set this directly.
	internal volatile bool m_inHandshake;

	private volatile int m_plaintextLimit;

	private DtlsEpoch m_currentEpoch;

	private DtlsEpoch m_pendingEpoch;

	private DtlsEpoch m_readEpoch;

	private DtlsEpoch m_writeEpoch;

	private int m_lastReceivedEpoch = -1;

	// Set once a DTLS 1.3 version has been negotiated (at initPendingEpoch); selects the RFC 9147 record format
	private volatile bool dtls13 = false;

	private DtlsHandshakeRetransmit m_retransmit = null;

	private DtlsEpoch m_retransmitEpoch = null;

	/*
	 * RFC 9147 5.8.1. DTLS 1.3 only. A DTLS 1.3 flight straddles an epoch change - the ServerHello is
	 * plaintext at epoch 0 while the rest of the same flight is protected at the handshake epoch - so
	 * answering a retransmission of it means being able to read the plaintext epoch too. Handshake records
	 * only, exactly as for retransmitEpoch.
	 *
	 * Epoch 0 is unauthenticated, so anyone able to put a datagram on the path can forge a record at it, and
	 * retaining it for reading would otherwise be a way to draw an answer out of a completed client. It is
	 * harmless because of three separate gates, all of which have to hold for it to stay harmless:
	 *
	 * 1. The hook a retained epoch feeds (DTLSReliableHandshake.finish) answers nothing at epoch 0. On the
	 *    client, the only side that retains it, the hook is DTLS13FinalFlight.receivedHandshakeRecord, which
	 *    retransmits the final flight only for a record that matchesFlight attributes to the peer's flight at
	 *    the handshake epoch (RFC 9147 5.8.1 exit 3); a record at epoch 0 fails that test outright.
	 * 2. Nothing is buffered from it either: the hook compares the record against a summary of the peer's
	 *    flight and allocates no DTLSReassembler, so a forgery cannot make us hold anything.
	 * 3. The ACK of the final flight, which is what ends the retention early, is a protected record at the
	 *    application epoch (RFC 9147 7), so a plaintext record cannot stand in for it.
	 */
	private DtlsEpoch retransmitEpochPlaintext = null;

	private Timeout retransmitTimeout = null;

	/*
	 * DTLS 1.3 only. The epoch most recently retired by commitPendingEpochIfCurrent, kept so that
	 * handshakeSuccessful can retain the handshake epoch (RFC 9147 5.8.1): once both directions have moved to
	 * the application epoch, nothing else holds a reference to the handshake epoch's keys or replay window.
	 * Cleared by handshakeSuccessful, which hands it to retransmitEpoch (or drops it), so that the retention
	 * really does end when the retransmit timeout expires.
	 */
	private DtlsEpoch retiredEpoch = null;

	/*
	 * RFC 9147 8. DTLS 1.3 only. The read epoch that a post-handshake key update has superseded, retained so
	 * that records the peer had already put on the wire under it stay readable: section 8 requires a peer to
	 * "retain the pre-update keying material until it receives and processes a record at the new epoch", and
	 * without that a reordered or delayed record at the old epoch would be dropped, losing real application
	 * data.
	 *
	 * At most one epoch is ever retained here. Section 8 forbids sending under a new epoch until the peer's
	 * KeyUpdate has been acknowledged, so a second update cannot begin while this slot is still occupied;
	 * retainReadEpoch asserts that rather than letting the set grow, because a collection driven by
	 * peer-controlled key updates that had no bound would be a memory-growth denial of service.
	 */
	private DtlsEpoch retainedReadEpoch = null;

	/*
	 * RFC 9147 8. DTLS 1.3 only. The write epoch a post-handshake key update has derived but which is not yet
	 * in use for sending.
	 *
	 * It has to be derived early and held: updating the local traffic secret destroys the secret the current
	 * write epoch was keyed from, so the new epoch can only be built at the moment the KeyUpdate is generated,
	 * while section 8 forbids sending anything under it until the peer has acknowledged that KeyUpdate.
	 *
	 * 'pendingEpoch' cannot serve here. enablePendingEpochWrite installs it the instant it is asked to, and
	 * commitPendingEpochIfCurrent retires the old epoch only once BOTH directions have reached the pending
	 * one. A key update advances exactly one direction, so neither matches; a shared pending epoch would also
	 * force one epoch number on both directions, which is wrong once they advance independently.
	 *
	 * At most one epoch is held here at a time. RFC 9147 5.8.4 forbids starting a second key update while one
	 * is still unacknowledged, so a second derivation while this slot is occupied is a bug on this side, and
	 * derivePendingWriteEpoch refuses it rather than silently discarding keys that records may already have
	 * been sent under.
	 */
	private DtlsEpoch pendingWriteEpoch = null;

	// The epoch 0 (unprotected) epoch, which is never replaced; see retransmitEpochPlaintext
	private readonly DtlsEpoch plaintextEpoch;

	private IDtlsAckListener ackListener = null;

	/// <summary>
	/// RFC 9147 5.8.4 and 7. The owner of post-handshake messages and acknowledgements, installed when the
	/// handshake completes. Deliberately not cleared with 'retransmit' when the retransmit timeout expires:
	/// that hook answers a retransmission of a flight and is over in twice the MSL, while a post-handshake
	/// message may arrive at any point in the connection's life.
	/// </summary>
	private Dtls13PostHandshake postHandshake = null;

	/*
	 * RFC 9147 7.1. The record number of the most recently accepted handshake record. It is assigned only
	 * for records whose decoded content type is handshake, which is its only consumer: the reliable
	 * handshake reads it after a receive, and assigning it for alerts, ACKs or application data would
	 * leave it pointing at a record the handshake never saw.
	 */
	private DtlsRecordNumber lastReceivedRecordNumber = null;

	private ITlsHeartbeat m_heartbeat = null;

	// If non-null, controls the sending of heartbeat requests
	private bool m_heartBeatResponder = false;

	// Whether we should send heartbeat responses
	private HeartbeatMessage m_heartbeatInFlight = null;

	// The current in-flight heartbeat request, if any
	private Timeout m_heartbeatTimeout = null;

	// Idle timeout (if none in-flight), else expiry timeout for response
	private int m_heartbeatResendMillis = -1;

	// Delay before retransmit of current in-flight heartbeat request
	private Timeout m_heartbeatResendTimeout = null;

	// Timeout for next retransmit of the in-flight heartbeat request
	internal DtlsRecordLayer(ITlsContext context, ITlsPeer peer, IDatagramTransport transport) {
		this.m_context = context;
		this.m_peer = peer;
		this.m_transport = transport;
		this.m_inHandshake = true;
		this.m_currentEpoch = new DtlsEpoch(0, TlsNullNullCipher.Instance, RecordHeaderLength, RecordHeaderLength);
		this.plaintextEpoch = m_currentEpoch;
		this.m_pendingEpoch = null;
		this.m_readEpoch = m_currentEpoch;
		this.m_writeEpoch = m_currentEpoch;
		SetPlaintextLimit(MAX_FRAGMENT_LENGTH);
	}

	internal virtual bool IsClosed {
		get {
			return m_closed;
		}
	}

	internal virtual bool IsFailed {
		get {
			return m_failed;
		}
	}

	internal virtual void ResetAfterHelloVerifyRequestServer(long recordSeq) {
		this.m_inConnection = true;
		m_currentEpoch.SetSequenceNumber(recordSeq);
		m_currentEpoch.ReplayWindow.Reset(recordSeq);
	}

	internal virtual void SetPlaintextLimit(int plaintextLimit) {
		this.m_plaintextLimit = plaintextLimit;
	}

	internal virtual int ReadEpoch {
		get {
			return m_readEpoch.Epoch;
		}
	}

	/// <returns>the epoch number records are currently sent under.</returns>
	internal virtual int GetWriteEpoch() {
		return m_writeEpoch.Epoch;
	}

	/// <summary>
	/// RFC 9147 8 and RFC 8446 5.5. Whether enough records have been sent under the current write epoch that
	/// a key update should be started. The test is on the WRITE epoch's sequence number, because a key update
	/// rekeys the sending direction, and it is the same threshold <c>RecordStream.needsKeyUpdate()</c>
	/// applies over TLS.
	/// </summary>
	internal virtual bool NeedsKeyUpdate() {
		return m_writeEpoch.SequenceNumber >= KEY_UPDATE_SEQUENCE_LIMIT;
	}

	/// <summary>
	/// The peer's configured retransmit interval, which RFC 9147 5.8.4's post-handshake state machines use for
	/// the same purpose the handshake does: how long to wait for an ACK before resending.
	/// </summary>
	internal virtual int GetHandshakeResendTimeMillis() {
		return m_peer.GetHandshakeResendTimeMillis();
	}

	/// <summary>The epoch of the record most recently delivered by a receive call.</summary>
	/// <remarks>
	/// During the handshake this can differ from <c>getReadEpoch()</c>: a handshake record from the current epoch
	/// is still delivered after the peer's ChangeCipherSpec has moved the read epoch on (a message that was lost and
	/// later retransmitted, while the ChangeCipherSpec and Finished that followed it arrived).
	/// </remarks>
	internal virtual int LastReceivedEpoch {
		get {
			return m_lastReceivedEpoch;
		}
	}

	/// <returns>
	/// the record number of the most recently accepted handshake record, or null if none. Used by
	///         the reliable handshake to build ACKs (RFC 9147 7.1).
	/// </returns>
	internal virtual DtlsRecordNumber GetLastReceivedRecordNumber() {
		return lastReceivedRecordNumber;
	}

	/// <returns>
	/// true once a DTLS 1.3 version has been negotiated and the record layer has switched to the
	///         RFC 9147 record format.
	/// </returns>
	internal virtual bool IsDTLS13() {
		return dtls13;
	}

	/// <summary>The pending epoch number, or -1 when there is no pending epoch.</summary>
	internal virtual int GetPendingEpoch() {
		return null == m_pendingEpoch ? -1 : m_pendingEpoch.Epoch;
	}

	internal virtual ProtocolVersion ReadVersion {
		get {
			return m_readVersion;
		}
	}

	internal virtual void SetReadVersion(ProtocolVersion readVersion) {
		this.m_readVersion = readVersion;
	}

	internal virtual void SetWriteVersion(ProtocolVersion writeVersion) {
		this.m_writeVersion = writeVersion;
	}

	internal virtual void InitPendingEpoch(ITlsCipher pendingCipher) {
		if (m_pendingEpoch != null) {
			throw new System.InvalidOperationException();
		}
		/*
		 * TODO "In order to ensure that any given sequence/epoch pair is unique, implementations
		 * MUST NOT allow the same epoch value to be reused within two times the TCP maximum segment
		 * lifetime."
		 */
		SecurityParameters securityParameters = m_context.SecurityParameters;
		byte[] connectionIDLocal = securityParameters.ConnectionIDLocal;
		byte[] connectionIDPeer = securityParameters.ConnectionIDPeer;
		int connectionIDLocalLength = connectionIDLocal != null ? connectionIDLocal.Length : 0;
		int connectionIDPeerLength = connectionIDPeer != null ? connectionIDPeer.Length : 0;
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		bool nextDtls13 = null != negotiatedVersion && TlsUtilities.IsTlsV13(negotiatedVersion);
		int nextEpoch;
		int recordHeaderLengthRead;
		int recordHeaderLengthWrite;
		if (nextDtls13) {
			/*
			 * RFC 9147 6.1. Epoch 1 is reserved for early data (not supported), so the first protected epoch
			 * (handshake traffic keys) is 2 and application traffic keys begin at 3.
			 */
			if (!(pendingCipher is ITlsDtls13Cipher)) {
				throw new System.InvalidOperationException("DTLS 1.3 requires a TlsDTLS13Cipher");
			}
			nextEpoch = m_writeEpoch.Epoch == 0 ? 2 : m_writeEpoch.Epoch + 1;
			// NOTE: A peer may send the compact header form, so the read side must budget for its minimum
			recordHeaderLengthRead = Dtls13UnifiedHeader.GetMinReadHeaderLength(connectionIDPeerLength);
			recordHeaderLengthWrite = Dtls13UnifiedHeader.GetWriteHeaderLength(connectionIDLocalLength);
		}
		else {
			// TODO Check for overflow
			nextEpoch = m_writeEpoch.Epoch + 1;
			recordHeaderLengthRead = RecordHeaderLength + connectionIDPeerLength;
			recordHeaderLengthWrite = RecordHeaderLength + connectionIDLocalLength;
		}
		this.dtls13 = nextDtls13;
		this.m_pendingEpoch = new DtlsEpoch(nextEpoch, pendingCipher, recordHeaderLengthRead, recordHeaderLengthWrite);
	}

	/// <summary>
	/// DTLS 1.3: switch the read direction to the pending epoch. Once both directions use the pending epoch it
	/// becomes the current epoch and the pending slot is cleared.
	/// </summary>
	internal virtual void EnablePendingEpochRead() {
		if (null == m_pendingEpoch) {
			throw new System.InvalidOperationException();
		}
		this.m_readEpoch = m_pendingEpoch;
		CommitPendingEpochIfCurrent();
	}

	/// <summary>
	/// DTLS 1.3: switch the write direction to the pending epoch (see <c>enablePendingEpochRead()</c>).
	/// </summary>
	internal virtual void EnablePendingEpochWrite() {
		if (null == m_pendingEpoch) {
			throw new System.InvalidOperationException();
		}
		this.m_writeEpoch = m_pendingEpoch;
		CommitPendingEpochIfCurrent();
	}

	/// <summary>Commit the handshake's pending epoch once both directions have reached it.</summary>
	/// <remarks>
	/// The both-directions test is exactly right for the epoch changes this is called for and only for those.
	/// 'pendingEpoch' is set by <c>initPendingEpoch(TlsCipher)</c>, which is a handshake path, and a
	/// handshake epoch change moves both directions to one shared epoch. A post-handshake key update moves one
	/// direction only and its epoch numbers are per-direction, which is why it goes nowhere near this method:
	/// it uses <c>updatePeerReadEpoch()</c> and <c>derivePendingWriteEpoch(TlsCipher)</c> instead, neither
	/// of which touches 'pendingEpoch'. So this invariant is not one key update falsifies; it is one key
	/// update never reaches.
	/// </remarks>
	private void CommitPendingEpochIfCurrent() {
		if (m_readEpoch == m_pendingEpoch && m_writeEpoch == m_pendingEpoch) {
			/*
			 * DTLS 1.2 never reads 'retiredEpoch': handshakeSuccessful retains 'currentEpoch' there, because
			 * in DTLS 1.2 the epoch being superseded is still the current one at that point. Assigning it
			 * only for DTLS 1.3 keeps the DTLS 1.2 path's state untouched by this field.
			 *
			 * NOTE: This holds only the MOST RECENT retired epoch, which is all it has to: it is read once,
			 * by handshakeSuccessful, which clears it. A post-handshake key update supersedes epochs too, but
			 * it retires them through retainedReadEpoch (read side, RFC 9147 8) and by simply dropping the
			 * superseded write epoch (see installPendingWriteEpoch), not through here.
			 */
			if (dtls13) {
				this.retiredEpoch = m_currentEpoch;
			}
			this.m_currentEpoch = m_pendingEpoch;
			this.m_pendingEpoch = null;
		}
	}

	/// <returns>
	/// the epoch number of the write epoch derived by <c>derivePendingWriteEpoch(TlsCipher)</c> and
	///         not yet installed, or -1 when there is none.
	/// </returns>
	internal virtual int GetPendingWriteEpoch() {
		return (null == pendingWriteEpoch) ? -1 : pendingWriteEpoch.Epoch;
	}

	/// <summary>RFC 9147 8. The epoch number a key update moves one direction to.</summary>
	/// <remarks>
	/// <para>
	/// Section 8 caps a sending implementation at 2^48-1 and directs a receiving implementation not to enforce
	/// that cap, so that the value can be raised later. Neither cap binds here: a <see cref="DtlsEpoch"/> holds its
	/// epoch in an int and refuses a negative one, so the int is the tighter bound in both directions, and
	/// every key update costs at least a round trip, so 2^31-1 of them is not a number of updates a connection
	/// can perform. The check is here because this is the one place where a peer influences how fast the epoch
	/// number advances, and a silent wrap would produce a negative epoch - refused by DTLSEpoch's constructor
	/// at best, and at worst aliasing an epoch the record layer already holds.
	/// </para>
	/// Package-private rather than private so that the guard itself is testable: no connection can reach it by
	/// advancing an epoch at a time, so a test that drove it through the record layer could not exist.
	/// </remarks>
	internal static int NextEpoch(int epoch) {
		if (epoch < 0 || epoch == Integer.MAX_VALUE) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return epoch + 1;
	}

	/// <summary>
	/// RFC 9147 8. Derive the write epoch that a post-handshake key update moves to, and hold it without
	/// sending anything under it. Sending begins only once <c>installPendingWriteEpoch()</c> is called, which
	/// section 8 permits only after the peer has acknowledged the KeyUpdate.
	/// </summary>
	/// <param name="cipher">the cipher for the new epoch, already keyed from the updated local traffic secret.</param>
	/// <returns>the derived epoch, which is not the write epoch until it is installed.</returns>
	/// <exception cref="TlsFatalAlert">if the epoch number would overflow; see <c>nextEpoch(int)</c>.</exception>
	/// <remarks>
	/// <para>
	/// The epoch number is derived from the write epoch alone. <c>initPendingEpoch</c>'s number is
	/// deliberately not reused: it numbers one epoch that both directions move to together, whereas after the
	/// handshake each direction advances on its own key updates, so a single shared "next epoch" would collide
	/// with or skip past the read side's.
	/// </para><para>Throws <c>IllegalStateException</c> if the connection is not DTLS 1.3, if the cipher is not a
	///             <see cref="ITlsDtls13Cipher"/>, or if a derived write epoch is already being held.</para>
	/// </remarks>
	internal virtual DtlsEpoch DerivePendingWriteEpoch(ITlsCipher cipher) {
		if (null == cipher) {
			throw new System.ArgumentException("'cipher' cannot be null");
		}
		if (!dtls13) {
			throw new System.InvalidOperationException("key update requires DTLS 1.3");
		}
		if (!(cipher is ITlsDtls13Cipher)) {
			throw new System.InvalidOperationException("DTLS 1.3 requires a TlsDTLS13Cipher");
		}
		if (null != pendingWriteEpoch) {
			throw new System.InvalidOperationException("a derived write epoch is already held");
		}
		int nextWriteEpoch = NextEpoch(m_writeEpoch.Epoch);
		/*
		 * The record header lengths follow the connection IDs in use rather than the keys, so the new epoch
		 * inherits the ones the write epoch was built with.
		 */
		this.pendingWriteEpoch = new DtlsEpoch(nextWriteEpoch, cipher, m_writeEpoch.RecordHeaderLengthRead, m_writeEpoch.RecordHeaderLengthWrite);
		return pendingWriteEpoch;
	}

	/// <summary>
	/// RFC 9147 8. Start a key update of our own sending direction: update the local traffic secret and hold
	/// the write epoch it keys, without sending anything under it. The mirror of <c>updatePeerReadEpoch()</c>
	/// for the direction we control, and the counterpart the sending side calls.
	/// </summary>
	/// <returns>
	/// the derived epoch, which is not the write epoch until <c>installPendingWriteEpoch()</c> is
	///         called - which RFC 9147 8 permits only once the peer has acknowledged the KeyUpdate.
	/// </returns>
	/// <exception cref="TlsFatalAlert">if the epoch number would overflow; see <c>nextEpoch(int)</c>.</exception>
	/// <remarks>
	/// <para>
	/// The epoch number is validated before the secret is touched, exactly as <c>updatePeerReadEpoch()</c>
	/// validates before its own derivation. <c>update13TrafficSecretLocal</c> destroys the secret it
	/// replaces, so a refusal after it had run would leave the connection unable to build either the old
	/// epoch's keys or the new one's.
	/// </para><para>Throws <c>IllegalStateException</c> if the connection is not DTLS 1.3, or if a derived write epoch is
	///             already being held.</para>
	/// </remarks>
	internal virtual DtlsEpoch DeriveNextWriteEpoch() {
		if (!dtls13) {
			throw new System.InvalidOperationException("key update requires DTLS 1.3");
		}
		if (null != pendingWriteEpoch) {
			throw new System.InvalidOperationException("a derived write epoch is already held");
		}
		// Checked here as well as in derivePendingWriteEpoch, so that it is checked before the secret moves
		NextEpoch(m_writeEpoch.Epoch);
		TlsUtilities.Update13TrafficSecretLocal(m_context);
		return DerivePendingWriteEpoch(TlsUtilities.InitCipher(m_context));
	}

	/// <summary>
	/// RFC 9147 8. Install the epoch held by <c>derivePendingWriteEpoch(TlsCipher)</c> as the write epoch, so
	/// that records are from now on sent under it. The slot is cleared, which is what lets a later key update
	/// derive its own epoch.
	/// </summary>
	/// <returns>the epoch now being written at.</returns>
	/// <remarks>
	/// <para>
	/// The superseded write epoch is retained by nothing and is released here. That is the whole asymmetry
	/// with the read side: the pre-update READ keys have to be kept (section 8 - records the peer had already
	/// put on the wire are still arriving under them), while nothing is ever sent under the pre-update WRITE
	/// epoch again. RFC 9147 5.8.4's sending state machines "reduce to waiting for an ACK and retransmitting
	/// the original message", and by the time this is called that ACK has arrived, so there is no message left
	/// outstanding at the old epoch; and section 7 requires a post-handshake ACK to go out at "the highest
	/// available sending epoch", which is the new one. Holding the old epoch would keep its keys and its
	/// sequence number alive for the rest of the connection for no reader.
	/// </para>
	/// 'currentEpoch' is advanced with it. Its two remaining readers - <c>resetWriteEpoch()</c> and
	/// <c>getEpochForRetransmit(int)</c>'s fallback - are both about writing, so after the handshake it
	/// tracks the write direction. Leaving it behind would make that fallback resolve the epoch number of a
	/// released epoch to the released object itself, which is a live lookup returning stale keys and a
	/// sequence number the peer has already seen.<para>Throws <c>IllegalStateException</c> if no derived write epoch is being held.</para>
	/// </remarks>
	internal virtual DtlsEpoch InstallPendingWriteEpoch() {
		lock (m_writeLock) {
			if (null == pendingWriteEpoch) {
				throw new System.InvalidOperationException("no derived write epoch to install");
			}
			this.m_writeEpoch = pendingWriteEpoch;
			this.m_currentEpoch = pendingWriteEpoch;
			this.pendingWriteEpoch = null;
			return m_writeEpoch;
		}
	}

	/// <summary>
	/// RFC 9147 5.8.1. DTLS 1.3 only: the epoch that <c>handshakeSuccessful(DTLSHandshakeRetransmit)</c> is
	/// about to retain for reading, i.e. the handshake epoch the peer's final flight was protected under, or
	/// -1 if no epoch has been retired. Read by <c>DTLSReliableHandshake.finish()</c>, so that the epoch a
	/// retransmission of that flight has to arrive at is taken from the record layer rather than assumed.
	/// </summary>
	internal virtual int GetRetiredEpoch() {
		return (null != retiredEpoch) ? retiredEpoch.Epoch : -1;
	}

	/// <summary>
	/// RFC 9147 4.2.2 and 8. The epochs a received record may still be attributed to, ordered most recent
	/// first: the current read epoch, the read epoch retained across a key update, the handshake epoch
	/// retained by <c>handshakeSuccessful(DTLSHandshakeRetransmit)</c> for RFC 9147 5.8.1, and - on the
	/// client only - the plaintext epoch 0 that the same flight straddles.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The order is the point. Only the low 2 epoch bits are on the wire, so two held epochs can alias, and
	/// RFC 9147 4.2.2 resolves that to "the most recent past epoch which has matching bits". Walking the slots
	/// newest-first makes that rule the structure rather than a special case, and resolving both directions
	/// through the one ordering - <c>getLiveReadEpoch(int)</c>, which this method, the unified-header read
	/// path and <c>getEpochForRetransmit(int)</c> all walk - keeps the send and receive sides from
	/// disagreeing about which epochs are held.
	/// </para>
	/// <para>
	/// That last claim is about the DTLS 1.3 unified-header path only. Three legacy plaintext-header read sites
	/// still probe the epoch fields by hand, and are deliberately left alone: in DTLS 1.3 the only plaintext
	/// records are at epoch 0, and an epoch retained by a key update is always 3 or higher, so a retained epoch
	/// cannot reach them.
	/// </para>
	/// This method exists for the tests, which assert on the epoch set itself. It is deliberately NOT on the
	/// per-record receive path: that walks the slots in place (see <c>resolveReadEpochByHeaderBits(int)</c>),
	/// because a fresh Vector plus up to four linear scans for every received unified-header record is exactly
	/// the per-datagram allocation that github #1487's reused flight buffer set out to avoid on the send side.
	/// </remarks>
	internal virtual Vector<object> GetLiveReadEpochs() {
		Vector<object> liveReadEpochs = new Vector<object>(LIVE_READ_EPOCH_SLOTS);
		for (int i = 0; i < LIVE_READ_EPOCH_SLOTS; ++i) {
			AddLiveReadEpoch(liveReadEpochs, GetLiveReadEpoch(i));
		}
		return liveReadEpochs;
	}

	/// <summary>
	/// The single ordering of the live read epochs, most recent first. Every resolution of an epoch - in either
	/// direction - walks this, so that no two of them can disagree about which epochs are held or about which
	/// of two aliasing epochs is the more recent.
	/// </summary>
	/// <returns>
	/// the epoch in that slot, or null if the slot is empty. A slot can also repeat an epoch already
	///         returned (in DTLS 1.2 the retained epoch is the current one); that is harmless for resolution,
	///         where the first match wins either way, and <c>getLiveReadEpochs()</c> removes the duplicate.
	/// </returns>
	private DtlsEpoch GetLiveReadEpoch(int index) {
		switch (index) {
		case 0:
			return m_readEpoch;
		case 1:
			return retainedReadEpoch;
		case 2:
			return m_retransmitEpoch;
		case 3:
			return retransmitEpochPlaintext;
		default:
			return null;
		}
	}

	/// <summary>
	/// RFC 9147 4.2.2. The live read epoch a received unified-header record belongs to: the most recent held
	/// epoch whose low 2 bits match the ones on the wire.
	/// </summary>
	/// <returns>that epoch, or null if no held epoch matches.</returns>
	private DtlsEpoch ResolveReadEpochByHeaderBits(int firstByte) {
		for (int i = 0; i < LIVE_READ_EPOCH_SLOTS; ++i) {
			DtlsEpoch liveReadEpoch = GetLiveReadEpoch(i);
			if (null != liveReadEpoch && Dtls13UnifiedHeader.MatchesEpoch(firstByte, liveReadEpoch.Epoch)) {
				return liveReadEpoch;
			}
		}
		return null;
	}

	private static void AddLiveReadEpoch(Vector<object> liveReadEpochs, DtlsEpoch epoch) {
		/*
		 * The same DTLSEpoch can occupy two of the slots (in DTLS 1.2 the retained epoch is the current one),
		 * and a duplicate would make the collection's size a misleading bound. Identity is the right test:
		 * two distinct epochs never share an epoch number.
		 */
		if (null != epoch && !liveReadEpochs.Contains(epoch)) {
			liveReadEpochs.AddElement(epoch);
		}
	}

	/// <summary>
	/// RFC 9147 8. Retain the read epoch that a key update has just superseded, so that records already in
	/// flight under it remain readable until the first record at the new epoch has been processed.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if an epoch is already retained. Section 8's requirement that a KeyUpdate
	///             be acknowledged before anything is sent at the new epoch means a second update cannot begin
	///             while the first is still retained, so more than one retained epoch is a bug here and not a
	///             peer's doing - and a retained set that could grow without bound under peer-controlled key
	///             updates would be a memory-growth denial of service.
	/// </remarks>
	internal virtual void RetainReadEpoch(DtlsEpoch epoch) {
		if (null == epoch) {
			throw new System.ArgumentException("'epoch' cannot be null");
		}
		if (null != retainedReadEpoch) {
			throw new System.InvalidOperationException("at most one read epoch may be retained across a key update");
		}
		this.retainedReadEpoch = epoch;
	}

	/// <returns>
	/// the epoch number retained across a key update by <c>retainReadEpoch(DTLSEpoch)</c>, or -1
	///         when none is retained.
	/// </returns>
	internal virtual int GetRetainedReadEpoch() {
		return (null != retainedReadEpoch) ? retainedReadEpoch.Epoch : -1;
	}

	/// <summary>
	/// RFC 9147 8. Act on a KeyUpdate received from the peer: derive the peer's next application traffic
	/// secret, build the read epoch it keys, and make that the read epoch while the epoch it supersedes stays
	/// readable (see <c>retainReadEpoch(DTLSEpoch)</c>).
	/// </summary>
	/// <returns>the new read epoch.</returns>
	/// <exception cref="TlsFatalAlert">
	/// with <c>unexpected_message</c> if a read epoch is still retained from an earlier
	///             key update. Section 8 forbids the peer sending a new KeyUpdate before the previous one is
	///             acknowledged, and our acknowledgement is followed by its records at the new epoch, which
	///             release the retained one; so a second update arriving while one is retained is the peer
	///             breaking that rule, and honouring it would mean either dropping keys that records are still
	///             arriving under or growing the retained set without bound at the peer's discretion.
	/// </exception>
	/// <remarks>
	/// <para>
	/// The derivation and the cipher construction are deliberately one operation and cannot be split.
	/// <c>update13TrafficSecretPeer</c> destroys the secret it replaces, so a cipher not built from the
	/// updated secret here can never be built from the superseded one afterwards: the epoch retained a line
	/// later would be keyed from material that no longer exists, and every record still in flight under it
	/// would be lost. Note also that building a cipher after the handshake no longer throws - the security
	/// parameters a cipher is built from now resolve to the connection ones - so the construction call cannot
	/// be relied on to object if it is reached in the wrong order; only the order itself protects this.
	/// </para>
	/// Everything that can refuse the update is checked before the secret is touched, for the same reason: a
	/// refusal after the derivation would leave the connection with a read epoch whose keys nothing holds.<para>Throws <c>IllegalStateException</c> if the connection is not DTLS 1.3.</para>
	/// </remarks>
	internal virtual DtlsEpoch UpdatePeerReadEpoch() {
		if (!dtls13) {
			throw new System.InvalidOperationException("key update requires DTLS 1.3");
		}
		if (null != retainedReadEpoch) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		DtlsEpoch supersededEpoch = m_readEpoch;
		int nextReadEpoch = NextEpoch(supersededEpoch.Epoch);
		TlsUtilities.Update13TrafficSecretPeer(m_context);
		ITlsCipher cipher = TlsUtilities.InitCipher(m_context);
		if (!(cipher is ITlsDtls13Cipher)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * The record header lengths follow the connection IDs in use rather than the keys, so the new epoch
		 * inherits the ones the epoch it supersedes was built with.
		 */
		DtlsEpoch nextEpoch = new DtlsEpoch(nextReadEpoch, cipher, supersededEpoch.RecordHeaderLengthRead, supersededEpoch.RecordHeaderLengthWrite, true);
		RetainReadEpoch(supersededEpoch);
		this.m_readEpoch = nextEpoch;
		return nextEpoch;
	}

	/// <summary>
	/// RFC 9147 8. "receivers MUST retain the pre-update keying material until receipt and successful
	/// decryption of a message using the new keys." This is that release, and the trigger is exactly the one
	/// the RFC names: a record has just decrypted at the new read epoch.
	/// </summary>
	/// <remarks>
	/// <para>
	/// It is emphatically not the peer's acknowledgement of anything. The two halves of section 8 have
	/// different triggers - the sender may not write at its new epoch until its KeyUpdate is ACKed, the
	/// receiver may not release the old keys until it has decrypted at the new epoch - and an ACK proves only
	/// that the peer parsed a record, not that it has begun sending under the new keys.
	/// </para>
	/// The reference is dropped rather than merely unlinked from the live set, which is what
	/// <c>handshakeSuccessful(DTLSHandshakeRetransmit)</c> is careful to do with the epoch it retires:
	/// anything still holding it would keep that epoch's traffic keys and replay window alive for the rest of
	/// the connection. <see cref="ITlsCipher"/> has no destroy operation of its own, so
	/// dropping references is the whole of what this layer can do.
	/// <para>
	/// This is not a zeroisation guarantee, and frequently not even the last reference. The two directions
	/// advance on their own key updates, so immediately after a peer key update the retained epoch is usually
	/// the SAME object as the write epoch - one epoch installed for both directions by the handshake - and
	/// nulling this field then releases nothing until our own write epoch moves. That is correct: we are still
	/// writing at it, and its keys are still in use. What this does is end the retention, so that the epoch
	/// goes when the last direction using it does.
	/// </para>
	/// </remarks>
	private void ReleaseRetainedReadEpoch() {
		this.retainedReadEpoch = null;
	}

	internal virtual void HandshakeSuccessful(DtlsHandshakeRetransmit retransmit) {
		if (!dtls13 && (m_readEpoch == m_currentEpoch || m_writeEpoch == m_currentEpoch)) {
			// TODO
			throw new System.InvalidOperationException();
		}
		/*
		 * RFC 6347 4.2.4 and RFC 9147 5.8.1. For at least twice the default MSL, a peer that is still
		 * retransmitting the flight we have just accepted must get an answer, so the epoch that flight was
		 * protected under is retained for reading. In DTLS 1.2 that epoch is the one being superseded, which
		 * is still the current epoch here; in DTLS 1.3 both directions have already moved on to the
		 * application epoch, so it is the epoch commitPendingEpochIfCurrent retired.
		 *
		 * NOTE: Retaining it never moves the write epoch. resetWriteEpoch is DTLS 1.2 only, and
		 * sendReturningRecordNumber's handshake classification is likewise gated, so DTLS 1.3 application
		 * data continues to be written at the application epoch as application_data. The answer itself goes
		 * out through sendHandshakeRecordAtEpoch (a retransmitted flight) or sendAck (a retransmitted ACK).
		 */
		DtlsEpoch epochToRetain = dtls13 ? retiredEpoch : m_currentEpoch;
		/*
		 * Nothing else reads the retired epoch after this point: a retransmission of our own flight resolves
		 * its epoch through retransmitEpoch below, so holding a second reference here would keep the handshake
		 * traffic keys and replay window alive for the whole connection instead of for the retransmit timeout.
		 */
		this.retiredEpoch = null;
		if (null != retransmit && null != epochToRetain) {
			this.m_retransmit = retransmit;
			this.m_retransmitEpoch = epochToRetain;
			/*
			 * Epoch 0 is unauthenticated, so it is retained only by the side that has a reason to read it,
			 * which is the client. In DTLS 1.3 the client sends the last flight, so (see
			 * DTLSReliableHandshake.finish) the client answers a retransmission by re-sending its own flight
			 * while the server answers one with another ACK. The flight the client answers - the server's - is
			 * the one that straddles the epoch change, with the ServerHello plaintext at epoch 0 and the rest
			 * protected at the handshake epoch, so the client must be able to read epoch 0 to recognise it.
			 * The client's final flight, which is what the server answers, is protected in its entirety at the
			 * handshake epoch and contains no epoch-0 record, so the server never needs epoch 0 - and
			 * retaining it there would let anyone able to put a datagram on the path draw an answer out of a
			 * completed server with an unauthenticated record.
			 */
			this.retransmitEpochPlaintext = (dtls13 && !m_context.IsServer) ? plaintextEpoch : null;
			this.retransmitTimeout = new Timeout(RETRANSMIT_TIMEOUT);
		}
		this.m_inHandshake = false;
		if (null != m_pendingEpoch) {
			this.m_currentEpoch = m_pendingEpoch;
			this.m_pendingEpoch = null;
		}
	}

	/// <summary>
	/// RFC 9147 5.8.4 and 7. Install the post-handshake owner, which takes over the ACK listener the reliable
	/// handshake is about to give up and receives every handshake record that arrives from here on at epoch
	/// <c>DTLS13PostHandshake.MIN_EPOCH</c> or above.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Called from <c>DTLSReliableHandshake.finish()</c> rather than from
	/// <c>handshakeSuccessful(DTLSHandshakeRetransmit)</c>, because the message_seq counters it continues are
	/// the handshake's and are not otherwise visible here.
	/// </para><para>Throws <c>IllegalStateException</c> if the connection is not DTLS 1.3, or if an owner is already installed.</para>
	/// </remarks>
	internal virtual void InitPostHandshake(int nextSendSeq, int nextReceiveSeq, int maxHandshakeMessageSize) {
		if (!dtls13) {
			throw new System.InvalidOperationException("post-handshake messages are DTLS 1.3 only");
		}
		if (null != postHandshake) {
			throw new System.InvalidOperationException("a post-handshake owner is already installed");
		}
		this.postHandshake = new Dtls13PostHandshake(this, nextSendSeq, nextReceiveSeq, maxHandshakeMessageSize);
		SetAckListener(postHandshake);
	}

	internal virtual Dtls13PostHandshake GetPostHandshake() {
		return postHandshake;
	}

	internal virtual void InitHeartbeat(ITlsHeartbeat heartbeat, bool heartbeatResponder) {
		if (m_inHandshake) {
			throw new System.InvalidOperationException();
		}
		this.m_heartbeat = heartbeat;
		this.m_heartBeatResponder = heartbeatResponder;
		if (null != heartbeat) {
			ResetHeartbeat();
		}
	}

	internal virtual void ResetWriteEpoch() {
		if (null != m_retransmitEpoch) {
			this.m_writeEpoch = m_retransmitEpoch;
		}
		else {
			this.m_writeEpoch = m_currentEpoch;
		}
	}

	public virtual int ReceiveLimit {
		get {
			int ciphertextLimit = m_transport.ReceiveLimit - m_readEpoch.RecordHeaderLengthRead;
			ITlsCipher cipher = m_readEpoch.Cipher;
			int plaintextDecodeLimit = cipher.GetPlaintextDecodeLimit(ciphertextLimit);
			return JavaMath.Min(m_plaintextLimit, plaintextDecodeLimit);
		}
	}

	public virtual int SendLimit {
		get {
			ITlsCipher cipher = m_writeEpoch.Cipher;
			int ciphertextLimit = m_transport.SendLimit - m_writeEpoch.RecordHeaderLengthWrite;
			int plaintextEncodeLimit = cipher.GetPlaintextEncodeLimit(ciphertextLimit);
			return JavaMath.Min(m_plaintextLimit, plaintextEncodeLimit);
		}
	}

	public virtual int Receive(byte[] buf, int off, int len, int waitMillis) {
		return Receive(buf, off, len, waitMillis, null);
	}

	/// <summary>A waitMillis of zero is interpreted as an infinite timeout.</summary>
	internal virtual int Receive(byte[] buf, int off, int len, int waitMillis, IDtlsRecordCallback recordCallback) {
		long currentTimeMillis = JavaSystem.CurrentTimeMillis();
		Timeout timeout = Timeout.ForWaitMillis(waitMillis, currentTimeMillis);
		byte[] record = null;
		while (waitMillis >= 0) {
			if (null != retransmitTimeout && retransmitTimeout.RemainingMillis(currentTimeMillis) < 1) {
				m_retransmit = null;
				m_retransmitEpoch = null;
				retransmitEpochPlaintext = null;
				retransmitTimeout = null;
			}
			/*
			 * RFC 9147 5.8.4. The post-handshake sending state machines are driven from here rather than from
			 * the send path, because a peer that has sent a KeyUpdate need not send anything else at all: it
			 * may be a pure receiver from that point on, and its own KeyUpdate is then the one thing standing
			 * between it and ever sending again. Driving them from a write would stall exactly that peer.
			 */
			if (null != postHandshake) {
				postHandshake.CheckTimeouts(currentTimeMillis);
			}
			if (Timeout.HasExpired(m_heartbeatTimeout, currentTimeMillis)) {
				if (null != m_heartbeatInFlight) {
					throw new TlsTimeoutException("Heartbeat timed out");
				}
				this.m_heartbeatInFlight = HeartbeatMessage.Create(m_context, HeartbeatMessageType.heartbeat_request, m_heartbeat.GeneratePayload());
				this.m_heartbeatTimeout = new Timeout(m_heartbeat.TimeoutMillis, currentTimeMillis);
				this.m_heartbeatResendMillis = m_peer.GetHandshakeResendTimeMillis();
				this.m_heartbeatResendTimeout = new Timeout(m_heartbeatResendMillis, currentTimeMillis);
				SendHeartbeatMessage(m_heartbeatInFlight);
			}
			else if (Timeout.HasExpired(m_heartbeatResendTimeout, currentTimeMillis)) {
				this.m_heartbeatResendMillis = DtlsReliableHandshake.BackOff(m_heartbeatResendMillis);
				this.m_heartbeatResendTimeout = new Timeout(m_heartbeatResendMillis, currentTimeMillis);
				SendHeartbeatMessage(m_heartbeatInFlight);
			}
			waitMillis = Timeout.ConstrainWaitMillis(waitMillis, m_heartbeatTimeout, currentTimeMillis);
			waitMillis = Timeout.ConstrainWaitMillis(waitMillis, m_heartbeatResendTimeout, currentTimeMillis);
			if (null != postHandshake) {
				waitMillis = postHandshake.ConstrainWaitMillis(waitMillis, currentTimeMillis);
			}
			// NOTE: Guard against bad logic giving a negative value
			if (waitMillis < 0) {
				waitMillis = 1;
			}
			int receiveLimit = m_transport.ReceiveLimit;
			if (null == record || record.Length < receiveLimit) {
				record = new byte[receiveLimit];
			}
			int received = ReceiveRecord(record, 0, receiveLimit, waitMillis);
			int processed = ProcessRecord(received, record, buf, off, len, recordCallback);
			if (processed >= 0) {
				return processed;
			}
			currentTimeMillis = JavaSystem.CurrentTimeMillis();
			waitMillis = Timeout.GetWaitMillis(timeout, currentTimeMillis);
		}
		return -1;
	}

	internal virtual int ReceivePending(byte[] buf, int off, int len, IDtlsRecordCallback recordCallback) {
		if (m_recordQueue.Available > 0) {
			int receiveLimit = m_recordQueue.Available;
			byte[] record = new byte[receiveLimit];
			do {
				int received = ReceivePendingRecord(record, 0, receiveLimit);
				int processed = ProcessRecord(received, record, buf, off, len, recordCallback);
				if (processed >= 0) {
					return processed;
				}
			} while (m_recordQueue.Available > 0);
		}
		return -1;
	}

	public virtual void Send(byte[] buf, int off, int len) {
		SendReturningRecordNumber(buf, off, len);
	}

	/// <summary>
	/// As <see cref="DtlsRecordLayer.Send"/>, but reports the record number the data was sent in, which the
	/// reliable handshake needs to map handshake fragments to records for ACK processing (RFC 9147 7).
	/// </summary>
	/// <returns>the record number used, or null if nothing was sent.</returns>
	internal virtual DtlsRecordNumber SendReturningRecordNumber(byte[] buf, int off, int len) {
		/*
		 * RFC 9147 8 and RFC 8446 5.5. A key update is started from the send path, because the condition that
		 * starts one - enough records sent under the current write epoch - is only reached by sending. It
		 * does not change the epoch this record goes out under: section 8 forbids sending under the new epoch
		 * until the KeyUpdate has been acknowledged, so the epoch moves in installPendingWriteEpoch and
		 * nowhere else.
		 */
		if (dtls13 && !m_inHandshake && null != postHandshake) {
			postHandshake.CheckKeyUpdateBeforeSend();
		}
		short contentType = ContentType.application_data;
		/*
		 * NOTE: The retransmitEpoch test is DTLS 1.2 only. DTLS 1.3 retains the handshake epoch for reading
		 * and retransmits through sendHandshakeRecordAtEpoch without ever making it the write epoch, so
		 * application data must not be reclassified here on its account.
		 */
		if (this.m_inHandshake || (!dtls13 && this.m_writeEpoch == this.m_retransmitEpoch)) {
			contentType = ContentType.handshake;
			short handshakeType = TlsUtilities.ReadUint8(buf, off);
			if (handshakeType == HandshakeType.finished && !dtls13) {
				DtlsEpoch nextEpoch = null;
				if (this.m_inHandshake) {
					nextEpoch = m_pendingEpoch;
				}
				else if (this.m_writeEpoch == this.m_retransmitEpoch) {
					nextEpoch = m_currentEpoch;
				}
				if (nextEpoch == null) {
					// TODO
					throw new System.InvalidOperationException();
				}
				// Implicitly send change_cipher_spec and change to pending cipher state
				// TODO Send change_cipher_spec and finished records in single datagram?
				byte[] data = new byte[] { 1 };
				SendRecord(ContentType.change_cipher_spec, data, 0, data.Length);
				m_writeEpoch = nextEpoch;
			}
		}
		return SendRecord(contentType, buf, off, len);
	}

	public virtual void Close() {
		if (!m_closed) {
			if (m_inHandshake && m_inConnection) {
				Warn(AlertDescription.user_canceled, "User canceled handshake");
			}
			CloseTransport();
		}
	}

	internal virtual void Fail(short alertDescription) {
		if (!m_closed) {
			lock (m_writeLock) {
				/*
				 * github #1487. Unlike closeTransport, discard the buffered flight rather than flushing it:
				 * a fatal alert follows, so the flight is abandoned and transmitting its records ahead of
				 * the alert has no upside.
				 */
				inFlight = false;
				flightBufferPos = 0;
			}
			if (m_inConnection) {
				try {
					RaiseAlert(AlertLevel.fatal, alertDescription, null, null);
				}
				catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
					// Ignore
				}
			}
			m_failed = true;
			CloseTransport();
		}
	}

	internal virtual void Failed() {
		if (!m_closed) {
			m_failed = true;
			CloseTransport();
		}
	}

	internal virtual void Warn(short alertDescription, string message) {
		RaiseAlert(AlertLevel.warning, alertDescription, message, null);
	}

	private void CloseTransport() {
		if (!m_closed) {
			lock (m_writeLock) {
				/*
				 * github #1487. A graceful close should not have anything buffered, but if it does the
				 * flight was not abandoned, so flush it. Contrast fail(), which discards it.
				 */
				try {
					FlushFlightBuffer();
				}
				catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
					// Ignore: we are tearing down
				}
				inFlight = false;
				flightBufferPos = 0;
			}
			/*
			 * RFC 5246 7.2.1. Unless some other fatal alert has been transmitted, each party is
			 * required to send a close_notify alert before closing the write side of the
			 * connection. The other party MUST respond with a close_notify alert of its own and
			 * close down the connection immediately, discarding any pending writes.
			 */
			try {
				if (!m_failed) {
					Warn(AlertDescription.close_notify, null);
				}
				m_transport.Close();
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				// Ignore
			}
			m_closed = true;
		}
	}

	private void RaiseAlert(short alertLevel, short alertDescription, string message, System.Exception cause) {
		m_peer.NotifyAlertRaised(alertLevel, alertDescription, message, cause);
		byte[] error = new byte[2];
		error[0] = (byte)alertLevel;
		error[1] = (byte)alertDescription;
		SendRecord(ContentType.alert, error, 0, 2);
	}

	private int ReceiveDatagram(byte[] buf, int off, int len, int waitMillis) {
		try {
			// NOTE: the buffer is sized to support transport.getReceiveLimit().
			int received = m_transport.Receive(buf, off, len, waitMillis);
			// Check the transport returned a sensible value, otherwise discard the datagram.
			if (received <= len) {
				return received;
			}
		}
		catch (SocketTimeoutException e) {
		}
		catch (InterruptedIOException e) {
			e.bytesTransferred = 0;
			throw e;
		}
		return -1;
	}

	// TODO Include 'currentTimeMillis' as an argument, use with Timeout, resetHeartbeat
	private int ProcessRecord(int received, byte[] record, byte[] buf, int off, int len, IDtlsRecordCallback recordCallback) {
		// NOTE: received < 0 (timeout) is covered by this first case
		if (received < 1) {
			return -1;
		}
		if (dtls13 && Dtls13UnifiedHeader.IsCiphertextRecord(record[0] & 0xFF)) {
			return ProcessDTLS13Record(received, record, buf, off, len, recordCallback);
		}
		if (received < RecordHeaderLength) {
			return -1;
		}
		short recordType = TlsUtilities.ReadUint8(record, 0);
		switch (recordType) {
		case ContentType.alert:
		case ContentType.application_data:
		case ContentType.change_cipher_spec:
		case ContentType.handshake:
		case ContentType.heartbeat:
		case ContentType.tls12_cid:
			break;
		case ContentType.ack:
			{
				/*
				 * RFC 9147 7. An ACK in the legacy record format is a plaintext epoch-0 ACK, which DTLS 1.3 permits
				 * for records that were themselves sent at epoch 0, such as a client's acknowledgement of the
				 * ServerHello alone. It is admitted once DTLS 1.3 has been negotiated; DTLS 1.2 has no ACK and
				 * keeps rejecting the type. What an unauthenticated ACK can do is bounded by
				 * filterAckRecordNumbers, which lets it retire only records sent at or below its own epoch.
				 *
				 * A server's ACK of a fragmented ClientHello would arrive before the ServerHello has decided the
				 * version, and is not admitted: the first flight is retransmitted whole until the version is known
				 * (resendOutboundFlight), so nothing could act on it.
				 */
				if (dtls13) {
					break;
				}
				return -1;
			}
		default:
			return -1;
		}
		ProtocolVersion recordVersion = TlsUtilities.ReadVersion(record, 1);
		if (!recordVersion.IsDtls) {
			return -1;
		}
		int epoch = TlsUtilities.ReadUint16(record, 3);
		DtlsEpoch recordEpoch = null;
		if (epoch == m_readEpoch.Epoch) {
			recordEpoch = m_readEpoch;
		}
		else if (null != m_retransmitEpoch && epoch == m_retransmitEpoch.Epoch) {
			if (recordType == ContentType.handshake) {
				recordEpoch = m_retransmitEpoch;
			}
		}
		else if (m_inHandshake && epoch == m_currentEpoch.Epoch) {
			/*
			 * The peer's ChangeCipherSpec has moved the read epoch on, but a handshake message from before it
			 * (e.g. CertificateVerify) may have been lost and is now being retransmitted. Until the handshake
			 * completes, handshake records from the current epoch are still accepted.
			 */
			if (recordType == ContentType.handshake) {
				recordEpoch = m_currentEpoch;
			}
		}
		else if (null != retransmitEpochPlaintext && epoch == retransmitEpochPlaintext.Epoch) {
			if (recordType == ContentType.handshake) {
				recordEpoch = retransmitEpochPlaintext;
			}
		}
		if (null == recordEpoch) {
			return -1;
		}
		/*
		 * RFC 6347 4.1.2.6: a record within the window and new, or to its right, "proceeds to MAC
		 * verification", so the duplicate check comes first here. The sequence number is in the clear in DTLS
		 * 1.2, so the early discard gives an observer nothing; DTLS 1.3 encrypts it and orders the two the
		 * other way round (processDTLS13Record).
		 */
		long seq = TlsUtilities.ReadUint48(record, 5);
		if (recordEpoch.ReplayWindow.ShouldDiscard(seq)) {
			return -1;
		}
		int recordHeaderLength = recordEpoch.RecordHeaderLengthRead;
		if (recordHeaderLength > RecordHeaderLength) {
			if (ContentType.tls12_cid != recordType) {
				return -1;
			}
			if (received < recordHeaderLength) {
				return -1;
			}
			byte[] connectionID = m_context.SecurityParameters.ConnectionIDPeer;
			if (!Arrays.ConstantTimeAreEqual(connectionID.Length, connectionID, 0, record, 11)) {
				return -1;
			}
		}
		else {
			if (ContentType.tls12_cid == recordType) {
				return -1;
			}
		}
		int length = TlsUtilities.ReadUint16(record, recordHeaderLength - 2);
		if (received != (length + recordHeaderLength)) {
			return -1;
		}
		if (null != m_readVersion && !m_readVersion.Equals(recordVersion)) {
			/*
			 * Special-case handling for retransmitted ClientHello records.
			 *
			 * TODO Revisit how 'readVersion' works, since this is quite awkward.
			 */
			bool isClientHelloFragment = ReadEpoch == 0 && length > 0 && ContentType.handshake == recordType && HandshakeType.client_hello == TlsUtilities.ReadUint8(record, recordHeaderLength);
			if (!isClientHelloFragment) {
				return -1;
			}
		}
		long macSeqNo = GetMacSequenceNumber(recordEpoch.Epoch, seq);
		TlsDecodeResult decoded;
		try {
			decoded = recordEpoch.Cipher.DecodeCiphertext(macSeqNo, recordType, recordVersion, record, recordHeaderLength, length);
		}
		catch (TlsFatalAlert fatalAlert) {
			/*
			 * RFC 9147 4.5.2. Unlike TLS, DTLS is resilient in the face of invalid records (e.g., invalid
			 * formatting, length, MAC, etc.). In general, invalid records SHOULD be silently discarded, thus
			 * preserving the association [...] generating fatal alerts is NOT RECOMMENDED for such transports,
			 * both to increase the reliability of DTLS service and to avoid the risk of spoofing attacks sending
			 * traffic to unrelated third parties.
			 *
			 * RFC 9146 6. DTLS implementations MUST silently discard records with bad MACs or that are otherwise
			 * invalid.
			 *
			 * An internal_error is not a verdict on the record: it means the implementation itself has hit
			 * something it did not anticipate, so it is not safe to proceed and the alert is propagated.
			 */
			if (AlertDescription.internal_error == fatalAlert.AlertDescription) {
				throw fatalAlert;
			}
			return -1;
		}
		if (decoded.len > this.m_plaintextLimit) {
			return -1;
		}
		if (decoded.len < 1 && decoded.contentType != ContentType.application_data) {
			return -1;
		}
		if (null == m_readVersion) {
			bool isHelloVerifyRequest = ReadEpoch == 0 && length > 0 && ContentType.handshake == recordType && HandshakeType.hello_verify_request == TlsUtilities.ReadUint8(record, recordHeaderLength);
			if (isHelloVerifyRequest) {
				/*
				 * RFC 6347 4.2.1 DTLS 1.2 server implementations SHOULD use DTLS version 1.0
				 * regardless of the version of TLS that is expected to be negotiated. DTLS 1.2 and
				 * 1.0 clients MUST use the version solely to indicate packet formatting (which is
				 * the same in both DTLS 1.2 and 1.0) and not as part of version negotiation.
				 */
				if (!ProtocolVersion.DTLSv12.IsEqualOrLaterVersionOf(recordVersion)) {
					return -1;
				}
			}
			else {
				m_readVersion = recordVersion;
			}
		}
		bool isLatestConfirmed = recordEpoch.ReplayWindow.ReportAuthenticated(seq);
		/*
		 * NOTE: The record has passed record layer validation and will be dispatched according to the decoded
		 * content type.
		 */
		if (recordCallback != null) {
			int flags = DtlsRecordFlags.None;
			if (recordEpoch == m_readEpoch && isLatestConfirmed) {
				flags |= DtlsRecordFlags.IsNewest;
			}
			if (ContentType.tls12_cid == recordType) {
				flags |= DtlsRecordFlags.UsesConnectionId;
			}
			recordCallback.RecordAccepted(flags);
		}
		if (ContentType.handshake == decoded.contentType) {
			this.lastReceivedRecordNumber = new DtlsRecordNumber(epoch, seq);
		}
		return ProcessDecodedRecord(decoded, epoch, buf, off, len);
	}

	private int ProcessDecodedRecord(TlsDecodeResult decoded, int epoch, byte[] buf, int off, int len) {
		switch (decoded.contentType) {
		case ContentType.alert:
			{
				if (decoded.len == 2) {
					short alertLevel = TlsUtilities.ReadUint8(decoded.buf, decoded.off);
					short alertDescription = TlsUtilities.ReadUint8(decoded.buf, decoded.off + 1);
					m_peer.NotifyAlertReceived(alertLevel, alertDescription);
					if (alertLevel == AlertLevel.fatal) {
						Failed();
						throw new TlsFatalAlertReceived(alertDescription);
					}
					// TODO Can close_notify be a fatal alert?
					if (alertDescription == AlertDescription.close_notify) {
						CloseTransport();
					}
				}
				return -1;
			}
		case ContentType.application_data:
			{
				if (m_inHandshake) {
					// TODO Consider buffering application data for new epoch that arrives
					// out-of-order with the Finished message
					return -1;
				}
				break;
			}
		case ContentType.change_cipher_spec:
			{
				// Implicitly receive change_cipher_spec and change to pending cipher state
				for (int i = 0; i < decoded.len; ++i) {
					short message = TlsUtilities.ReadUint8(decoded.buf, decoded.off + i);
					if (message != ChangeCipherSpec.change_cipher_spec) {
						continue;
					}
					// RFC 9147 5. DTLS 1.3 does not use the TLS 1.3 compatibility-mode change_cipher_spec
					if (!dtls13 && m_pendingEpoch != null) {
						m_readEpoch = m_pendingEpoch;
					}
				}
				return -1;
			}
		case ContentType.handshake:
			{
				if (!m_inHandshake) {
					/*
					 * The two handlers partition the epochs rather than compete for the record: the RFC 9147
					 * 5.8.1 hook answers a retransmission of the peer's final flight, which is protected under
					 * the retained handshake epoch (or, on the client, straddles epoch 0), while the
					 * post-handshake owner takes only epoch 3 and above (RFC 9147 6.1). Offering the record to
					 * both keeps that partition in one place, and means the post-handshake owner is unaffected
					 * when the retransmit timeout drops the hook.
					 */
					if (null != m_retransmit) {
						m_retransmit.ReceivedHandshakeRecord(epoch, decoded.buf, decoded.off, decoded.len);
					}
					if (null != postHandshake) {
						postHandshake.ReceivedHandshakeRecord(epoch, decoded.buf, decoded.off, decoded.len);
					}
					// TODO Consider support for HelloRequest
					return -1;
				}
				break;
			}
		case ContentType.heartbeat:
			{
				if (null != m_heartbeatInFlight || m_heartBeatResponder) {
					try {
						ByteArrayInputStream input = new ByteArrayInputStream(decoded.buf, decoded.off, decoded.len);
						HeartbeatMessage heartbeatMessage = HeartbeatMessage.Parse(input);
						if (null != heartbeatMessage) {
							switch (heartbeatMessage.Type) {
							case HeartbeatMessageType.heartbeat_request:
								{
									if (m_heartBeatResponder) {
										HeartbeatMessage response = HeartbeatMessage.Create(m_context, HeartbeatMessageType.heartbeat_response, heartbeatMessage.Payload);
										SendHeartbeatMessage(response);
									}
									break;
								}
							case HeartbeatMessageType.heartbeat_response:
								{
									if (null != m_heartbeatInFlight && Arrays.AreEqual(heartbeatMessage.Payload, m_heartbeatInFlight.Payload)) {
										ResetHeartbeat();
									}
									break;
								}
							default:
								break;
							}
						}
					}
					catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
						// Ignore
					}
				}
				return -1;
			}
		case ContentType.ack:
			{
				/*
				 * RFC 9147 7. ACK is not a handshake message and never reaches the application; it is
				 * delivered to the handshake, which uses it to retire acknowledged fragments. A malformed
				 * body is discarded like any other invalid record (RFC 9147 4.5.2).
				 */
				if (null != ackListener) {
					Vector<object> recordNumbers = DtlsAck.Decode(decoded.buf, decoded.off, decoded.len);
					if (null != recordNumbers) {
						/*
						 * RFC 9147 7. The filter's floor is a handshake-time rule and is applied only where the
						 * threat it exists for is: see filterAckRecordNumbers. After the handshake, an ACK at a
						 * protected epoch is accepted as it stands, because a peer whose own sending epoch is
						 * below ours legitimately acknowledges our records from there - and it is our KeyUpdate
						 * that arrives there, so filtering it out would leave us retransmitting forever.
						 */
						Vector<object> ackRecordNumbers = (m_inHandshake || 0 == epoch) ? FilterAckRecordNumbers(recordNumbers, epoch) : recordNumbers;
						ackListener.ReceivedAck(ackRecordNumbers);
					}
				}
				return -1;
			}
		case ContentType.tls12_cid:
		default:
			return -1;
		}
		/*
		 * NOTE: If we receive any non-handshake data in the new epoch implies the peer has
		 * received our final flight.
		 *
		 * DTLS 1.2 only. In DTLS 1.3 it implies no such thing: a server may send application data before it
		 * has received the client's Finished (RFC 9147 5.8.1, "one side ... sending application data even
		 * though the other side has not received the first side's Finished message"), a client sends
		 * application data without waiting for the ACK of its Finished, and for twice the MSL the server MUST
		 * answer a retransmitted Finished with its ACK. So the retention ends with the retransmit timeout, or
		 * - on the side that sent the final flight - when the ACK arrives (see DTLS13FinalFlight).
		 */
		if (!m_inHandshake && null != m_retransmit && !dtls13) {
			this.m_retransmit = null;
			this.m_retransmitEpoch = null;
			this.retransmitEpochPlaintext = null;
			this.retransmitTimeout = null;
		}
		this.m_lastReceivedEpoch = epoch;
		// NOTE: Internal error implies getReceiveLimit() was not used to allocate result space
		if (decoded.len > len) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		JavaSystem.Arraycopy(decoded.buf, decoded.off, buf, off, decoded.len);
		return decoded.len;
	}

	/// <summary>
	/// RFC 9147 4. Process a DTLSCiphertext record (unified header). Invalid records are silently discarded
	/// (RFC 9147 4.5.2), with the same internal_error exception as the legacy path.
	/// </summary>
	private int ProcessDTLS13Record(int received, byte[] record, byte[] buf, int off, int len, IDtlsRecordCallback recordCallback) {
		int firstByte = record[0] & 0xFF;
		byte[] connectionID = m_context.SecurityParameters.ConnectionIDPeer;
		int connectionIDLength = null == connectionID ? 0 : connectionID.Length;
		// NOTE: Establish that the whole header is present before reading any of it
		int headerLength = Dtls13UnifiedHeader.GetHeaderLength(firstByte, connectionIDLength);
		if (received < headerLength + Dtls13UnifiedHeader.MIN_CIPHERTEXT_LENGTH) {
			return -1;
		}
		if (Dtls13UnifiedHeader.HasConnectionID(firstByte)) {
			if (connectionIDLength == 0 || !Arrays.ConstantTimeAreEqual(connectionIDLength, connectionID, 0, record, 1)) {
				return -1;
			}
		}
		else if (connectionIDLength != 0) {
			return -1;
		}
		int ciphertextLength;
		if (Dtls13UnifiedHeader.HasLength(firstByte)) {
			ciphertextLength = TlsUtilities.ReadUint16(record, headerLength - 2);
			if (received != headerLength + ciphertextLength) {
				return -1;
			}
		}
		else {
			ciphertextLength = received - headerLength;
		}
		if (ciphertextLength < Dtls13UnifiedHeader.MIN_CIPHERTEXT_LENGTH) {
			return -1;
		}
		/*
		 * RFC 9147 4.2.2. Only the low 2 epoch bits are on the wire, so a record can only be attributed to an
		 * epoch the record layer still holds, and where two held epochs alias on those bits it is the most
		 * recent of them that the record belongs to. The live read epoch slots are ordered most recent first,
		 * so the first match is that epoch.
		 */
		DtlsEpoch recordEpoch = ResolveReadEpochByHeaderBits(firstByte);
		if (null == recordEpoch) {
			return -1;
		}
		ITlsCipher recordCipher = recordEpoch.Cipher;
		if (!(recordCipher is ITlsDtls13Cipher)) {
			// A DTLSCiphertext record can only belong to a protected epoch; epoch 0 uses the null cipher.
			return -1;
		}
		ITlsDtls13Cipher cipher = (ITlsDtls13Cipher)recordCipher;
		DtlsReplayWindow replayWindow = recordEpoch.ReplayWindow;
		TlsDecodeResult decoded;
		long seq;
		try {
			cipher.DecryptDTLS13RecordNumber(record, 0, received);
			int seqNumOff = 1 + connectionIDLength;
			int seqBitCount = Dtls13UnifiedHeader.HasSeq16(firstByte) ? 16 : 8;
			int seqBits = seqBitCount == 16 ? TlsUtilities.ReadUint16(record, seqNumOff) : TlsUtilities.ReadUint8(record, seqNumOff);
			long expected = replayWindow.GetLatestConfirmedSeq() + 1;
			seq = Dtls13UnifiedHeader.ReconstructSequenceNumber(expected, seqBits, seqBitCount);
			decoded = cipher.DecodeDTLS13Ciphertext(seq, record, 0, headerLength, ciphertextLength);
		}
		catch (TlsFatalAlert fatalAlert) {
			// See processRecord: only an internal_error is propagated
			if (AlertDescription.internal_error == fatalAlert.AlertDescription) {
				throw fatalAlert;
			}
			return -1;
		}
		/*
		 * RFC 9147 4.5.1. "This check SHOULD happen after deprotecting the record; otherwise, the record
		 * discard might itself serve as a timing channel for the record number." The sequence number is
		 * encrypted in DTLS 1.3 (4.2.3), and a duplicate turned away before the AEAD would answer faster than
		 * a record that reaches it, which tells an observer where the window stands. So the duplicate is
		 * dropped here, having cost the same as any record that fails to deprotect, and before anything else
		 * happens on its account. DTLS 1.2 (processRecord) checks first, as RFC 6347 4.1.2.6 has it.
		 */
		if (replayWindow.ShouldDiscard(seq)) {
			return -1;
		}
		/*
		 * RFC 9147 8. "receivers MUST retain the pre-update keying material until receipt and successful
		 * decryption of a message using the new keys." A record has just decrypted at the current read epoch,
		 * so if that epoch is one a key update installed, this is that decryption and the epoch it superseded
		 * is released here - before the record is dispatched, so that a KeyUpdate arriving as the first thing
		 * at the new epoch finds the retained slot free and can install an epoch of its own.
		 *
		 * The release is placed on the decryption and nothing later: the RFC's trigger is successful
		 * decryption, and a record that decrypts but is then dropped for its length still proves the peer is
		 * writing under the new keys. It is not placed on an acknowledgement either - see
		 * releaseRetainedReadEpoch for why the two are not interchangeable.
		 */
		if (null != retainedReadEpoch && recordEpoch == m_readEpoch) {
			ReleaseRetainedReadEpoch();
		}
		if (decoded.len > this.m_plaintextLimit) {
			return -1;
		}
		if (decoded.len < 1 && decoded.contentType != ContentType.application_data) {
			return -1;
		}
		bool isLatestConfirmed = replayWindow.ReportAuthenticated(seq);
		if (recordCallback != null) {
			int flags = DtlsRecordFlags.None;
			if (recordEpoch == m_readEpoch && isLatestConfirmed) {
				flags |= DtlsRecordFlags.IsNewest;
			}
			if (Dtls13UnifiedHeader.HasConnectionID(firstByte)) {
				flags |= DtlsRecordFlags.UsesConnectionId;
			}
			recordCallback.RecordAccepted(flags);
		}
		if (ContentType.handshake == decoded.contentType) {
			this.lastReceivedRecordNumber = new DtlsRecordNumber(recordEpoch.Epoch, seq);
		}
		return ProcessDecodedRecord(decoded, recordEpoch.Epoch, buf, off, len);
	}

	/// <summary>
	/// RFC 9147 7. "During the handshake, ACK records MUST be sent with an epoch which is equal to or higher
	/// than the record which is being acknowledged", so a record number naming an epoch above the one that
	/// carried the ACK is discarded.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Without this an off-path attacker who can spoof the peer's address has a blind denial of service:
	/// epoch 0 is unauthenticated (a fragmented ClientHello has to be acknowledgeable there) and DTLS
	/// sequence numbers start at 0 and are predictable, so a forged plaintext ACK listing the protected
	/// epochs would retire handshake fragments that were never delivered. Retransmission then writes
	/// nothing and the handshake stalls until it times out.
	/// </para>
	/// <para>
	/// That threat is what bounds where this is applied. The quoted rule is explicitly a handshake-time one -
	/// after the handshake the RFC says only "use the highest available sending epoch", with no floor - and a
	/// peer that has updated its sending keys while we have not is below the epoch of the very KeyUpdate it
	/// is acknowledging. So the caller applies this during the handshake, and afterwards only to an ACK that
	/// arrived at epoch 0, which is the only epoch an attacker can write at. An ACK at a protected epoch
	/// decrypted under keys only the peer holds, so there is nothing left to filter for.
	/// </para>
	/// An ACK all of whose record numbers are filtered out is still delivered: an empty ACK is meaningful.
	/// </remarks>
	private static Vector<object> FilterAckRecordNumbers(Vector<object> recordNumbers, int epoch) {
		Vector<object> result = new Vector<object>(recordNumbers.Size());
		for (int i = 0; i < recordNumbers.Size(); ++i) {
			DtlsRecordNumber recordNumber = (DtlsRecordNumber)recordNumbers.ElementAt(i);
			/*
			 * A forged epoch at or above 2^63 decodes to a negative long, which would otherwise slip past
			 * an upper-bound-only test; require a real epoch so the filter's invariant holds exactly.
			 */
			if (recordNumber.GetEpoch() >= 0 && recordNumber.GetEpoch() <= epoch) {
				result.AddElement(recordNumber);
			}
		}
		return result;
	}

	private int ReceivePendingRecord(byte[] buf, int off, int len) {
		//        assert recordQueue.available() > 0;
		int recordLength = RecordHeaderLength;
		int firstByte = m_recordQueue.ReadUint8(0);
		if (dtls13 && Dtls13UnifiedHeader.IsCiphertextRecord(firstByte)) {
			/*
			 * Peek exactly the header the first byte announces (RFC 9147 4), so that a peer connection ID of
			 * any length (RFC 9146 permits up to 255 bytes) still leaves the length field within the peek; a
			 * fixed-size peek shorter than the header made every record after the first in a datagram look
			 * truncated, and the whole queue was discarded with it.
			 */
			int available = m_recordQueue.Available;
			int headerLength = Dtls13UnifiedHeader.GetHeaderLength(firstByte, GetConnectionIDPeerLength());
			byte[] head = new byte[JavaMath.Min(available, headerLength)];
			m_recordQueue.Read(head, 0, head.Length, 0);
			recordLength = GetDTLS13RecordLength(head, 0, head.Length);
			if (RECORD_LENGTH_REST_OF_DATAGRAM == recordLength) {
				recordLength = available;
			}
			else if (recordLength < 0) {
				m_recordQueue.RemoveData(available);
				return -1;
			}
		}
		else if (m_recordQueue.Available >= recordLength) {
			int epoch = m_recordQueue.ReadUint16(3);
			DtlsEpoch recordEpoch = null;
			if (epoch == m_readEpoch.Epoch) {
				recordEpoch = m_readEpoch;
			}
			else if (null != m_retransmitEpoch && epoch == m_retransmitEpoch.Epoch) {
				recordEpoch = m_retransmitEpoch;
			}
			else if (m_inHandshake && epoch == m_currentEpoch.Epoch) {
				recordEpoch = m_currentEpoch;
			}
			else if (null != retransmitEpochPlaintext && epoch == retransmitEpochPlaintext.Epoch) {
				recordEpoch = retransmitEpochPlaintext;
			}
			if (null == recordEpoch) {
				m_recordQueue.RemoveData(m_recordQueue.Available);
				return -1;
			}
			recordLength = recordEpoch.RecordHeaderLengthRead;
			if (m_recordQueue.Available >= recordLength) {
				int fragmentLength = m_recordQueue.ReadUint16(recordLength - 2);
				recordLength += fragmentLength;
			}
		}
		int received = JavaMath.Min(m_recordQueue.Available, recordLength);
		m_recordQueue.RemoveData(buf, off, received, 0);
		return received;
	}

	/// <summary>
	/// RFC 9147 4. Length of the DTLS 1.3 ciphertext record at the start of buf[off..off + available), or -1 if
	/// it cannot be determined. A record without the L bit consumes the rest of the datagram, which is reported
	/// as <c>RECORD_LENGTH_REST_OF_DATAGRAM</c> because 'available' may be only a peek window rather than the
	/// true remaining length; the caller substitutes the length it knows.
	/// </summary>
	private int GetDTLS13RecordLength(byte[] buf, int off, int available) {
		int firstByte = buf[off] & 0xFF;
		int connectionIDLength = GetConnectionIDPeerLength();
		if (connectionIDLength == 0 && Dtls13UnifiedHeader.HasConnectionID(firstByte)) {
			/*
			 * No connection ID was negotiated, so the length of the one this record claims to carry is
			 * unknown and the record cannot be delimited; nothing after it in the datagram can be either.
			 */
			return -1;
		}
		int headerLength = Dtls13UnifiedHeader.GetHeaderLength(firstByte, connectionIDLength);
		if (available < headerLength) {
			return -1;
		}
		if (!Dtls13UnifiedHeader.HasLength(firstByte)) {
			return RECORD_LENGTH_REST_OF_DATAGRAM;
		}
		return headerLength + TlsUtilities.ReadUint16(buf, off + headerLength - 2);
	}

	/// <summary>
	/// The length of the connection ID the peer puts on its records (RFC 9146), or 0 if none was negotiated.
	/// </summary>
	private int GetConnectionIDPeerLength() {
		byte[] connectionID = m_context.SecurityParameters.ConnectionIDPeer;
		return null == connectionID ? 0 : connectionID.Length;
	}

	private int ReceiveRecord(byte[] buf, int off, int len, int waitMillis) {
		if (m_recordQueue.Available > 0) {
			return ReceivePendingRecord(buf, off, len);
		}
		int received = ReceiveDatagram(buf, off, len, waitMillis);
		if (dtls13 && received >= 1 && Dtls13UnifiedHeader.IsCiphertextRecord(buf[off] & 0xFF)) {
			this.m_inConnection = true;
			int recordLength = GetDTLS13RecordLength(buf, off, received);
			if (RECORD_LENGTH_REST_OF_DATAGRAM == recordLength) {
				recordLength = received;
			}
			else if (recordLength < 0) {
				return -1;
			}
			if (received > recordLength) {
				m_recordQueue.AddData(buf, off + recordLength, received - recordLength);
				received = recordLength;
			}
			return received;
		}
		if (received >= RecordHeaderLength) {
			this.m_inConnection = true;
			int epoch = TlsUtilities.ReadUint16(buf, off + 3);
			DtlsEpoch recordEpoch = null;
			if (epoch == m_readEpoch.Epoch) {
				recordEpoch = m_readEpoch;
			}
			else if (null != m_retransmitEpoch && epoch == m_retransmitEpoch.Epoch) {
				recordEpoch = m_retransmitEpoch;
			}
			else if (m_inHandshake && epoch == m_currentEpoch.Epoch) {
				recordEpoch = m_currentEpoch;
			}
			else if (null != retransmitEpochPlaintext && epoch == retransmitEpochPlaintext.Epoch) {
				recordEpoch = retransmitEpochPlaintext;
			}
			if (null == recordEpoch) {
				return -1;
			}
			int recordHeaderLength = recordEpoch.RecordHeaderLengthRead;
			if (received >= recordHeaderLength) {
				int fragmentLength = TlsUtilities.ReadUint16(buf, off + recordHeaderLength - 2);
				int recordLength = recordHeaderLength + fragmentLength;
				if (received > recordLength) {
					m_recordQueue.AddData(buf, off + recordLength, received - recordLength);
					received = recordLength;
				}
			}
		}
		return received;
	}

	private void ResetHeartbeat() {
		this.m_heartbeatInFlight = null;
		this.m_heartbeatResendMillis = -1;
		this.m_heartbeatResendTimeout = null;
		this.m_heartbeatTimeout = new Timeout(m_heartbeat.IdleMillis);
	}

	private void SendHeartbeatMessage(HeartbeatMessage heartbeatMessage) {
		ByteArrayOutputStream output = new ByteArrayOutputStream();
		heartbeatMessage.Encode(output);
		byte[] buf = output.ToByteArray();
		SendRecord(ContentType.heartbeat, buf, 0, buf.Length);
	}

	/*
	 * Currently uses synchronization to ensure heartbeat sends and application data sends don't
	 * interfere with each other. It may be overly cautious; the sequence number allocation is
	 * atomic, and if we synchronize only on the datagram send instead, then the only effect should
	 * be possible reordering of records (which might surprise a reliable transport implementation).
	 */
	internal virtual void SetAckListener(IDtlsAckListener ackListener) {
		this.ackListener = ackListener;
	}

	/// <summary>RFC 9147 7. Send an ACK covering the given record numbers.</summary>
	/// <returns>the record number the ACK was sent in, or null if no ACK was sent.</returns>
	/// <remarks>
	/// <para>
	/// The section has two rules, and which one applies turns on whether the handshake is still running.
	/// "During the handshake, ACK records MUST be sent with an epoch which is equal to or higher than the
	/// record which is being acknowledged." Our write epoch may still be below that - the read and write
	/// epochs are installed by separate calls - so it is checked against the highest epoch named, and if it
	/// is below, no ACK is sent. Emitting one anyway would both violate that requirement and hand the record
	/// numbers of protected records to a passive observer; the only cost of withholding it is a
	/// retransmission, which the handshake's own timer will produce.
	/// </para>
	/// <para>
	/// "After the handshake, implementations MUST use the highest available sending epoch" - and that is the
	/// whole rule, with no floor set by the record being acknowledged. The distinction is not cosmetic. The
	/// two directions' epochs advance on their own key updates, so a peer that has updated its sending keys
	/// while we have not is acknowledged from below its epoch, and it is precisely its KeyUpdate - a message
	/// whose entire state machine is "wait for an ACK and retransmit" (RFC 9147 5.8.4) - that arrives there.
	/// Applying the handshake-time floor after the handshake would leave that KeyUpdate unacknowledged and
	/// the peer retransmitting it for as long as its state machine runs.
	/// </para>
	/// </remarks>
	internal virtual DtlsRecordNumber SendAck(Vector<object> recordNumbers) {
		if (!dtls13) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (m_inHandshake) {
			long maxEpoch = 0;
			for (int i = 0; i < recordNumbers.Size(); ++i) {
				long recordEpoch = ((DtlsRecordNumber)recordNumbers.ElementAt(i)).GetEpoch();
				if (recordEpoch > maxEpoch) {
					maxEpoch = recordEpoch;
				}
			}
			if (m_writeEpoch.Epoch < maxEpoch) {
				/*
				 * Nothing is sent, but nothing is lost either: the caller keeps its list for the next ACK.
				 * Both directions move to the handshake epoch together, and a record cannot be accepted
				 * before it can be decrypted, so the write epoch is in practice never below any record
				 * number here and this is unreachable with the current epoch model.
				 *
				 * TODO[dtls13] After the epoch rework, acknowledge the records at or below the write epoch
				 * rather than none: an ACK of the epoch-0 ServerHello alone is legal from epoch 0, and the
				 * RFC's own example has the client wait only for the records it cannot yet acknowledge.
				 */
				return null;
			}
		}
		// RFC 9147 7. "in numerically increasing order"
		byte[] body = DtlsAck.Encode(DtlsAck.Sort(recordNumbers));
		return SendRecord(ContentType.ack, body, 0, body.Length);
	}

	internal virtual DtlsRecordNumber SendRecordForTest(short contentType, byte[] buf, int off, int len) {
		return SendRecord(contentType, buf, off, len);
	}

	/// <summary>
	/// Advance the write epoch's sequence number, so that a test can reach the automatic key update threshold
	/// of <c>needsKeyUpdate()</c> through its own code path instead of sending a million records.
	/// </summary>
	internal virtual void SetWriteEpochSequenceNumberForTest(long sequenceNumber) {
		m_writeEpoch.SetSequenceNumber(sequenceNumber);
	}

	/// <summary>
	/// Bring the RFC 9147 5.8.1 retransmit timeout forward so that the next <see cref="DtlsRecordLayer.Receive"/> expires it
	/// through its own code path, instead of a test having to wait twice the MSL for it.
	/// </summary>
	internal virtual void ExpireRetransmitTimeoutForTest() {
		if (null != retransmitTimeout) {
			this.retransmitTimeout = new Timeout(0);
		}
	}

	/// <summary>
	/// RFC 9147 5.8.1. DTLS 1.3 only: retransmit a handshake record under the epoch it was first sent at, rather
	/// than under the current write epoch. A DTLS 1.3 flight straddles an epoch change - the ServerHello is
	/// plaintext at epoch 0 while the rest of the server's flight is protected at the handshake epoch - and a
	/// peer discards a handshake message that arrives at the wrong epoch (RFC 9147 6.1). After the handshake
	/// has completed, our own last flight must likewise still go out at the handshake epoch, which is the only
	/// epoch a peer that is still retransmitting can read.
	/// </summary>
	/// <returns>the record number used, never null.</returns>
	/// <exception cref="TlsFatalAlert">
	/// if the record cannot be written at that epoch - because the connection is not DTLS
	///             1.3, because the epoch is no longer held, or because the record layer has no write version
	///             yet. Each of those would silently truncate the retransmitted flight into one the peer can
	///             never answer, leaving only a handshake timeout to diagnose it, so it is raised here instead.
	/// </exception>
	/// <remarks>
	/// The write epoch is never changed by this, so application data continues at the application epoch.
	/// </remarks>
	internal virtual DtlsRecordNumber SendHandshakeRecordAtEpoch(int epoch, byte[] buf, int off, int len) {
		DtlsEpoch recordEpoch = GetEpochForRetransmit(epoch);
		if (!dtls13 || null == recordEpoch) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		DtlsRecordNumber recordNumber = SendRecord(recordEpoch, ContentType.handshake, buf, off, len);
		if (null == recordNumber) {
			// NOTE: sendRecord only declines a record before a write version is known, i.e. before ClientHello
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return recordNumber;
	}

	/// <summary>
	/// RFC 9147 5.8.1. Whether <c>sendHandshakeRecordAtEpoch(int, byte[], int, int)</c> could still write at
	/// the given epoch, i.e. whether the record layer still holds it. The final-flight state machine asks
	/// before each retransmission, because the handshake epoch is dropped after twice the MSL and a write at a
	/// dropped epoch is an error, whereas a flight the peer has not acknowledged by then is simply abandoned.
	/// </summary>
	internal virtual bool IsEpochHeldForRetransmit(int epoch) {
		return dtls13 && null != GetEpochForRetransmit(epoch);
	}

	private DtlsEpoch GetEpochForRetransmit(int epoch) {
		if (epoch < 0) {
			return null;
		}
		if (m_writeEpoch.Epoch == epoch) {
			return m_writeEpoch;
		}
		/*
		 * The read side resolves through these same slots in the same order (see getLiveReadEpoch), so the two
		 * directions cannot disagree about which epochs are held: whatever has been released is resolvable by
		 * neither. The match is on the full epoch number rather than the low bits, so the order does not
		 * change which epoch is found here.
		 *
		 * One exception, and it is not symmetric: an epoch built from the PEER's updated traffic secret
		 * (DTLSEpoch.isPeerKeyed, set only by updatePeerReadEpoch) may be read at and must never be written
		 * at. Its encrypt side is NOT the peer's - TlsUtils.initCipher keys both directions, the decrypt side
		 * from the peer's traffic secret and the encrypt side from the local one, and updatePeerReadEpoch
		 * updates only the peer's secret - so that epoch's encryptor is keyed from the local secret as it
		 * stands, which is the current write epoch's key, or the pending write epoch's if a KeyUpdate of ours
		 * is already outstanding. Its sequence number counter starts again at zero either way. Writing at it
		 * would therefore put records on the wire under the SAME AEAD key as another epoch, at nonces that
		 * epoch has used or will use, and a peer would read them perfectly well. See DTLSEpoch.peerKeyed for
		 * why that is worse than a decryption failure would be.
		 *
		 * Before post-handshake key updates every held epoch was one both directions shared, so this could not
		 * arise; once the read side advances on its own it can, and the epoch numbers of the two directions
		 * coincide often enough (both start from the application epoch and advance by one) that it would arise
		 * by number collision rather than by anything obviously wrong.
		 */
		for (int i = 0; i < LIVE_READ_EPOCH_SLOTS; ++i) {
			DtlsEpoch liveReadEpoch = GetLiveReadEpoch(i);
			if (null != liveReadEpoch && liveReadEpoch.Epoch == epoch && !liveReadEpoch.IsPeerKeyed()) {
				return liveReadEpoch;
			}
		}
		if (m_currentEpoch.Epoch == epoch) {
			return m_currentEpoch;
		}
		if (null != retiredEpoch && retiredEpoch.Epoch == epoch) {
			return retiredEpoch;
		}
		/*
		 * Epoch 0 is resolvable for writing whether or not it is retained for reading: only the client
		 * retains it for reading (see retransmitEpochPlaintext), while either side may have to write at it.
		 */
		if (plaintextEpoch.Epoch == epoch) {
			return plaintextEpoch;
		}
		return null;
	}

	private DtlsRecordNumber SendRecord(short contentType, byte[] buf, int off, int len) {
		return SendRecord(null, contentType, buf, off, len);
	}

	private DtlsRecordNumber SendRecord(DtlsEpoch epoch, short contentType, byte[] buf, int off, int len) {
		// Never send anything until a valid ClientHello has been received
		if (m_writeVersion == null) {
			return null;
		}
		if (len > this.m_plaintextLimit) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * RFC 5246 6.2.1 Implementations MUST NOT send zero-length fragments of Handshake, Alert,
		 * or ChangeCipherSpec content types.
		 */
		if (len < 1 && contentType != ContentType.application_data) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		lock (m_writeLock) {
			DtlsEpoch recordEpoch = null != epoch ? epoch : m_writeEpoch;
			if (dtls13 && recordEpoch.Epoch > 0) {
				return SendDTLS13Record(recordEpoch, contentType, buf, off, len);
			}
			int recordEpochNumber = recordEpoch.Epoch;
			long recordSequenceNumber = recordEpoch.AllocateSequenceNumber();
			long macSequenceNumber = GetMacSequenceNumber(recordEpochNumber, recordSequenceNumber);
			ProtocolVersion recordVersion = m_writeVersion;
			int recordHeaderLength = recordEpoch.RecordHeaderLengthWrite;
			TlsEncodeResult encoded = recordEpoch.Cipher.EncodePlaintext(macSequenceNumber, contentType, recordVersion, recordHeaderLength, buf, off, len);
			int ciphertextLength = encoded.len - recordHeaderLength;
			TlsUtilities.CheckUint16(ciphertextLength);
			TlsUtilities.WriteUint8(encoded.recordType, encoded.buf, encoded.off + 0);
			TlsUtilities.WriteVersion(recordVersion, encoded.buf, encoded.off + 1);
			TlsUtilities.WriteUint16(recordEpochNumber, encoded.buf, encoded.off + 3);
			TlsUtilities.WriteUint48(recordSequenceNumber, encoded.buf, encoded.off + 5);
			if (recordHeaderLength > RecordHeaderLength) {
				byte[] connectionID = m_context.SecurityParameters.ConnectionIDLocal;
				JavaSystem.Arraycopy(connectionID, 0, encoded.buf, encoded.off + 11, connectionID.Length);
			}
			TlsUtilities.WriteUint16(ciphertextLength, encoded.buf, encoded.off + (recordHeaderLength - 2));
			EmitRecord(contentType, encoded.buf, encoded.off, encoded.len);
			return new DtlsRecordNumber(recordEpochNumber, recordSequenceNumber);
		}
	}

	private DtlsRecordNumber SendDTLS13Record(DtlsEpoch recordEpoch, short contentType, byte[] buf, int off, int len) {
		int recordEpochNumber = recordEpoch.Epoch;
		long recordSequenceNumber = recordEpoch.AllocateSequenceNumber();
		byte[] connectionID = m_context.SecurityParameters.ConnectionIDLocal;
		int connectionIDLength = null == connectionID ? 0 : connectionID.Length;
		byte[] header = new byte[Dtls13UnifiedHeader.GetWriteHeaderLength(connectionIDLength)];
		int headerLength = Dtls13UnifiedHeader.WriteHeader(recordEpochNumber, recordSequenceNumber, connectionID, header, 0);
		// NOTE: initPendingEpoch checked this for every DTLS 1.3 epoch
		ITlsDtls13Cipher cipher = (ITlsDtls13Cipher)recordEpoch.Cipher;
		TlsEncodeResult encoded = cipher.EncodeDTLS13Plaintext(recordSequenceNumber, contentType, header, 0, headerLength, buf, off, len);
		EmitRecord(contentType, encoded.buf, encoded.off, encoded.len);
		return new DtlsRecordNumber(recordEpochNumber, recordSequenceNumber);
	}

	/// <summary>
	/// github #1487. Begin coalescing handshake records into datagrams. Records written until
	/// <c>endFlight()</c> are packed into as few datagrams as the send limit allows, rather than one
	/// datagram each. A peer that opts out (<see cref="ITlsPeer.AllowRecordPacking"/>) leaves the flight closed, so
	/// every record goes out on its own as before.
	/// </summary>
	internal virtual void BeginFlight() {
		lock (m_writeLock) {
			if (inFlight || !m_peer.AllowRecordPacking()) {
				return;
			}
			int sendLimit = m_transport.SendLimit;
			if (null == flightBuffer || flightBuffer.Length < sendLimit) {
				flightBuffer = new byte[sendLimit];
			}
			flightSendLimit = sendLimit;
			flightBufferPos = 0;
			inFlight = true;
		}
	}

	/// <summary>github #1487. Flush any partially filled datagram and stop coalescing.</summary>
	internal virtual void EndFlight() {
		lock (m_writeLock) {
			if (!inFlight) {
				return;
			}
			FlushFlightBuffer();
			inFlight = false;
		}
	}

	/// <summary>
	/// Emit one encoded record: append it to the current datagram while a flight is open and the record is
	/// a handshake record, otherwise send it on its own. Caller holds 'writeLock'.
	/// </summary>
	private void EmitRecord(short contentType, byte[] buf, int off, int len) {
		/*
		 * github #1487. Only handshake records are packed: alerts must not sit in a buffer that a close
		 * could discard, and heartbeat or application-data sends can race a flight under 'writeLock'.
		 */
		if (!inFlight) {
			SendDatagram(m_transport, buf, off, len);
			return;
		}
		if (ContentType.handshake != contentType) {
			/*
			 * Preserve write order: anything buffered was written before this record, so it must reach the
			 * peer first. A change_cipher_spec that overtook the flight it belongs to would move the peer's
			 * read epoch ahead of records it has not seen yet.
			 */
			FlushFlightBuffer();
			SendDatagram(m_transport, buf, off, len);
			return;
		}
		if (len > flightSendLimit) {
			// Larger than the send limit: flush what we have and let it go out alone rather than drop it
			FlushFlightBuffer();
			SendDatagram(m_transport, buf, off, len);
			return;
		}
		if (flightBufferPos + len > flightSendLimit) {
			FlushFlightBuffer();
		}
		JavaSystem.Arraycopy(buf, off, flightBuffer, flightBufferPos, len);
		flightBufferPos += len;
	}

	/// <summary>Caller holds 'writeLock'.</summary>
	private void FlushFlightBuffer() {
		if (flightBufferPos > 0) {
			int len = flightBufferPos;
			flightBufferPos = 0;
			SendDatagram(m_transport, flightBuffer, 0, len);
		}
	}

	private static long GetMacSequenceNumber(int epoch, long sequence_number) {
		return ((epoch & 0xFFFFFFFFL) << 48) | sequence_number;
	}
}
