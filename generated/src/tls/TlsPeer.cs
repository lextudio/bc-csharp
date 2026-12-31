namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

/// <summary>Base interface for a (D)TLS endpoint.</summary>
public partial interface ITlsPeer {
	ITlsCrypto Crypto { get; }

	void NotifyCloseHandle(ITlsCloseable closehandle);

	void Cancel();

	ProtocolVersion[] ProtocolVersions { get; }

	int[] CipherSuites { get; }

	/// <summary>Notifies the peer that a new handshake is about to begin.</summary>
	void NotifyHandshakeBeginning();

	/// <summary>
	/// NOTE: Respected by the DTLS protocols, by the blocking <see cref="TlsClientProtocol"/> /
	/// <see cref="TlsServerProtocol"/> stream API, and by the (BC)JSSE provider for blocking sockets (see
	/// the <c>org.bouncycastle.jsse.handshakeTimeoutMillis</c> system property). The stream API
	/// enforces it at record boundaries: a caller-supplied <c>java.io.InputStream</c> has no
	/// timed-read primitive, so a peer that stalls part way through a record blocks in the read
	/// itself, where only the transport's own read timeout can intervene - the (BC)JSSE provider
	/// supplies one for blocking sockets by shrinking SO_TIMEOUT to the remaining handshake budget.
	/// The non-blocking API is driven by the caller's own I/O loop, which is where a deadline for it
	/// belongs.
	/// </summary>
	/// <returns>the handshake timeout, in milliseconds.</returns>
	/// <remarks>
	/// Specify the timeout, in milliseconds, to use for the complete handshake process. Negative
	/// values are not allowed. A timeout of zero means an infinite timeout (i.e. the handshake will
	/// never time out).
	/// </remarks>
	int GetHandshakeTimeoutMillis();

	/// <summary>NOTE: Currently only respected by DTLS protocols.</summary>
	/// <returns>the handshake resend time, in milliseconds.</returns>
	/// <remarks>Specify the time, in milliseconds, after which a handshake packet is resent.</remarks>
	int GetHandshakeResendTimeMillis() {
		throw new System.NotSupportedException();
	}

	/// <summary>NOTE: Currently only respected by DTLS protocols.</summary>
	/// <returns>
	/// <c>true</c> if records may share a datagram, or <c>false</c> to send each record in
	///         a datagram of its own.
	/// </returns>
	/// <remarks>
	/// Whether more than one record may be placed in a datagram (RFC 9147 4.3). Allowed by default, which
	/// currently packs each handshake flight's records into as few datagrams as the transport's send limit
	/// allows. Returning <c>false</c> turns off whatever packing is done, so that every record is sent in
	/// a datagram of its own, as a <see cref="IDatagramTransport"/> whose receiver handles a single record at a time
	/// may need.
	/// </remarks>
	bool AllowRecordPacking() {
		throw new System.NotSupportedException();
	}

	bool AllowLegacyResumption();

	int MaxCertificateChainLength { get; }

	int MaxHandshakeMessageSize { get; }

	short[] PskKeyExchangeModes { get; }

	/// <summary>
	/// This option is provided as a last resort for interoperability with TLS peers that fail to
	/// correctly send a close_notify alert at end of stream. Implementations SHOULD return true;
	/// caution is advised if returning false without a full understanding of the implications.
	/// </summary>
	bool RequiresCloseNotify();

	/// <summary>
	/// This implementation supports RFC 7627 and will always negotiate the extended_master_secret
	/// extension where possible. When connecting to a peer that does not offer/accept this
	/// extension, it is recommended to abort the handshake. This option is provided for
	/// interoperability with legacy peers, although some TLS features will be disabled in that case
	/// (see RFC 7627 5.4).
	/// </summary>
	/// <returns>
	/// <c>true</c> if the handshake should be aborted when the peer does not negotiate
	///         the extended_master_secret extension, or <c>false</c> to support legacy
	///         interoperability.
	/// </returns>
	bool RequiresExtendedMasterSecret();

	/// <summary>
	/// Controls whether the protocol will check the 'signatureAlgorithm' of received certificates as
	/// specified in RFC 5246 7.4.2, 7.4.4, 7.4.6 and similar rules for earlier TLS versions. We
	/// recommend to enable these checks, but this option is provided for cases where the default
	/// checks are for some reason too strict.
	/// </summary>
	/// <returns>
	/// <c>true</c> if the 'signatureAlgorithm' of received certificates should be
	///         checked, or <c>false</c> to skip those checks.
	/// </returns>
	/// <remarks>
	/// Deprecated. No longer called by the protocol classes. Can call
	///             <see cref="TlsUtilities.CheckPeerSigAlgs"/> once a complete
	///             CertPath has been determined (i.e. as part of chain validation).
	/// </remarks>
	bool ShouldCheckSigAlgOfPeerCerts() {
		throw new System.NotSupportedException();
	}

	bool ShouldUseExtendedMasterSecret();

	/// <summary>
	/// See RFC 5246 6.2.3.2. Controls whether block cipher encryption may randomly add extra padding
	/// beyond the minimum. Note that in configurations where this is known to be potential security
	/// risk this setting will be ignored (and extended padding disabled). Extra padding is always
	/// supported when decrypting received records.
	/// </summary>
	/// <returns>
	/// <c>true</c> if random extra padding should be added during block cipher
	///         encryption, or <c>false</c> to always use the minimum amount of required
	///         padding.
	/// </returns>
	bool ShouldUseExtendedPadding();

	/// <summary>
	/// draft-mathewson-no-gmtunixtime-00 2. "If existing users of a TLS implementation may rely on
	/// gmt_unix_time containing the current time, we recommend that implementors MAY provide the
	/// ability to set gmt_unix_time as an option only, off by default."
	///
	/// NOTE: For a server that has negotiated TLS 1.3 (or later), or a client that has offered TLS
	/// 1.3 (or later), this is not called and gmt_unix_time is not used.
	/// </summary>
	/// <returns>
	/// <c>true</c> if the current time should be used in the gmt_unix_time field of
	///         Random, or <c>false</c> if gmt_unix_time should contain a cryptographically
	///         random value.
	/// </returns>
	bool ShouldUseGmtUnixTime();

	/// <summary>
	/// RFC 5746 3.4/3.6. In case this is false, peers may want to terminate the handshake instead of
	/// continuing; see Section 4.1/4.3 for discussion.
	///
	/// NOTE: TLS 1.3 forbids renegotiation, so this is never called when TLS 1.3 (or later) was
	/// negotiated.
	/// </summary>
	void NotifySecureRenegotiation(bool secureRenegotiation);

	ITlsKeyExchangeFactory KeyExchangeFactory { get; }

	/// <summary>This method will be called when an alert is raised by the protocol.</summary>
	/// <param name="alertLevel"><see cref="AlertLevel"/></param>
	/// <param name="alertDescription"><see cref="AlertDescription"/></param>
	/// <param name="message">A human-readable message explaining what caused this alert. May be null.</param>
	/// <param name="cause">The <c>Throwable</c> that caused this alert to be raised. May be null.</param>
	void NotifyAlertRaised(short alertLevel, short alertDescription, string message, System.Exception cause);

	/// <summary>This method will be called when an alert is received from the remote peer.</summary>
	/// <param name="alertLevel"><see cref="AlertLevel"/></param>
	/// <param name="alertDescription"><see cref="AlertDescription"/></param>
	void NotifyAlertReceived(short alertLevel, short alertDescription);

	/// <summary>Notifies the peer that the connection has been closed.</summary>
	void NotifyConnectionClosed() {
	}

	/// <summary>Notifies the peer that the handshake has been successfully completed.</summary>
	void NotifyHandshakeComplete();

	/// <summary>
	/// Return a <see cref="TlsHeartbeat"/> instance that will control the generation of heartbeats locally
	/// (if permitted by the remote peer), or null to not generate heartbeats. Heartbeats are
	/// described in RFC 6520.
	/// </summary>
	/// <value>an instance of <see cref="TlsHeartbeat"/>.</value>
	/// <seealso cref="DefaultTlsHeartbeat"/>
	ITlsHeartbeat Heartbeat { get; }

	/// <summary>
	/// Return the heartbeat mode applicable to the remote peer. Heartbeats are described in RFC
	/// 6520.
	/// </summary>
	/// <value>the <see cref="HeartbeatMode"/> value.</value>
	/// <remarks>See enumeration class <see cref="HeartbeatMode"/> for appropriate return values.</remarks>
	short HeartbeatPolicy { get; }

	/// <summary>
	/// WARNING: EXPERIMENTAL FEATURE
	///
	/// Return this peer's policy on renegotiation requests from the remote peer. This will be called
	/// only outside of ongoing handshakes, either when a remote server has sent a hello_request, or
	/// a remote client has sent a new ClientHello, and only when the requirements for secure
	/// renegotiation (including those of RFC 5746) have been met.
	/// </summary>
	/// <value>The <see cref="RenegotiationPolicy"/> constant corresponding to the desired policy.</value>
	/// <seealso cref="RenegotiationPolicy"/>
	int RenegotiationPolicy {
		get {
			throw new System.NotSupportedException();
		}
	}
}
