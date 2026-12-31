namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;

/// <summary>Interface describing a TLS server endpoint.</summary>
public partial interface ITlsServer : ITlsPeer {
	bool PreferLocalSupportedGroups() {
		throw new System.NotSupportedException();
	}

	void Init(ITlsServerContext context);

	/// <summary>
	/// Return the specified session, if available. Note that the peer's certificate
	/// chain for the session (if any) may need to be periodically revalidated.
	/// </summary>
	/// <param name="sessionID">the ID of the session to resume.</param>
	/// <returns>A <see cref="TlsSession"/> with the specified session ID, or null.</returns>
	/// <seealso cref="SessionParameters.PeerCertificate"/>
	ITlsSession GetSessionToResume(byte[] sessionID);

	byte[] NewSessionID { get; }

	/// <summary>
	/// WARNING: EXPERIMENTAL FEATURE, UNSTABLE API
	///
	/// Return the <see cref="TlsPskExternal">external PSK</see> to select from the ClientHello. Note that this will only
	/// be called when TLS 1.3 or higher is amongst the offered protocol versions, and one or more PSKs are
	/// actually offered.
	/// </summary>
	/// <param name="identities">a <c>Vector</c> of <see cref="PskIdentity"/> instances.</param>
	/// <returns>
	/// the <see cref="TlsPskExternal"/> corresponding to the selected identity, or null to not select any.
	/// </returns>
	/// <remarks>
	/// Throws <c>IOException</c> if the handshake should be aborted. An implementation may throw a
	///             <see cref="TlsFatalAlert"/> to control the alert sent to the peer - e.g.
	///             <see cref="AlertDescription.unknown_psk_identity"/> when none of the offered identities is
	///             recognised, or <see cref="AlertDescription.decrypt_error"/> when an identity is recognised
	///             but is invalid or expired (see RFC 8446 6.2). Returning null instead leaves PSK
	///             unselected without aborting.
	/// </remarks>
	ITlsPskExternal GetExternalPsk(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.PskIdentity> identities);

	void NotifySession(ITlsSession session);

	void NotifyClientVersion(ProtocolVersion clientVersion);

	void NotifyFallback(bool isFallback);

	void NotifyOfferedCipherSuites(int[] offeredCipherSuites);

	// Hashtable is (Integer -> byte[])
	void ProcessClientExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> clientExtensions) {
	}

	ProtocolVersion ServerVersion { get; }

	int[] SupportedGroups { get; }

	int SelectedCipherSuite { get; }

	// Hashtable is (Integer -> byte[])
	System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> ServerExtensions { get; }

	// Hashtable is (Integer -> byte[])
	void GetServerExtensionsForConnection(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
	}

	// Vector is (SupplementalDataEntry)
	System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> ServerSupplementalData { get; }

	/// <summary>
	/// Return server credentials to use. The returned value may be null, or else it MUST implement
	/// exactly one of <see cref="TlsCredentialedAgreement"/>, <see cref="TlsCredentialedDecryptor"/>, or
	/// <see cref="TlsCredentialedSigner"/>, depending on the key exchange that was negotiated.
	/// </summary>
	/// <value>a TlsCredentials object or null for anonymous key exchanges</value>
	/// <remarks>Throws <c>IOException</c></remarks>
	ITlsCredentials Credentials { get; }

	/// <summary>
	/// This method will be called (only) if <see cref="SecurityParameters.StatusRequestVersion"/> is
	/// non-zero, meaning the client asked for a stapled response and the server undertook to answer:
	/// up to (D)TLS 1.2, that it echoed an extension of type "status_request" (RFC 6066 sec. 8.
	/// Certificate Status Request) or "status_request_v2" (RFC 6961 sec. 2.2. Multiple
	/// Certificate Status Request Record) with empty "extension_data" in the extended server
	/// hello; in TLS 1.3, simply that the client offered "status_request".
	/// </summary>
	/// <value>A <see cref="CertificateStatus"/> to be sent to the client (or null for none).</value>
	/// <remarks>
	/// <para>
	/// The status request version says which of the two shapes the client will accept; returning
	/// the other one is a fatal alert at the client:
	/// </para><list type="bullet">
	/// <item><description>1 – "status_request". Return a <see cref="CertificateStatusType.ocsp"/> status
	/// carrying a single response, for the end-entity certificate.</description></item>
	/// <item><description>2 – "status_request_v2" was echoed. Return a
	/// <see cref="CertificateStatusType.ocsp_multi"/> status carrying one entry per certificate in the
	/// chain that was sent, in the same order, with a null entry wherever no response is
	/// available.</description></item>
	/// </list>
	/// Whether either extension is echoed at all up to (D)TLS 1.2 is decided by
	/// <see cref="AbstractTlsServer.AllowCertificateStatus"/> (defaults to true) and
	/// <see cref="AbstractTlsServer.AllowMultiCertStatus"/> (defaults to false).
	/// <para>
	/// How the returned status reaches the client depends on the negotiated version. Up to (D)TLS 1.2
	/// it is sent as a handshake message of type "certificate_status", for the whole chain at once. In
	/// TLS 1.3 there is no such message: the response travels in a "status_request" extension of the
	/// <see cref="CertificateEntry"/> containing the certificate it answers for (RFC 8446
	/// sec. 4.4.2.1), and the protocol distributes what this callback returns across those
	/// entries - an <see cref="CertificateStatusType.ocsp"/> status answering for the end-entity
	/// certificate, an <see cref="CertificateStatusType.ocsp_multi"/> status answering positionally, entry
	/// <c>i</c> of its list for certificate <c>i</c> of the chain. So a TLS 1.3 server with
	/// a response for more than the end-entity certificate returns the ocsp_multi shape even though
	/// the status request version is 1. An entry the server has itself given a "status_request"
	/// extension - by attaching it to the <see cref="Certificate"/> its credentials supply, which was
	/// previously the only way to staple in TLS 1.3 - is left as it stands.
	/// </para><para>
	/// <c>OCSPStaplingServerExample</c> in the misc module is a worked example.</para><para>Throws <c>IOException</c> </para>
	/// </remarks>
	CertificateStatus CertificateStatus { get; }

	CertificateRequest CertificateRequest { get; }

	ITlsPskIdentityManager PskIdentityManager { get; }

	TlsSrpLoginParameters SrpLoginParameters { get; }

	TlsDHConfig DHConfig { get; }

	TlsECConfig ECDHConfig { get; }

	// Vector is (SupplementalDataEntry)
	void ProcessClientSupplementalData(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> clientSupplementalData);

	/// <summary>
	/// Called by the protocol handler to report the client certificate, only if
	/// <see cref="ITlsServer.CertificateRequest"/> returned non-null.
	///
	/// Note: this method is responsible for certificate verification and validation.
	/// </summary>
	/// <param name="clientCertificate">the effective client certificate (may be an empty chain).</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	void NotifyClientCertificate(Certificate clientCertificate);

	/// <summary>RFC 5077 3.3. NewSessionTicket Handshake Message.</summary>
	/// <value>The ticket.</value>
	/// <remarks>
	/// <para>
	/// This method will be called (only) if a NewSessionTicket extension was sent by the server. See
	/// RFC 5077 4. Recommended Ticket Construction for recommended format and protection.</para><para>Throws <c>IOException</c> </para>
	/// </remarks>
	NewSessionTicket NewSessionTicket { get; }
}
