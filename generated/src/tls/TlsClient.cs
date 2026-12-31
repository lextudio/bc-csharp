namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface describing a TLS client endpoint.</summary>
public partial interface ITlsClient : ITlsPeer {
	void Init(ITlsClientContext context);

	/// <summary>
	/// Return the session this client wants to resume, if any. Note that the peer's certificate
	/// chain for the session (if any) may need to be periodically revalidated.
	/// </summary>
	/// <value>
	/// A <see cref="TlsSession"/> representing the resumable session to be used for this
	///         connection, or null to use a new session.
	/// </value>
	/// <seealso cref="SessionParameters.PeerCertificate"/>
	ITlsSession SessionToResume { get; }

	/// <summary>
	/// Return the <see cref="TlsPskExternal">external PSKs</see> to offer in the ClientHello.
	/// Note that this will only be called when TLS 1.3 or higher is amongst the
	/// offered protocol versions.
	/// </summary>
	/// <value>
	/// a <c>Vector</c> of <see cref="TlsPskExternal"/> instances, or null if none
	///         should be offered.
	/// </value>
	System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ITlsPskExternal> ExternalPsks { get; }

	bool IsFallback { get; }

	// Hashtable is (Integer -> byte[])
	System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> ClientExtensions { get; }

	/// <summary>
	/// If this client is offering TLS 1.3 or higher, this method may be called to determine for which
	/// groups a key share should be included in the initial ClientHello. Groups that were not included
	/// in the supported_groups extension (by <see cref="TlsClient.GetClientExtensions"/> will be ignored. The protocol
	/// will then add a suitable key_share extension to the ClientHello extensions.
	/// </summary>
	/// <value>a <c>Vector</c> of <see cref="NamedGroup">named group</see> values, possibly empty or null.</value>
	System.Collections.Generic.IList<System.Int32> EarlyKeyShareGroups { get; }

	bool ShouldUseCompatibilityMode() {
		throw new System.NotSupportedException();
	}

	void NotifyServerVersion(ProtocolVersion selectedVersion);

	/// <summary>
	/// Notifies the client of the session that will be offered in ClientHello for resumption, if any.
	/// This will be either the session returned from <see cref="ITlsClient.SessionToResume"/> or null if that
	/// session was unusable.
	///
	/// NOTE: the actual negotiated session_id is notified by <see cref="ITlsClient.NotifySessionID"/>.
	/// </summary>
	/// <param name="session">
	/// The <see cref="ITlsSession"/> representing the resumable session to
	///                be offered for this connection, or null if there is none.
	/// </param>
	/// <seealso cref="ITlsClient.NotifySessionID"/>
	void NotifySessionToResume(ITlsSession session);

	/// <summary>Notifies the client of the session_id sent in the ServerHello.</summary>
	/// <seealso cref="ITlsContext.Session"/>
	void NotifySessionID(byte[] sessionID);

	void NotifySelectedCipherSuite(int selectedCipherSuite);

	void NotifySelectedPsk(ITlsPsk selectedPSK);

	/// <summary>
	/// The TlsClientProtocol implementation validates that any server extensions received correspond
	/// to client extensions sent. If further processing of the server extensions is needed, it can
	/// be done in this callback.
	///
	/// NOTE: This is not called for session resumption handshakes.
	/// </summary>
	/// <param name="serverExtensions">(Integer -&gt; byte[])</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	void ProcessServerExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
	}

	// Vector is (SupplementalDataEntry)
	void ProcessServerSupplementalData(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> serverSupplementalData);

	ITlsPskIdentity PskIdentity { get; }

	ITlsSrpIdentity SrpIdentity { get; }

	ITlsDHGroupVerifier DHGroupVerifier { get; }

	ITlsSrpConfigVerifier SrpConfigVerifier { get; }

	ITlsAuthentication Authentication { get; }

	// Vector is (SupplementalDataEntry)
	System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> ClientSupplementalData { get; }

	/// <summary>RFC 5077 3.3. NewSessionTicket Handshake Message</summary>
	/// <param name="newSessionTicket">The ticket.</param>
	/// <remarks>
	/// <para>
	/// This method will be called (only) when a NewSessionTicket handshake message is received. The
	/// ticket is opaque to the client and clients MUST NOT examine the ticket under the assumption
	/// that it complies with e.g. RFC 5077 4. Recommended Ticket Construction.</para><para>Throws <c>IOException</c> </para>
	/// </remarks>
	void NotifyNewSessionTicket(NewSessionTicket newSessionTicket);
}
