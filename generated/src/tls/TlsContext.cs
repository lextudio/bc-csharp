namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.TlsNonceGenerator;

/*
 * Base interface for a TLS context implementation.
 */
public partial interface TlsContext {
	TlsCrypto Crypto { get; }

	TlsNonceGenerator NonceGenerator { get; }

	global::Org.BouncyCastle.Tls.SecurityParameters SecurityParameters { get; }

	global::Org.BouncyCastle.Tls.SecurityParameters GetSecurityParametersConnection() {
		throw new System.NotSupportedException();
	}

	global::Org.BouncyCastle.Tls.SecurityParameters GetSecurityParametersHandshake() {
		throw new System.NotSupportedException();
	}

	/*
	 * Return true if this context is for a server, false otherwise.
	 *
	 * @return true for a server based context, false for a client based one.
	 */
	bool IsServer { get; }

	ProtocolVersion[] ClientSupportedVersions { get; }

	ProtocolVersion ClientVersion { get; }

	ProtocolVersion RsaPreMasterSecretVersion { get; }

	ProtocolVersion ServerVersion { get; }

	/*
	 * Used to get the resumable session, if any, used by this connection. Only available after the
	 * handshake has successfully completed.
	 *
	 * @return A {@link TlsSession} representing the resumable session used by this connection, or
	 *         null if no resumable session available.
	 * @see TlsPeer#notifyHandshakeComplete()
	 */
	TlsSession ResumableSession { get; }

	/*
	 * Used to get the session information for this connection. Only available after the handshake
	 * has successfully completed. Use {@link TlsSession#isResumable()} to find out if the session
	 * is resumable.
	 *
	 * @return A {@link TlsSession} representing the session used by this connection.
	 * @see TlsPeer#notifyHandshakeComplete()
	 */
	TlsSession Session { get; }

	object UserObject { get; }

	void SetUserObject(object userObject) {
	}

	/*
	 * Export the value of the specified channel binding. Only available after the handshake has
	 * successfully completed.
	 *
	 * @param channelBinding
	 *            A {@link ChannelBinding} constant specifying the channel binding to export.
	 * @return A copy of the channel binding data as a byte[], or null if the binding could
	 *         not be determined.
	 */
	byte[] ExportChannelBinding(int channelBinding);

	/*
	 * Export (early data) keying material according to RFC 5705: "Keying Material Exporters for
	 * TLS", as updated for TLS 1.3 (RFC 8446). NOTE: for use in settings where an exporter is
	 * needed for 0-RTT data.
	 *
	 * @param asciiLabel
	 *            indicates which application will use the exported keys.
	 * @param context_value
	 *            allows the application using the exporter to mix its own data with the TLS PRF for
	 *            the exporter output.
	 * @param length
	 *            the number of bytes to generate.
	 * @return a pseudorandom bit string of 'length' bytes generated from the
	 *         (exporter_)master_secret.
	 */
	byte[] ExportEarlyKeyingMaterial(string asciiLabel, byte[] context_value, int length);

	/*
	 * Export keying material according to RFC 5705: "Keying Material Exporters for TLS", as updated
	 * for TLS 1.3 (RFC 8446) when negotiated.
	 *
	 * @param asciiLabel
	 *            indicates which application will use the exported keys.
	 * @param context_value
	 *            allows the application using the exporter to mix its own data with the TLS PRF for
	 *            the exporter output.
	 * @param length
	 *            the number of bytes to generate.
	 * @return a pseudorandom bit string of 'length' bytes generated from the
	 *         (exporter_)master_secret.
	 */
	byte[] ExportKeyingMaterial(string asciiLabel, byte[] context_value, int length);
}
