namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

/*
 * Base class for a TLS client.
 */
public abstract partial class AbstractTlsClient : AbstractTlsPeer, TlsClient {
	protected TlsClientContext m_context;

	protected ProtocolVersion[] m_protocolVersions;

	protected int[] m_cipherSuites;

	protected Vector<object> m_supportedGroups;

	protected Vector<object> m_supportedSignatureAlgorithms;

	protected Vector<object> m_supportedSignatureAlgorithmsCert;

	public AbstractTlsClient(TlsCrypto crypto) : base(crypto) {
	}

	protected virtual bool AllowUnexpectedServerExtension(int? extensionType, byte[] extensionData) {
		switch (extensionType.IntValue()) {
		case ExtensionType.supported_groups:
			/*
			 * Exception added based on field reports that some servers do send this, although the
			 * Supported Elliptic Curves Extension is clearly intended to be client-only. If
			 * present, we still require that it is a valid EllipticCurveList.
			 */
			TlsExtensionsUtilities.ReadSupportedGroupsExtension(extensionData);
			return true;
		case ExtensionType.ec_point_formats:
			/*
			 * Exception added based on field reports that some servers send this even when they
			 * didn't negotiate an ECC cipher suite. If present, we still require that it is a valid
			 * ECPointFormatList.
			 */
			TlsExtensionsUtilities.ReadSupportedPointFormatsExtension(extensionData);
			return true;
		default:
			return false;
		}
	}

	protected virtual System.Collections.Generic.IList<System.Int32> GetNamedGroupRoles() {
		Vector<object> namedGroupRoles = Org.BouncyCastle.Sharpen.NetCollections.From(TlsUtilities.GetNamedGroupRoles(GetCipherSuites()), (Vector<object>)null);
		Vector<object> sigAlgs = m_supportedSignatureAlgorithms;
		Vector<object> sigAlgsCert = m_supportedSignatureAlgorithmsCert;
		if ((null == sigAlgs || TlsUtilities.ContainsAnySignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(sigAlgs), SignatureAlgorithm.ecdsa)) || (null != sigAlgsCert && TlsUtilities.ContainsAnySignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(sigAlgsCert), SignatureAlgorithm.ecdsa))) {
			TlsUtilities.AddToSet(namedGroupRoles, NamedGroupRole.ecdsa);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(namedGroupRoles);
	}

	protected virtual void CheckForUnexpectedServerExtension(Hashtable<object, object> serverExtensions, int? extensionType) {
		byte[] extensionData = TlsUtilities.GetExtensionData(serverExtensions, extensionType);
		if (extensionData != null && !AllowUnexpectedServerExtension(extensionType, extensionData)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
	}

	/*
	 * RFC 9146 DTLS connection ID.
	 * <p/>
	 * The default {@link #getClientExtensions()} implementation calls this to get the connection_id extension the
	 * client will send. As future communication doesn't include the connection IDs length, this should either
	 * be fixed-length or include the connection ID's length. (see explanation in RFC 9146 4. "cid:")
	 * @return The connection ID to use.
	 */
	protected virtual byte[] GetNewConnectionID() {
		return null;
	}

	public virtual TlsPskIdentity GetPskIdentity() {
		return null;
	}

	public virtual TlsSrpIdentity GetSrpIdentity() {
		return null;
	}

	public virtual TlsDHGroupVerifier GetDHGroupVerifier() {
		return new DefaultTlsDHGroupVerifier();
	}

	public virtual TlsSrpConfigVerifier GetSrpConfigVerifier() {
		return new DefaultTlsSrpConfigVerifier();
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> GetCertificateAuthorities() {
		return null;
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> GetProtocolNames() {
		return null;
	}

	protected virtual CertificateStatusRequest GetCertificateStatusRequest() {
		return new CertificateStatusRequest(CertificateStatusType.ocsp, new OcspStatusRequest(null, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(null)));
	}

	/*
	 * @return a {@link Vector} of {@link CertificateStatusRequestItemV2} (or null).
	 */
	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2> GetMultiCertStatusRequest() {
		return null;
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> GetSniServerNames() {
		return null;
	}

	/*
	 * The default {@link #getClientExtensions()} implementation calls this to determine which named
	 * groups to include in the supported_groups extension for the ClientHello.
	 *
	 * @param namedGroupRoles
	 *            The {@link NamedGroupRole named group roles} for which there should be at
	 *            least one supported group. By default this is inferred from the offered cipher
	 *            suites and signature algorithms.
	 * @return a {@link Vector} of {@link Integer}. See {@link NamedGroup} for group constants.
	 */
	protected virtual System.Collections.Generic.IList<System.Int32> GetSupportedGroups(System.Collections.Generic.IList<System.Int32> namedGroupRoles) {
		Vector<object> namedGroupRoles_ = Org.BouncyCastle.Sharpen.NetCollections.From(namedGroupRoles, (Vector<object>)null);
		TlsCrypto crypto = Crypto;
		Vector<object> supportedGroups = new Vector<object>();
		if (namedGroupRoles_.Contains(Integers.ValueOf(NamedGroupRole.ecdh))) {
			TlsUtilities.AddIfSupported(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups), crypto, new int[] { NamedGroup.x25519, NamedGroup.x448 });
		}
		if (namedGroupRoles_.Contains(Integers.ValueOf(NamedGroupRole.ecdh)) || namedGroupRoles_.Contains(Integers.ValueOf(NamedGroupRole.ecdsa))) {
			TlsUtilities.AddIfSupported(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups), crypto, new int[] { NamedGroup.secp256r1, NamedGroup.secp384r1 });
		}
		if (namedGroupRoles_.Contains(Integers.ValueOf(NamedGroupRole.dh))) {
			TlsUtilities.AddIfSupported(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups), crypto, new int[] { NamedGroup.ffdhe2048, NamedGroup.ffdhe3072, NamedGroup.ffdhe4096 });
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups);
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(TlsUtilities.GetDefaultSupportedSignatureAlgorithms(m_context), (Vector<object>)null));
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithmsCert() {
		return null;
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TrustedAuthority> GetTrustedCAIndication() {
		return null;
	}

	protected virtual short[] GetAllowedClientCertificateTypes() {
		return null;
	}

	protected virtual short[] GetAllowedServerCertificateTypes() {
		return null;
	}

	public virtual void Init(TlsClientContext context) {
		this.m_context = context;
		this.m_protocolVersions = GetSupportedVersions();
		this.m_cipherSuites = GetSupportedCipherSuites();
	}

	public override ProtocolVersion[] GetProtocolVersions() {
		return m_protocolVersions;
	}

	public override int[] GetCipherSuites() {
		return m_cipherSuites;
	}

	public override void NotifyHandshakeBeginning() {
		base.NotifyHandshakeBeginning();
		this.m_supportedGroups = null;
		this.m_supportedSignatureAlgorithms = null;
		this.m_supportedSignatureAlgorithmsCert = null;
	}

	public virtual TlsSession GetSessionToResume() {
		return null;
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TlsPskExternal> GetExternalPsks() {
		return null;
	}

	public virtual bool IsFallback() {
		/*
		 * RFC 7507 4. The TLS_FALLBACK_SCSV cipher suite value is meant for use by clients that
		 * repeat a connection attempt with a downgraded protocol (perform a "fallback retry") in
		 * order to work around interoperability problems with legacy servers.
		 */
		return false;
	}

	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> GetClientExtensions() {
		Hashtable<object, object> clientExtensions = new Hashtable<object, object>();
		bool offeringTLSv13Plus = false;
		bool offeringPreTLSv13 = false;
		bool offeringDTLSv12 = false;
		{
			ProtocolVersion[] supportedVersions = GetProtocolVersions();
			for (int i = 0; i < supportedVersions.Length; ++i) {
				ProtocolVersion supportedVersion = supportedVersions[i];
				if (TlsUtilities.IsTlsV13(supportedVersion)) {
					offeringTLSv13Plus = true;
				}
				else {
					offeringPreTLSv13 = true;
				}
				offeringDTLSv12 |= ProtocolVersion.DTLSv12.Equals(supportedVersion);
			}
		}
		Vector<object> protocolNames = Org.BouncyCastle.Sharpen.NetCollections.From(GetProtocolNames(), (Vector<object>)null);
		if (protocolNames != null) {
			TlsExtensionsUtilities.AddAlpnExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(protocolNames));
		}
		Vector<object> sniServerNames = Org.BouncyCastle.Sharpen.NetCollections.From(GetSniServerNames(), (Vector<object>)null);
		if (sniServerNames != null) {
			TlsExtensionsUtilities.AddServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(sniServerNames));
		}
		CertificateStatusRequest statusRequest = GetCertificateStatusRequest();
		if (statusRequest != null) {
			TlsExtensionsUtilities.AddStatusRequestExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), statusRequest);
		}
		if (offeringTLSv13Plus) {
			Vector<object> certificateAuthorities = Org.BouncyCastle.Sharpen.NetCollections.From(GetCertificateAuthorities(), (Vector<object>)null);
			if (certificateAuthorities != null) {
				TlsExtensionsUtilities.AddCertificateAuthoritiesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities));
			}
		}
		if (offeringPreTLSv13) {
			// TODO Shouldn't add if no offered cipher suite uses a block cipher?
			TlsExtensionsUtilities.AddEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions));
			Vector<object> statusRequestV2 = Org.BouncyCastle.Sharpen.NetCollections.From(GetMultiCertStatusRequest(), (Vector<object>)null);
			if (statusRequestV2 != null) {
				TlsExtensionsUtilities.AddStatusRequestV2Extension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2>(statusRequestV2));
			}
			Vector<object> trustedCAKeys = Org.BouncyCastle.Sharpen.NetCollections.From(GetTrustedCAIndication(), (Vector<object>)null);
			if (trustedCAKeys != null) {
				TlsExtensionsUtilities.AddTrustedCAKeysExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.TrustedAuthority>(trustedCAKeys));
			}
		}
		ProtocolVersion clientVersion = m_context.ClientVersion;
		/*
		 * RFC 5246 7.4.1.4.1. Note: this extension is not meaningful for TLS versions prior to 1.2.
		 * Clients MUST NOT offer it if they are offering prior versions.
		 */
		if (TlsUtilities.IsSignatureAlgorithmsExtensionAllowed(clientVersion)) {
			Vector<object> supportedSigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(GetSupportedSignatureAlgorithms(), (Vector<object>)null);
			if (null != supportedSigAlgs && !supportedSigAlgs.IsEmpty()) {
				this.m_supportedSignatureAlgorithms = supportedSigAlgs;
				TlsExtensionsUtilities.AddSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSigAlgs));
			}
			Vector<object> supportedSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(GetSupportedSignatureAlgorithmsCert(), (Vector<object>)null);
			if (null != supportedSigAlgsCert && !supportedSigAlgsCert.IsEmpty()) {
				this.m_supportedSignatureAlgorithmsCert = supportedSigAlgsCert;
				TlsExtensionsUtilities.AddSignatureAlgorithmsCertExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSigAlgsCert));
			}
		}
		Vector<object> namedGroupRoles = Org.BouncyCastle.Sharpen.NetCollections.From(GetNamedGroupRoles(), (Vector<object>)null);
		Vector<object> supportedGroups = Org.BouncyCastle.Sharpen.NetCollections.From(GetSupportedGroups(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(namedGroupRoles)), (Vector<object>)null);
		if (supportedGroups != null && !supportedGroups.IsEmpty()) {
			this.m_supportedGroups = supportedGroups;
			TlsExtensionsUtilities.AddSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups));
		}
		if (offeringPreTLSv13) {
			if (namedGroupRoles.Contains(Integers.ValueOf(NamedGroupRole.ecdh)) || namedGroupRoles.Contains(Integers.ValueOf(NamedGroupRole.ecdsa))) {
				TlsExtensionsUtilities.AddSupportedPointFormatsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), new short[] { ECPointFormat.uncompressed });
			}
		}
		{
			/*
			 * RFC 7250 4.1. If the client has no remaining certificate types to send in the client hello, other than
			 * the default X.509 type, it MUST omit the client_certificate_type extension [..].
			 */
			short[] clientCertTypes = GetAllowedClientCertificateTypes();
			if (clientCertTypes != null && TlsUtilities.ContainsNot(clientCertTypes, 0, clientCertTypes.Length, CertificateType.X509)) {
				TlsExtensionsUtilities.AddClientCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), clientCertTypes);
			}
		}
		{
			/*
			 * RFC 7250 4.1. If the client has no remaining certificate types to send in the client hello, other than
			 * the default X.509 certificate type, it MUST omit the entire server_certificate_type extension [..].
			 */
			short[] serverCertTypes = GetAllowedServerCertificateTypes();
			if (serverCertTypes != null && TlsUtilities.ContainsNot(serverCertTypes, 0, serverCertTypes.Length, CertificateType.X509)) {
				TlsExtensionsUtilities.AddServerCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), serverCertTypes);
			}
		}
		if (offeringDTLSv12) {
			/*
			 * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
			 * negotiated afresh.
			 */
			byte[] clientConnectionID = GetNewConnectionID();
			if (clientConnectionID != null) {
				TlsExtensionsUtilities.AddConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), clientConnectionID);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions);
	}

	public virtual System.Collections.Generic.IList<System.Int32> GetEarlyKeyShareGroups() {
		/*
		 * RFC 8446 4.2.8. Each KeyShareEntry value MUST correspond to a group offered in the
		 * "supported_groups" extension and MUST appear in the same order. However, the values MAY
		 * be a non-contiguous subset of the "supported_groups" extension and MAY omit the most
		 * preferred groups.
		 *
		 * A key share is sent for X25519MLKEM768 whenever it is offered, so that a server
		 * supporting the hybrid can settle on it without a HelloRetryRequest, together with one
		 * classical share (x25519, else secp256r1) as a fallback for a server that does not; this
		 * is the combination the major browsers send. The shares follow supported_groups order.
		 */
		if (null == m_supportedGroups || m_supportedGroups.IsEmpty()) {
			return null;
		}
		int? hybrid = Integers.ValueOf(NamedGroup.X25519MLKEM768);
		if (!m_supportedGroups.Contains(hybrid)) {
			hybrid = null;
		}
		int? classical = Integers.ValueOf(NamedGroup.x25519);
		if (!m_supportedGroups.Contains(classical)) {
			classical = Integers.ValueOf(NamedGroup.secp256r1);
			if (!m_supportedGroups.Contains(classical)) {
				classical = null;
			}
		}
		if (null == hybrid && null == classical) {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(TlsUtilities.VectorOfSingle(m_supportedGroups.ElementAt(0)));
		}
		Vector<object> keyShareGroups = new Vector<object>(2);
		for (int i = 0; i < m_supportedGroups.Size(); ++i) {
			int? supportedGroup = (int?)m_supportedGroups.ElementAt(i);
			if (supportedGroup.Equals(hybrid) || supportedGroup.Equals(classical)) {
				keyShareGroups.AddElement(supportedGroup);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(keyShareGroups);
	}

	public virtual bool ShouldUseCompatibilityMode() {
		return true;
	}

	public virtual void NotifyServerVersion(ProtocolVersion serverVersion) {
	}

	public virtual void NotifySessionToResume(TlsSession session) {
	}

	public virtual void NotifySessionID(byte[] sessionID) {
	}

	public virtual void NotifySelectedCipherSuite(int selectedCipherSuite) {
	}

	public virtual void NotifySelectedPsk(TlsPsk selectedPSK) {
	}

	public virtual void ProcessServerExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		if (null == serverExtensions_) {
			return;
		}
		SecurityParameters securityParameters = m_context.GetSecurityParametersHandshake();
		bool isTLSv13 = TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion);
		if (isTLSv13) {
			/*
			 * NOTE: From TLS 1.3 the protocol classes are strict about what extensions can appear.
			 */
		}
		else {
			/*
			 * RFC 5246 7.4.1.4.1. Servers MUST NOT send this extension.
			 */
			CheckForUnexpectedServerExtension(serverExtensions_, TlsExtensionsUtilities.EXT_signature_algorithms);
			CheckForUnexpectedServerExtension(serverExtensions_, TlsExtensionsUtilities.EXT_signature_algorithms_cert);
			CheckForUnexpectedServerExtension(serverExtensions_, TlsExtensionsUtilities.EXT_supported_groups);
			int selectedCipherSuite = securityParameters.CipherSuite;
			if (TlsEccUtilities.IsEccCipherSuite(selectedCipherSuite)) {
				// We only support uncompressed format, this is just to validate the extension, if present.
				TlsExtensionsUtilities.GetSupportedPointFormatsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions_));
			}
			else {
				CheckForUnexpectedServerExtension(serverExtensions_, TlsExtensionsUtilities.EXT_ec_point_formats);
			}
			/*
			 * RFC 7685 3. The server MUST NOT echo the extension.
			 */
			CheckForUnexpectedServerExtension(serverExtensions_, TlsExtensionsUtilities.EXT_padding);
		}
	}

	public virtual void ProcessServerSupplementalData(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> serverSupplementalData) {
		Vector<object> serverSupplementalData_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverSupplementalData, (Vector<object>)null);
		if (serverSupplementalData_ != null) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> GetClientSupplementalData() {
		return null;
	}

	public virtual void NotifyNewSessionTicket(NewSessionTicket newSessionTicket) {
	}

	public abstract TlsAuthentication GetAuthentication();
}
