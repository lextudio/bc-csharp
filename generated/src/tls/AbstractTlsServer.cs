namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;

/// <summary>Base class for a TLS server.</summary>
public abstract partial class AbstractTlsServer : AbstractTlsPeer, ITlsServer {
	protected ITlsServerContext m_context;

	protected ProtocolVersion[] m_protocolVersions;

	protected int[] m_cipherSuites;

	protected int[] m_offeredCipherSuites;

	protected Hashtable<object, object> m_clientExtensions;

	protected bool m_encryptThenMACOffered;

	protected short m_maxFragmentLengthOffered;

	protected bool m_truncatedHMacOffered;

	protected bool m_clientSentECPointFormats;

	protected CertificateStatusRequest m_certificateStatusRequest;

	protected Vector<object> m_statusRequestV2;

	protected Vector<object> m_trustedCAKeys;

	protected int m_selectedCipherSuite;

	protected Vector<object> m_clientProtocolNames;

	protected ProtocolName m_selectedProtocolName;

	protected readonly Hashtable<object, object> m_serverExtensions = new Hashtable<object, object>();

	public AbstractTlsServer(ITlsCrypto crypto) : base(crypto) {
	}

	/// <summary>
	/// Whether to echo a client's "status_request" extension (RFC 6066 sec. 8) in the
	/// extended server hello, so that a stapled OCSP response can be sent. Echoing it makes
	/// <see cref="AbstractTlsServer.CertificateStatus"/> be called with
	/// <see cref="SecurityParameters.StatusRequestVersion"/> of 1; it does not oblige the server to
	/// actually supply a response.
	/// </summary>
	/// <returns>true (the default) to echo "status_request" when the client offered it.</returns>
	/// <remarks>
	/// This governs (D)TLS 1.2 and earlier, where the echo is what announces the "certificate_status"
	/// message. TLS 1.3 has no echo to send - the response rides in a per-<see cref="CertificateEntry"/>
	/// extension - so there <see cref="AbstractTlsServer.CertificateStatus"/> is called whenever the client offered
	/// "status_request", whatever this returns, and returning null from it is how a TLS 1.3 server
	/// declines to staple.
	/// </remarks>
	protected virtual bool AllowCertificateStatus() {
		return true;
	}

	protected virtual bool AllowEncryptThenMac() {
		return true;
	}

	/// <summary>
	/// Whether to echo a client's "status_request_v2" extension (RFC 6961 sec. 2.2) in the
	/// extended server hello. When the client offered both, echoing this one takes precedence over
	/// "status_request", and <see cref="AbstractTlsServer.CertificateStatus"/> is then called with
	/// <see cref="SecurityParameters.StatusRequestVersion"/> of 2 – so a server overriding
	/// this must be prepared to return a <see cref="CertificateStatusType.ocsp_multi"/> status.
	/// </summary>
	/// <returns>false (the default) to leave "status_request_v2" unanswered.</returns>
	protected virtual bool AllowMultiCertStatus() {
		return false;
	}

	protected virtual bool AllowTruncatedHmac() {
		return false;
	}

	protected virtual bool AllowTrustedCAIndication() {
		return false;
	}

	/// <remarks>Deprecated. Use 'serverExtensions' directly, it is now never null</remarks>
	protected virtual Hashtable<object, object> CheckServerExtensions() {
		return m_serverExtensions;
	}

	protected virtual string DetailMessageNoCipherSuite {
		get {
			return "No selectable cipher suite";
		}
	}

	protected virtual int MaximumDefaultCurveBits {
		get {
			return NamedGroup.GetCurveBits(NamedGroup.secp521r1);
		}
	}

	protected virtual int MaximumDefaultFiniteFieldBits {
		get {
			return NamedGroup.GetFiniteFieldBits(NamedGroup.ffdhe8192);
		}
	}

	protected virtual int MaximumNegotiableCurveBits {
		get {
			int maxBits = 0;
			int[] clientSupportedGroups = m_context.SecurityParametersHandshake.ClientSupportedGroups;
			if (clientSupportedGroups != null) {
				for (int i = 0; i < clientSupportedGroups.Length; ++i) {
					maxBits = JavaMath.Max(maxBits, NamedGroup.GetCurveBits(clientSupportedGroups[i]));
				}
			}
			else {
				/*
				 * RFC 4492 4. A client that proposes ECC cipher suites may choose not to include these
				 * extensions. In this case, the server is free to choose any one of the elliptic curves or point
				 * formats [...].
				 */
				maxBits = MaximumDefaultCurveBits;
			}
			return maxBits;
		}
	}

	protected virtual int MaximumNegotiableFiniteFieldBits {
		get {
			int maxBits = 0;
			bool anyPeerFF = false;
			int[] clientSupportedGroups = m_context.SecurityParametersHandshake.ClientSupportedGroups;
			if (clientSupportedGroups != null) {
				for (int i = 0; i < clientSupportedGroups.Length; ++i) {
					anyPeerFF |= NamedGroup.IsFiniteField(clientSupportedGroups[i]);
					maxBits = JavaMath.Max(maxBits, NamedGroup.GetFiniteFieldBits(clientSupportedGroups[i]));
				}
			}
			if (!anyPeerFF) {
				/*
				 * RFC 7919 4. If [...] the Supported Groups extension is either absent from the ClientHello
				 * entirely or contains no FFDHE groups (i.e., no codepoints between 256 and 511, inclusive), then
				 * the server [...] MAY select an FFDHE cipher suite and offer an FFDHE group of its choice [...].
				 */
				maxBits = MaximumDefaultFiniteFieldBits;
			}
			return maxBits;
		}
	}

	protected virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> GetProtocolNames() {
		return null;
	}

	protected virtual bool IsSelectableCipherSuite(int cipherSuite, int availCurveBits, int availFiniteFieldBits, System.Collections.Generic.IList<System.Int16> sigAlgs) {
		Vector<object> sigAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigAlgs, (Vector<object>)null);
		return TlsUtilities.IsValidVersionForCipherSuite(cipherSuite, m_context.ServerVersion) && availCurveBits >= TlsEccUtilities.GetMinimumCurveBits(cipherSuite) && availFiniteFieldBits >= TlsDHUtilities.GetMinimumFiniteFieldBits(cipherSuite) && TlsUtilities.IsValidCipherSuiteForSignatureAlgorithms(cipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int16>(sigAlgs_));
	}

	protected virtual bool PreferLocalCipherSuites() {
		return false;
	}

	public virtual bool PreferLocalSupportedGroups() {
		return false;
	}

	protected virtual bool SelectCipherSuite(int cipherSuite) {
		this.m_selectedCipherSuite = cipherSuite;
		return true;
	}

	protected virtual int SelectDH(int minimumFiniteFieldBits) {
		bool anyPeerFF = false;
		int[] clientSupportedGroups = m_context.SecurityParametersHandshake.ClientSupportedGroups;
		if (clientSupportedGroups != null) {
			// Try to find a supported named group of the required size from the client's list.
			for (int i = 0; i < clientSupportedGroups.Length; ++i) {
				int namedGroup = clientSupportedGroups[i];
				anyPeerFF |= NamedGroup.IsFiniteField(namedGroup);
				if (NamedGroup.GetFiniteFieldBits(namedGroup) >= minimumFiniteFieldBits) {
					// This default server implementation supports all NamedGroup finite fields
					return namedGroup;
				}
			}
		}
		if (!anyPeerFF) {
			/*
			 * RFC 7919 4. If [...] the Supported Groups extension is either absent from the ClientHello
			 * entirely or contains no FFDHE groups (i.e., no codepoints between 256 and 511, inclusive), then
			 * the server [...] MAY select an FFDHE cipher suite and offer an FFDHE group of its choice [...].
			 */
			return SelectDHDefault(minimumFiniteFieldBits);
		}
		return -1;
	}

	protected virtual int SelectDHDefault(int minimumFiniteFieldBits) {
		return minimumFiniteFieldBits <= 2048 ? NamedGroup.ffdhe2048 : minimumFiniteFieldBits <= 3072 ? NamedGroup.ffdhe3072 : minimumFiniteFieldBits <= 4096 ? NamedGroup.ffdhe4096 : minimumFiniteFieldBits <= 6144 ? NamedGroup.ffdhe6144 : minimumFiniteFieldBits <= 8192 ? NamedGroup.ffdhe8192 : -1;
	}

	protected virtual int SelectECDH(int minimumCurveBits) {
		int[] clientSupportedGroups = m_context.SecurityParametersHandshake.ClientSupportedGroups;
		if (clientSupportedGroups == null) {
			/*
			 * RFC 4492 4. A client that proposes ECC cipher suites may choose not to include these
			 * extensions. In this case, the server is free to choose any one of the elliptic curves or point
			 * formats [...].
			 */
			return SelectECDHDefault(minimumCurveBits);
		}
		// Try to find a supported named group of the required size from the client's list.
		for (int i = 0; i < clientSupportedGroups.Length; ++i) {
			int namedGroup = clientSupportedGroups[i];
			if (NamedGroup.GetCurveBits(namedGroup) >= minimumCurveBits) {
				// This default server implementation supports all NamedGroup curves
				return namedGroup;
			}
		}
		return -1;
	}

	protected virtual int SelectECDHDefault(int minimumCurveBits) {
		return minimumCurveBits <= 256 ? NamedGroup.secp256r1 : minimumCurveBits <= 384 ? NamedGroup.secp384r1 : minimumCurveBits <= 521 ? NamedGroup.secp521r1 : -1;
	}

	protected virtual ProtocolName SelectProtocolName() {
		Vector<object> serverProtocolNames = Org.BouncyCastle.Sharpen.NetCollections.From(GetProtocolNames(), (Vector<object>)null);
		if (null == serverProtocolNames || serverProtocolNames.IsEmpty()) {
			return null;
		}
		ProtocolName result = SelectProtocolName(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(m_clientProtocolNames), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(serverProtocolNames));
		if (null == result) {
			throw new TlsFatalAlert(AlertDescription.no_application_protocol);
		}
		return result;
	}

	protected virtual ProtocolName SelectProtocolName(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> clientProtocolNames, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> serverProtocolNames) {
		Vector<object> clientProtocolNames_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientProtocolNames, (Vector<object>)null);
		Vector<object> serverProtocolNames_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverProtocolNames, (Vector<object>)null);
		for (int i = 0; i < serverProtocolNames_.Size(); ++i) {
			ProtocolName serverProtocolName = (ProtocolName)serverProtocolNames_.ElementAt(i);
			if (clientProtocolNames_.Contains(serverProtocolName)) {
				return serverProtocolName;
			}
		}
		return null;
	}

	protected virtual bool ShouldSelectProtocolNameEarly() {
		return true;
	}

	protected virtual bool PreferLocalClientCertificateTypes() {
		return false;
	}

	protected virtual short[] AllowedClientCertificateTypes {
		get {
			return null;
		}
	}

	/// <summary>RFC 9146 DTLS connection ID.</summary>
	/// <value>The connection ID to use.</value>
	/// <remarks>
	/// This method will be called if a connection_id extension was sent by the client.
	/// If the return value is non-null, the server will send this connection ID to the client to use in future packets.
	/// As future communication doesn't include the connection IDs length, this should either be fixed-length
	/// or include the connection ID's length. (see explanation in RFC 9146 4. "cid:")
	/// </remarks>
	protected virtual byte[] NewConnectionID {
		get {
			return null;
		}
	}

	public virtual void Init(ITlsServerContext context) {
		this.m_context = context;
		this.m_protocolVersions = GetSupportedVersions();
		this.m_cipherSuites = SupportedCipherSuites;
	}

	public override ProtocolVersion[] ProtocolVersions {
		get {
			return m_protocolVersions;
		}
	}

	public override int[] CipherSuites {
		get {
			return m_cipherSuites;
		}
	}

	public override void NotifyHandshakeBeginning() {
		base.NotifyHandshakeBeginning();
		this.m_offeredCipherSuites = null;
		this.m_clientExtensions = null;
		this.m_encryptThenMACOffered = false;
		this.m_maxFragmentLengthOffered = 0;
		this.m_truncatedHMacOffered = false;
		this.m_clientSentECPointFormats = false;
		this.m_certificateStatusRequest = null;
		/*
		 * NOTE: processClientExtensions only assigns these two when the ClientHello carried any
		 * extensions at all, so a handshake that carries none would otherwise inherit the previous
		 * one's - and echo an extension this client never offered, which RFC 5246 sec. 7.4.1.4 has it
		 * abort over with unsupported_extension.
		 */
		this.m_statusRequestV2 = null;
		this.m_trustedCAKeys = null;
		this.m_selectedCipherSuite = -1;
		this.m_selectedProtocolName = null;
		this.m_serverExtensions.Clear();
	}

	public virtual ITlsSession GetSessionToResume(byte[] sessionID) {
		return null;
	}

	public virtual byte[] NewSessionID {
		get {
			return null;
		}
	}

	public virtual ITlsPskExternal GetExternalPsk(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.PskIdentity> identities) {
		Vector<object> identities_ = Org.BouncyCastle.Sharpen.NetCollections.From(identities, (Vector<object>)null);
		return null;
	}

	public virtual void NotifySession(ITlsSession session) {
	}

	public virtual void NotifyClientVersion(ProtocolVersion clientVersion) {
	}

	public virtual void NotifyFallback(bool isFallback) {
		/*
		 * RFC 7507 3. If TLS_FALLBACK_SCSV appears in ClientHello.cipher_suites and the highest
		 * protocol version supported by the server is higher than the version indicated in
		 * ClientHello.client_version, the server MUST respond with a fatal inappropriate_fallback
		 * alert [..].
		 */
		if (isFallback) {
			ProtocolVersion[] serverVersions = ProtocolVersions;
			ProtocolVersion clientVersion = m_context.ClientVersion;
			ProtocolVersion latestServerVersion;
			if (clientVersion.IsTls) {
				latestServerVersion = ProtocolVersion.GetLatestTls(serverVersions);
			}
			else if (clientVersion.IsDtls) {
				latestServerVersion = ProtocolVersion.GetLatestDtls(serverVersions);
			}
			else {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			if (null != latestServerVersion && latestServerVersion.IsLaterVersionOf(clientVersion)) {
				throw new TlsFatalAlert(AlertDescription.inappropriate_fallback);
			}
		}
	}

	public virtual void NotifyOfferedCipherSuites(int[] offeredCipherSuites) {
		this.m_offeredCipherSuites = offeredCipherSuites;
	}

	public virtual void ProcessClientExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> clientExtensions) {
		Hashtable<object, object> clientExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientExtensions, (Hashtable<object, object>)null);
		this.m_clientExtensions = clientExtensions_;
		if (null != clientExtensions_) {
			this.m_clientProtocolNames = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetAlpnExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_)), (Vector<object>)null);
			if (ShouldSelectProtocolNameEarly()) {
				if (null != m_clientProtocolNames && !m_clientProtocolNames.IsEmpty()) {
					this.m_selectedProtocolName = SelectProtocolName();
				}
			}
			// TODO[tls13] Don't need these if we have negotiated (D)TLS 1.3+
			{
				this.m_encryptThenMACOffered = TlsExtensionsUtilities.HasEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
				this.m_truncatedHMacOffered = TlsExtensionsUtilities.HasTruncatedHmacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
				this.m_statusRequestV2 = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetStatusRequestV2Extension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_)), (Vector<object>)null);
				this.m_trustedCAKeys = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetTrustedCAKeysExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_)), (Vector<object>)null);
				// We only support uncompressed format, this is just to validate the extension, and note its presence.
				this.m_clientSentECPointFormats = (null != TlsExtensionsUtilities.GetSupportedPointFormatsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_)));
			}
			this.m_certificateStatusRequest = TlsExtensionsUtilities.GetStatusRequestExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
			this.m_maxFragmentLengthOffered = TlsExtensionsUtilities.GetMaxFragmentLengthExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
			if (m_maxFragmentLengthOffered >= 0 && !MaxFragmentLength.IsValid(m_maxFragmentLengthOffered)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
	}

	public virtual ProtocolVersion ServerVersion {
		get {
			ProtocolVersion[] serverVersions = ProtocolVersions;
			ProtocolVersion[] clientVersions = m_context.ClientSupportedVersions;
			for (int i = 0; i < clientVersions.Length; ++i) {
				ProtocolVersion clientVersion = clientVersions[i];
				if (ProtocolVersion.Contains(serverVersions, clientVersion)) {
					return clientVersion;
				}
			}
			throw new TlsFatalAlert(AlertDescription.protocol_version);
		}
	}

	public virtual int[] SupportedGroups {
		get {
			// TODO[tls13] The rest of this class assumes all named groups are supported
			return new int[] { NamedGroup.x25519, NamedGroup.x448, NamedGroup.secp256r1, NamedGroup.secp384r1, NamedGroup.ffdhe2048, NamedGroup.ffdhe3072, NamedGroup.ffdhe4096 };
		}
	}

	public virtual int SelectedCipherSuite {
		get {
			SecurityParameters securityParameters = m_context.SecurityParametersHandshake;
			ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
			if (TlsUtilities.IsTlsV13(negotiatedVersion)) {
				int commonCipherSuite13 = TlsUtilities.GetCommonCipherSuite13(negotiatedVersion, m_offeredCipherSuites, CipherSuites, PreferLocalCipherSuites());
				if (commonCipherSuite13 >= 0 && SelectCipherSuite(commonCipherSuite13)) {
					return commonCipherSuite13;
				}
			}
			else {
				/*
				 * RFC 5246 7.4.3. In order to negotiate correctly, the server MUST check any candidate
				 * cipher suites against the "signature_algorithms" extension before selecting them. This is
				 * somewhat inelegant but is a compromise designed to minimize changes to the original
				 * cipher suite design.
				 */
				Vector<object> sigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(TlsUtilities.GetUsableSignatureAlgorithms(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null))), (Vector<object>)null);
				/*
				 * RFC 4429 5.1. A server that receives a ClientHello containing one or both of these
				 * extensions MUST use the client's enumerated capabilities to guide its selection of an
				 * appropriate cipher suite. One of the proposed ECC cipher suites must be negotiated only
				 * if the server can successfully complete the handshake while using the curves and point
				 * formats supported by the client [...].
				 */
				int availCurveBits = MaximumNegotiableCurveBits;
				int availFiniteFieldBits = MaximumNegotiableFiniteFieldBits;
				int[] cipherSuites = TlsUtilities.GetCommonCipherSuites(m_offeredCipherSuites, CipherSuites, PreferLocalCipherSuites());
				for (int i = 0; i < cipherSuites.Length; ++i) {
					int cipherSuite = cipherSuites[i];
					if (IsSelectableCipherSuite(cipherSuite, availCurveBits, availFiniteFieldBits, Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int16>(sigAlgs)) && SelectCipherSuite(cipherSuite)) {
						return cipherSuite;
					}
				}
			}
			throw new TlsFatalAlert(AlertDescription.handshake_failure, DetailMessageNoCipherSuite);
		}
	}

	// Hashtable is (Integer -> byte[])
	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> ServerExtensions {
		get {
			bool isTLSv13 = TlsUtilities.IsTlsV13(m_context);
			if (isTLSv13) {
				/*
				 * RFC 8446 4.4.2.1. There is no "status_request" echo to add here: the response travels
				 * in a "status_request" extension of the CertificateEntry containing the certificate it
				 * answers for, which TlsServerProtocol attaches from getCertificateStatus(). Nor is
				 * "status_request_v2" honoured - RFC 8446 sec. 4.2.1 leaves it out of TLS 1.3.
				 */
			}
			else {
				if (this.m_encryptThenMACOffered && AllowEncryptThenMac()) {
					/*
					 * RFC 7366 3. If a server receives an encrypt-then-MAC request extension from a client
					 * and then selects a stream or Authenticated Encryption with Associated Data (AEAD)
					 * ciphersuite, it MUST NOT send an encrypt-then-MAC response extension back to the
					 * client.
					 */
					if (TlsUtilities.IsBlockCipherSuite(this.m_selectedCipherSuite)) {
						TlsExtensionsUtilities.AddEncryptThenMacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
					}
				}
				if (this.m_truncatedHMacOffered && AllowTruncatedHmac()) {
					TlsExtensionsUtilities.AddTruncatedHmacExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
				}
				if (this.m_clientSentECPointFormats && TlsEccUtilities.IsEccCipherSuite(this.m_selectedCipherSuite)) {
					/*
					 * RFC 4492 5.2. A server that selects an ECC cipher suite in response to a ClientHello
					 * message including a Supported Point Formats Extension appends this extension (along
					 * with others) to its ServerHello message, enumerating the point formats it can parse.
					 */
					TlsExtensionsUtilities.AddSupportedPointFormatsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions), new short[] { ECPointFormat.uncompressed });
				}
				if (null != this.m_statusRequestV2 && AllowMultiCertStatus()) {
					/*
					 * RFC 6961 2.2. If a server returns a "CertificateStatus" message in response to a
					 * "status_request_v2" request, then the server MUST have included an extension of type
					 * "status_request_v2" with empty "extension_data" in the extended server hello..
					 */
					TlsExtensionsUtilities.AddEmptyExtensionData(m_serverExtensions, TlsExtensionsUtilities.EXT_status_request_v2);
				}
				else if (null != this.m_certificateStatusRequest && AllowCertificateStatus()) {
					/*
					 * RFC 6066 8. If a server returns a "CertificateStatus" message, then the server MUST
					 * have included an extension of type "status_request" with empty "extension_data" in
					 * the extended server hello.
					 */
					TlsExtensionsUtilities.AddEmptyExtensionData(m_serverExtensions, TlsExtensionsUtilities.EXT_status_request);
				}
				if (null != this.m_trustedCAKeys && AllowTrustedCAIndication()) {
					TlsExtensionsUtilities.AddTrustedCAKeysExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions));
				}
			}
			if (this.m_maxFragmentLengthOffered >= 0 && MaxFragmentLength.IsValid(m_maxFragmentLengthOffered)) {
				TlsExtensionsUtilities.AddMaxFragmentLengthExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions), this.m_maxFragmentLengthOffered);
			}
			// RFC 7250 4.2 for server_certificate_type
			short[] serverCertTypes = TlsExtensionsUtilities.GetServerCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
			if (serverCertTypes != null) {
				ITlsCredentials credentials = Credentials;
				if (credentials != null) {
					// TODO An X509 certificate should still be usable as RawPublicKey
					short serverCertificateType = credentials.Certificate.CertificateType;
					if (CertificateType.OpenPGP == serverCertificateType && isTLSv13) {
						throw new TlsFatalAlert(AlertDescription.internal_error, "The OpenPGP certificate type MUST NOT be used with TLS 1.3");
					}
					if (!TlsUtilities.Contains(serverCertTypes, 0, serverCertTypes.Length, serverCertificateType)) {
						// outcome 2: we support the extension but have no common types
						throw new TlsFatalAlert(AlertDescription.unsupported_certificate);
					}
					// outcome 3: we support the extension and have a common type
					TlsExtensionsUtilities.AddServerCertificateTypeExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions), serverCertificateType);
				}
			}
			// TODO If we won't be sending a CertificateRequest, this extension can be ignored
			// RFC 7250 4.2 for client_certificate_type
			short[] remoteClientCertTypes = TlsExtensionsUtilities.GetClientCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_clientExtensions));
			if (remoteClientCertTypes != null) {
				short[] localClientCertTypes = AllowedClientCertificateTypes;
				if (localClientCertTypes != null) {
					short[] preferredTypes;
					short[] nonPreferredTypes;
					if (PreferLocalClientCertificateTypes()) {
						preferredTypes = localClientCertTypes;
						nonPreferredTypes = remoteClientCertTypes;
					}
					else {
						preferredTypes = remoteClientCertTypes;
						nonPreferredTypes = localClientCertTypes;
					}
					short selectedType = unchecked((short)(-1));
					for (int i = 0; i < preferredTypes.Length; i++) {
						short preferredType = preferredTypes[i];
						if (CertificateType.OpenPGP == preferredType && isTLSv13) {
							continue;
						}
						if (TlsUtilities.Contains(nonPreferredTypes, 0, nonPreferredTypes.Length, preferredType)) {
							selectedType = preferredType;
							break;
						}
					}
					// TODO Shouldn't be an error unless we REQUIRE client authentication
					if (selectedType == -1) {
						// outcome 2: we support the extension but have no common types
						throw new TlsFatalAlert(AlertDescription.unsupported_certificate);
					}
					// outcome 3: we support the extension and have a common type
					TlsExtensionsUtilities.AddClientCertificateTypeExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions), selectedType);
				}
				// else outcome 1: we don't support the extension
			}
			return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(m_serverExtensions);
		}
	}

	public virtual void GetServerExtensionsForConnection(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		if (!ShouldSelectProtocolNameEarly()) {
			if (null != m_clientProtocolNames && !m_clientProtocolNames.IsEmpty()) {
				this.m_selectedProtocolName = SelectProtocolName();
			}
		}
		/*
		 * RFC 7301 3.1. When session resumption or session tickets [...] are used, the previous
		 * contents of this extension are irrelevant, and only the values in the new handshake
		 * messages are considered.
		 */
		if (null == m_selectedProtocolName) {
			serverExtensions_.Remove(TlsExtensionsUtilities.EXT_application_layer_protocol_negotiation);
		}
		else {
			TlsExtensionsUtilities.AddAlpnExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions_), m_selectedProtocolName);
		}
		if (ProtocolVersion.DTLSv12.Equals(m_context.ServerVersion)) {
			/*
			 * RFC 9146 3. When a DTLS session is resumed or renegotiated, the "connection_id" extension is
			 * negotiated afresh.
			 */
			if (m_clientExtensions != null && m_clientExtensions.ContainsKey(Integers.ValueOf(ExtensionType.connection_id))) {
				byte[] serverConnectionID = NewConnectionID;
				if (serverConnectionID != null) {
					TlsExtensionsUtilities.AddConnectionIDExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions_), serverConnectionID);
				}
			}
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> ServerSupplementalData {
		get {
			return null;
		}
	}

	public virtual CertificateStatus CertificateStatus {
		get {
			return null;
		}
	}

	public virtual CertificateRequest CertificateRequest {
		get {
			return null;
		}
	}

	public virtual ITlsPskIdentityManager PskIdentityManager {
		get {
			return null;
		}
	}

	public virtual TlsSrpLoginParameters SrpLoginParameters {
		get {
			return null;
		}
	}

	public virtual TlsDHConfig DHConfig {
		get {
			int minimumFiniteFieldBits = TlsDHUtilities.GetMinimumFiniteFieldBits(m_selectedCipherSuite);
			int namedGroup = SelectDH(minimumFiniteFieldBits);
			return TlsDHUtilities.CreateNamedDHConfig(m_context, namedGroup);
		}
	}

	public virtual TlsECConfig ECDHConfig {
		get {
			int minimumCurveBits = TlsEccUtilities.GetMinimumCurveBits(m_selectedCipherSuite);
			int namedGroup = SelectECDH(minimumCurveBits);
			return TlsEccUtilities.CreateNamedECConfig(m_context, namedGroup);
		}
	}

	public virtual void ProcessClientSupplementalData(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SupplementalDataEntry> clientSupplementalData) {
		Vector<object> clientSupplementalData_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientSupplementalData, (Vector<object>)null);
		if (clientSupplementalData_ != null) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
	}

	public virtual void NotifyClientCertificate(Certificate clientCertificate) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public virtual NewSessionTicket NewSessionTicket {
		get {
			/*
			 * RFC 5077 3.3. If the server determines that it does not want to include a ticket after it
			 * has included the SessionTicket extension in the ServerHello, then it sends a zero-length
			 * ticket in the NewSessionTicket handshake message.
			 */
			return new NewSessionTicket(0L, TlsUtilities.EmptyBytes);
		}
	}

	public abstract ITlsCredentials Credentials { get; }
}
