namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Times = Org.BouncyCastle.Utilities.Times;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;
using ITlsNonceGenerator = Org.BouncyCastle.Tls.Crypto.ITlsNonceGenerator;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

internal abstract partial class AbstractTlsContext : ITlsContext {
	private static long counter = Times.NanoTime();

	private static long NextCounterValue() {
		lock (typeof(AbstractTlsContext)) {
			return ++counter;
		}
	}

	private static ITlsNonceGenerator CreateNonceGenerator(ITlsCrypto crypto, int connectionEnd) {
		byte[] additionalSeedMaterial = new byte[16];
		Pack.LongToBigEndian(NextCounterValue(), additionalSeedMaterial, 0);
		Pack.LongToBigEndian(Times.NanoTime(), additionalSeedMaterial, 8);
		additionalSeedMaterial[0] = unchecked((byte)(additionalSeedMaterial[0] & (0x7F)));
		additionalSeedMaterial[0] |= (byte)(connectionEnd << 7);
		return crypto.CreateNonceGenerator(additionalSeedMaterial);
	}

	private ITlsCrypto m_crypto;

	private int m_connectionEnd;

	private ITlsNonceGenerator m_nonceGenerator;

	private global::Org.BouncyCastle.Tls.SecurityParameters securityParametersHandshake = null;

	private global::Org.BouncyCastle.Tls.SecurityParameters securityParametersConnection = null;

	private ProtocolVersion[] m_clientSupportedVersions = null;

	private ProtocolVersion m_clientVersion = null;

	private ProtocolVersion m_rsaPreMasterSecretVersion = null;

	private ITlsSession m_session = null;

	private object m_userObject = null;

	internal AbstractTlsContext(ITlsCrypto crypto, int connectionEnd) {
		this.m_crypto = crypto;
		this.m_connectionEnd = connectionEnd;
		this.m_nonceGenerator = CreateNonceGenerator(crypto, connectionEnd);
	}

	internal virtual void HandshakeBeginning(ITlsPeer peer) {
		lock (this) {
			if (null != securityParametersHandshake) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "Handshake already started");
			}
			this.securityParametersHandshake = new global::Org.BouncyCastle.Tls.SecurityParameters();
			this.securityParametersHandshake.entity = m_connectionEnd;
			if (null != securityParametersConnection) {
				securityParametersHandshake.renegotiating = true;
				securityParametersHandshake.secureRenegotiation = securityParametersConnection.IsSecureRenegotiation;
				securityParametersHandshake.m_negotiatedVersion = securityParametersConnection.NegotiatedVersion;
			}
		}
		peer.NotifyHandshakeBeginning();
	}

	internal virtual void HandshakeComplete(ITlsPeer peer, ITlsSession session) {
		lock (this) {
			if (null == securityParametersHandshake) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			this.m_session = session;
			this.securityParametersConnection = securityParametersHandshake;
			this.securityParametersHandshake = null;
		}
		peer.NotifyHandshakeComplete();
	}

	internal virtual bool IsConnected {
		get {
			lock (this) {
				return null != securityParametersConnection;
			}
		}
	}

	internal virtual bool IsHandshaking {
		get {
			lock (this) {
				return null != securityParametersHandshake;
			}
		}
	}

	public virtual ITlsCrypto Crypto {
		get {
			return m_crypto;
		}
	}

	public virtual ITlsNonceGenerator NonceGenerator {
		get {
			return m_nonceGenerator;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParameters {
		get {
			lock (this) {
				return null != securityParametersHandshake ? securityParametersHandshake : securityParametersConnection;
			}
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParametersConnection {
		get {
			lock (this) {
				return securityParametersConnection;
			}
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParametersHandshake {
		get {
			lock (this) {
				return securityParametersHandshake;
			}
		}
	}

	public virtual ProtocolVersion[] ClientSupportedVersions {
		get {
			return m_clientSupportedVersions;
		}
	}

	internal virtual void SetClientSupportedVersions(ProtocolVersion[] clientSupportedVersions) {
		this.m_clientSupportedVersions = clientSupportedVersions;
	}

	public virtual ProtocolVersion ClientVersion {
		get {
			return m_clientVersion;
		}
	}

	internal virtual void SetClientVersion(ProtocolVersion clientVersion) {
		this.m_clientVersion = clientVersion;
	}

	public virtual ProtocolVersion RsaPreMasterSecretVersion {
		get {
			return m_rsaPreMasterSecretVersion;
		}
	}

	internal virtual void SetRsaPreMasterSecretVersion(ProtocolVersion rsaPreMasterSecretVersion) {
		this.m_rsaPreMasterSecretVersion = rsaPreMasterSecretVersion;
	}

	public virtual ProtocolVersion ServerVersion {
		get {
			return SecurityParameters.NegotiatedVersion;
		}
	}

	public virtual ITlsSession ResumableSession {
		get {
			ITlsSession session = Session;
			if (session == null || !session.IsResumable) {
				return null;
			}
			return session;
		}
	}

	public virtual ITlsSession Session {
		get {
			return m_session;
		}
	}

	public virtual object UserObject {
		get {
			return m_userObject;
		}
	}

	public virtual void SetUserObject(object userObject) {
		this.m_userObject = userObject;
	}

	public virtual byte[] ExportChannelBinding(int channelBinding) {
		global::Org.BouncyCastle.Tls.SecurityParameters securityParameters = SecurityParametersConnection;
		if (null == securityParameters) {
			throw new System.InvalidOperationException("Export of channel bindings unavailable before handshake completion");
		}
		if (ChannelBinding.tls_exporter == channelBinding) {
			return ExportKeyingMaterial("EXPORTER-Channel-Binding", TlsUtilities.EmptyBytes, 32);
		}
		if (TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
			return null;
		}
		switch (channelBinding) {
		case ChannelBinding.tls_server_end_point:
			{
				byte[] tlsServerEndPoint = securityParameters.TlsServerEndPoint;
				return TlsUtilities.IsNullOrEmpty(tlsServerEndPoint) ? null : Arrays.Clone(tlsServerEndPoint);
			}
		case ChannelBinding.tls_unique:
			{
				return Arrays.Clone(securityParameters.TlsUnique);
			}
		case ChannelBinding.tls_unique_for_telnet:
		default:
			throw new System.NotSupportedException();
		}
	}

	public virtual byte[] ExportEarlyKeyingMaterial(string asciiLabel, byte[] context, int length) {
		// TODO[tls13] Ensure early_exporter_master_secret is available suitably early!
		global::Org.BouncyCastle.Tls.SecurityParameters sp = SecurityParametersHandshake;
		if (null == sp) {
			throw new System.InvalidOperationException("Export of early key material only available during handshake");
		}
		return ExportKeyingMaterial13(CheckEarlyExportSecret(sp.EarlyExporterMasterSecret), sp.PrfCryptoHashAlgorithm, asciiLabel, context, length);
	}

	public virtual byte[] ExportKeyingMaterial(string asciiLabel, byte[] context, int length) {
		/*
		 * TODO[tls13] Introduce a TlsExporter interface? Avoid calculating (early) exporter
		 * secret(s) unless the peer actually uses it.
		 */
		global::Org.BouncyCastle.Tls.SecurityParameters sp = SecurityParametersConnection;
		if (null == sp) {
			throw new System.InvalidOperationException("Export of key material unavailable before handshake completion");
		}
		if (!sp.IsExtendedMasterSecret) {
			/*
			 * RFC 7627 5.4. If a client or server chooses to continue with a full handshake without
			 * the extended master secret extension, [..] the client or server MUST NOT export any
			 * key material based on the new master secret for any subsequent application-level
			 * authentication. In particular, it MUST disable [RFC5705] [..].
			 */
			throw new System.InvalidOperationException("Export of key material requires extended_master_secret");
		}
		if (TlsUtilities.IsTlsV13(sp.NegotiatedVersion)) {
			return ExportKeyingMaterial13(CheckExportSecret(sp.ExporterMasterSecret), sp.PrfCryptoHashAlgorithm, asciiLabel, context, length);
		}
		byte[] seed = TlsUtilities.CalculateExporterSeed(sp, context);
		return TlsUtilities.Prf(sp, CheckExportSecret(sp.MasterSecret), asciiLabel, seed, length).Extract();
	}

	protected virtual byte[] ExportKeyingMaterial13(ITlsSecret secret, int cryptoHashAlgorithm, string asciiLabel, byte[] context, int length) {
		if (null == context) {
			context = TlsUtilities.EmptyBytes;
		}
		else if (!TlsUtilities.IsValidUint16(context.Length)) {
			throw new System.ArgumentException("'context' must have length less than 2^16 (or be null)");
		}
		try {
			ITlsHash exporterHash = Crypto.CreateHash(cryptoHashAlgorithm);
			byte[] emptyTranscriptHash = exporterHash.CalculateHash();
			global::Org.BouncyCastle.Tls.SecurityParameters sp = SecurityParametersConnection;
			ITlsSecret exporterSecret = TlsUtilities.DeriveSecret(sp, secret, asciiLabel, emptyTranscriptHash);
			byte[] exporterContext = emptyTranscriptHash;
			if (context.Length > 0) {
				exporterHash.Update(context, 0, context.Length);
				exporterContext = exporterHash.CalculateHash();
			}
			// RFC 9147 5.9. DTLS 1.3 derives with the "dtls13" label prefix rather than TLS 1.3's "tls13 ".
			bool isDTLS = sp.NegotiatedVersion.IsDtls;
			return TlsCryptoUtilities.HkdfExpandLabel(exporterSecret, cryptoHashAlgorithm, "exporter", exporterContext, length, isDTLS).Extract();
		}
		catch (System.IO.IOException e) {
			// Should never happen
			throw new Org.BouncyCastle.Sharpen.RuntimeException(Throwables.TextOf(e), e);
		}
	}

	protected virtual ITlsSecret CheckEarlyExportSecret(ITlsSecret secret) {
		if (null == secret) {
			// TODO[tls13] For symmetry with normal export, ideally available for notifyHandshakeBeginning() only
			//            throw new IllegalStateException("Export of early key material only available from notifyHandshakeBeginning()");
			throw new System.InvalidOperationException("Export of early key material not available for this handshake");
		}
		return secret;
	}

	protected virtual ITlsSecret CheckExportSecret(ITlsSecret secret) {
		if (null == secret) {
			throw new System.InvalidOperationException("Export of key material only available from notifyHandshakeComplete()");
		}
		return secret;
	}

	public abstract bool IsServer { get; }
}
