namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using TlsContext = Org.BouncyCastle.Tls.TlsContext;

/*
 * Carrier class for context-related parameters needed for creating secrets and ciphers.
 */
public partial class TlsCryptoParameters {
	private readonly TlsContext context;

	/*
	 * Base constructor.
	 *
	 * @param context the context for this parameters object.
	 */
	public TlsCryptoParameters(TlsContext context) {
		this.context = context;
	}

	/*
	 * Return the security parameters currently in force: the handshake parameters while a handshake is in
	 * progress, the connection parameters once it has completed. This mirrors
	 * {@link org.bouncycastle.tls.TlsContext#getSecurityParameters()}, and lets a cipher be built after the
	 * handshake has completed (RFC 9147 4.6.3 key update), when the handshake parameters no longer exist.
	 *
	 * @return the security parameters in force, or null before any handshake has begun.
	 */
	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParameters {
		get {
			global::Org.BouncyCastle.Tls.SecurityParameters securityParameters = GetSecurityParametersHandshake();
			return null != securityParameters ? securityParameters : GetSecurityParametersConnection();
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters GetSecurityParametersConnection() {
		return context.GetSecurityParametersConnection();
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters GetSecurityParametersHandshake() {
		return context.GetSecurityParametersHandshake();
	}

	public virtual ProtocolVersion ClientVersion {
		get {
			return context.ClientVersion;
		}
	}

	public virtual ProtocolVersion RsaPreMasterSecretVersion {
		get {
			return context.RsaPreMasterSecretVersion;
		}
	}

	public virtual ProtocolVersion ServerVersion {
		get {
			return context.ServerVersion;
		}
	}

	public virtual bool IsServer {
		get {
			return context.IsServer;
		}
	}

	public virtual TlsNonceGenerator NonceGenerator {
		get {
			return context.NonceGenerator;
		}
	}
}
