namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using ITlsContext = Org.BouncyCastle.Tls.ITlsContext;

/// <summary>Carrier class for context-related parameters needed for creating secrets and ciphers.</summary>
public partial class TlsCryptoParameters {
	private readonly ITlsContext context;

	/// <summary>Base constructor.</summary>
	/// <param name="context">the context for this parameters object.</param>
	public TlsCryptoParameters(ITlsContext context) {
		this.context = context;
	}

	/// <summary>
	/// Return the security parameters currently in force: the handshake parameters while a handshake is in
	/// progress, the connection parameters once it has completed. This mirrors
	/// <see cref="ITlsContext.SecurityParameters"/>, and lets a cipher be built after the
	/// handshake has completed (RFC 9147 4.6.3 key update), when the handshake parameters no longer exist.
	/// </summary>
	/// <returns>the security parameters in force, or null before any handshake has begun.</returns>
	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParameters {
		get {
			global::Org.BouncyCastle.Tls.SecurityParameters securityParameters = SecurityParametersHandshake;
			return null != securityParameters ? securityParameters : SecurityParametersConnection;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParametersConnection {
		get {
			return context.SecurityParametersConnection;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.SecurityParameters SecurityParametersHandshake {
		get {
			return context.SecurityParametersHandshake;
		}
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

	public virtual ITlsNonceGenerator NonceGenerator {
		get {
			return context.NonceGenerator;
		}
	}
}
