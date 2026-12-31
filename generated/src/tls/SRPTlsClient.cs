namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public partial class SrpTlsClient : AbstractTlsClient {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsSrpShaRsaWithAes128CbcSha };

	protected ITlsSrpIdentity m_srpIdentity;

	public SrpTlsClient(ITlsCrypto crypto, byte[] identity, byte[] password) : this(crypto, new BasicTlsSrpIdentity(identity, password)) {
	}

	public SrpTlsClient(ITlsCrypto crypto, ITlsSrpIdentity srpIdentity) : base(crypto) {
		this.m_srpIdentity = srpIdentity;
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}

	protected override ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv12.Only();
	}

	protected virtual bool RequireSrpServerExtension {
		get {
			// No explicit guidance in RFC 5054; by default an (empty) extension from server is optional
			return false;
		}
	}

	public override System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> ClientExtensions {
		get {
			Hashtable<object, object> clientExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(base.ClientExtensions, (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
			TlsSrpUtilities.AddSrpExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), m_srpIdentity.SrpIdentity);
			return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions);
		}
	}

	public override void ProcessServerExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		if (!TlsUtilities.HasExpectedEmptyExtensionData(serverExtensions_, TlsSrpUtilities.ExtSrp, AlertDescription.illegal_parameter)) {
			if (RequireSrpServerExtension) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		base.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions_));
	}

	public override ITlsSrpIdentity SrpIdentity {
		get {
			return m_srpIdentity;
		}
	}

	public override ITlsAuthentication Authentication {
		get {
			/*
			 * Note: This method is not called unless a server certificate is sent, which may be the
			 * case e.g. for SRP_DSS or SRP_RSA key exchange.
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}
}
