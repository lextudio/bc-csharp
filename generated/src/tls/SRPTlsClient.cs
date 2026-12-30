namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

public partial class SrpTlsClient : AbstractTlsClient {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA };

	protected TlsSrpIdentity m_srpIdentity;

	public SrpTlsClient(TlsCrypto crypto, byte[] identity, byte[] password) : this(crypto, new BasicTlsSrpIdentity(identity, password)) {
	}

	public SrpTlsClient(TlsCrypto crypto, TlsSrpIdentity srpIdentity) : base(crypto) {
		this.m_srpIdentity = srpIdentity;
	}

	protected override int[] GetSupportedCipherSuites() {
		return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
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

	public override System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> GetClientExtensions() {
		Hashtable<object, object> clientExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(Org.BouncyCastle.Sharpen.NetCollections.From(base.GetClientExtensions(), (Hashtable<object, object>)null))), (Hashtable<object, object>)null);
		TlsSrpUtilities.AddSrpExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), m_srpIdentity.GetSrpIdentity());
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions);
	}

	public override void ProcessServerExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
		Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
		if (!TlsUtilities.HasExpectedEmptyExtensionData(serverExtensions_, TlsSrpUtilities.EXT_SRP, AlertDescription.illegal_parameter)) {
			if (RequireSrpServerExtension) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		}
		base.ProcessServerExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions_));
	}

	public override TlsSrpIdentity GetSrpIdentity() {
		return m_srpIdentity;
	}

	public override TlsAuthentication GetAuthentication() {
		/*
		 * Note: This method is not called unless a server certificate is sent, which may be the
		 * case e.g. for SRP_DSS or SRP_RSA key exchange.
		 */
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}
}
