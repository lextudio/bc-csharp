namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public partial class SrpTlsServer : AbstractTlsServer {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsSrpShaDssWithAes256CbcSha, CipherSuite.TlsSrpShaDssWithAes128CbcSha, CipherSuite.TlsSrpShaRsaWithAes256CbcSha, CipherSuite.TlsSrpShaRsaWithAes128CbcSha, CipherSuite.TlsSrpShaWithAes256CbcSha, CipherSuite.TlsSrpShaWithAes128CbcSha };

	protected ITlsSrpIdentityManager m_srpIdentityManager;

	protected byte[] m_srpIdentity = null;

	protected TlsSrpLoginParameters m_srpLoginParameters = null;

	public SrpTlsServer(ITlsCrypto crypto, ITlsSrpIdentityManager srpIdentityManager) : base(crypto) {
		this.m_srpIdentityManager = srpIdentityManager;
	}

	protected virtual ITlsCredentialedSigner DsaSignerCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual ITlsCredentialedSigner RsaSignerCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected override ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv12.Only();
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}

	public override void ProcessClientExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> clientExtensions) {
		Hashtable<object, object> clientExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientExtensions, (Hashtable<object, object>)null);
		base.ProcessClientExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
		this.m_srpIdentity = TlsSrpUtilities.GetSrpExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
	}

	public override int SelectedCipherSuite {
		get {
			int cipherSuite = base.SelectedCipherSuite;
			if (TlsSrpUtilities.IsSrpCipherSuite(cipherSuite)) {
				if (m_srpIdentity != null) {
					this.m_srpLoginParameters = m_srpIdentityManager.GetLoginParameters(m_srpIdentity);
				}
				if (m_srpLoginParameters == null) {
					throw new TlsFatalAlert(AlertDescription.unknown_psk_identity);
				}
			}
			return cipherSuite;
		}
	}

	public override ITlsCredentials Credentials {
		get {
			int keyExchangeAlgorithm = m_context.SecurityParametersHandshake.KeyExchangeAlgorithm;
			switch (keyExchangeAlgorithm) {
			case KeyExchangeAlgorithm.Srp:
				return null;
			case KeyExchangeAlgorithm.SrpDss:
				return DsaSignerCredentials;
			case KeyExchangeAlgorithm.SrpRsa:
				return RsaSignerCredentials;
			default:
				/* Note: internal error here; selected a key exchange we don't implement! */
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
	}

	public override TlsSrpLoginParameters SrpLoginParameters {
		get {
			return m_srpLoginParameters;
		}
	}
}
