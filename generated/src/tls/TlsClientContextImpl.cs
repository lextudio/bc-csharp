namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

internal partial class TlsClientContextImpl : AbstractTlsContext, TlsClientContext {
	internal TlsClientContextImpl(TlsCrypto crypto) : base(crypto, ConnectionEnd.client) {
	}

	public override bool IsServer {
		get {
			return false;
		}
	}
}
