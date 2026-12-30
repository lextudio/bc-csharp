namespace Org.BouncyCastle.Tls;

using Sharpen;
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
