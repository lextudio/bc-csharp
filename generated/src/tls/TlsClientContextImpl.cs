namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

internal partial class TlsClientContextImpl : AbstractTlsContext, ITlsClientContext {
	internal TlsClientContextImpl(ITlsCrypto crypto) : base(crypto, ConnectionEnd.client) {
	}

	public override bool IsServer {
		get {
			return false;
		}
	}
}
