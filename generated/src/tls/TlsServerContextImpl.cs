namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

internal partial class TlsServerContextImpl : AbstractTlsContext, ITlsServerContext {
	internal TlsServerContextImpl(ITlsCrypto crypto) : base(crypto, ConnectionEnd.server) {
	}

	public override bool IsServer {
		get {
			return true;
		}
	}
}
