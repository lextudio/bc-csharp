namespace Org.BouncyCastle.Tls;

using Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

internal partial class TlsServerContextImpl : AbstractTlsContext, TlsServerContext {
	internal TlsServerContextImpl(TlsCrypto crypto) : base(crypto, ConnectionEnd.server) {
	}

	public override bool IsServer {
		get {
			return true;
		}
	}
}
