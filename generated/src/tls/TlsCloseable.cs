namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface TlsCloseable {
	void Close();
}

public sealed class TlsCloseableLambda(System.Action body) : TlsCloseable {
	public void Close() {
		body();
	}
}
