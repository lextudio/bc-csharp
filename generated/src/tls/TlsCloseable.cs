namespace Org.BouncyCastle.Tls;

using Sharpen;

public partial interface TlsCloseable {
	void Close();
}

public sealed class TlsCloseableLambda(System.Action body) : TlsCloseable {
	public void Close() {
		body();
	}
}
