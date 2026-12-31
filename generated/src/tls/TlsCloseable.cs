namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsCloseable {
	void Close();
}

public sealed class TlsCloseableLambda(System.Action body) : ITlsCloseable {
	public void Close() {
		body();
	}
}
