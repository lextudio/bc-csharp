namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial interface DtlsHandshakeRetransmit {
	void ReceivedHandshakeRecord(int epoch, byte[] buf, int off, int len);
}

internal sealed class DtlsHandshakeRetransmitLambda(System.Action<int, byte[], int, int> body) : DtlsHandshakeRetransmit {
	public void ReceivedHandshakeRecord(int a0, byte[] a1, int a2, int a3) {
		body(a0, a1, a2, a3);
	}
}
