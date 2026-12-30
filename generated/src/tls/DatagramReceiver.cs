namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface DatagramReceiver {
	int GetReceiveLimit();

	/*
	 * A waitMillis of zero is interpreted as an infinite timeout.
	 */
	int Receive(byte[] buf, int off, int len, int waitMillis);
}
