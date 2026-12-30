namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface DatagramSender {
	int GetSendLimit();

	void Send(byte[] buf, int off, int len);
}
