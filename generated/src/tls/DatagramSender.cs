namespace Org.BouncyCastle.Tls;

using Sharpen;

public partial interface DatagramSender {
	int GetSendLimit();

	void Send(byte[] buf, int off, int len);
}
