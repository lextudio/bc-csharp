namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface IDatagramSender {
	int SendLimit { get; }

	void Send(byte[] buf, int off, int len);
}
