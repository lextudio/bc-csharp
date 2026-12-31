namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface IDatagramReceiver {
	int ReceiveLimit { get; }

	/// <summary>A waitMillis of zero is interpreted as an infinite timeout.</summary>
	int Receive(byte[] buf, int off, int len, int waitMillis);
}
