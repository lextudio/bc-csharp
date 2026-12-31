namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for an object sending and receiving DTLS data.</summary>
public partial interface IDatagramTransport : IDatagramReceiver, IDatagramSender, ITlsCloseable {
}
