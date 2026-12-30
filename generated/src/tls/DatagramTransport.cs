namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for an object sending and receiving DTLS data.
 */
public partial interface DatagramTransport : DatagramReceiver, DatagramSender, TlsCloseable {
}
