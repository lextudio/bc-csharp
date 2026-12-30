namespace Org.BouncyCastle.Tls;

using Sharpen;

/*
 * Base interface for an object sending and receiving DTLS data.
 */
public partial interface DatagramTransport : DatagramReceiver, DatagramSender, TlsCloseable {
}
