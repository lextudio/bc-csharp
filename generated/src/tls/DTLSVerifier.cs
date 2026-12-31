namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsMac = Org.BouncyCastle.Tls.Crypto.ITlsMac;
using TlsMacOutputStream = Org.BouncyCastle.Tls.Crypto.TlsMacOutputStream;

/// <summary>
/// Implements cookie generation/verification for a DTLS server as described in RFC 4347,
/// 4.2.1. Denial of Service Countermeasures.
/// </summary>
/// <remarks>
/// <para>
/// RFC 4347 4.2.1 additionally recommends changing the secret frequently. This class does not handle that
/// internally, so the instance should be replaced instead.
/// </para><para>
/// DTLS 1.2 and earlier only. DTLS 1.3 removed the HelloVerifyRequest and carries its cookie in a
/// HelloRetryRequest instead (RFC 9147 5.1), which is part of the handshake transcript and so needs the first
/// ClientHello's hash and the selected parameters stored in the cookie. This class does not implement that
/// exchange yet, so a server reached through it cannot negotiate DTLS 1.3: <see cref="DtlsServerProtocol"/> fails
/// such a handshake with an internal_error alert at the ServerHello rather than let the client abort it. A
/// server offering <see cref="ProtocolVersion.DTLSv13"/> therefore has to accept connections without this front end,
/// and without any stateless denial-of-service countermeasure, until a HelloRetryRequest cookie exchange is
/// added here.
/// </para>
/// </remarks>
public partial class DtlsVerifier {
	private readonly ITlsCrypto crypto;

	private readonly byte[] macKey;

	public DtlsVerifier(ITlsCrypto crypto) {
		this.crypto = crypto;
		this.macKey = new byte[32];
		crypto.SecureRandom.NextBytes(macKey);
	}

	public virtual DtlsRequest VerifyRequest(byte[] clientID, byte[] data, int dataOff, int dataLen, IDatagramSender sender) {
		try {
			int msgLen = DtlsRecordLayer.ReceiveClientHelloRecord(data, dataOff, dataLen);
			if (msgLen < 0) {
				return null;
			}
			int bodyLength = msgLen - DtlsReliableHandshake.MessageHeaderLength;
			if (bodyLength < 39) {
				return null;
			}
			int msgOff = dataOff + DtlsRecordLayer.RecordHeaderLength;
			ByteArrayInputStream buf = DtlsReliableHandshake.ReceiveClientHelloMessage(data, msgOff, msgLen);
			if (buf == null) {
				return null;
			}
			ByteArrayOutputStream macInput = new ByteArrayOutputStream(bodyLength);
			ClientHello clientHello = ClientHello.Parse(buf, macInput);
			if (clientHello == null) {
				return null;
			}
			long recordSeq = TlsUtilities.ReadUint48(data, dataOff + 5);
			byte[] cookie = clientHello.Cookie;
			ITlsMac mac = crypto.CreateHmac(MacAlgorithm.hmac_sha256);
			mac.SetKey(macKey, 0, macKey.Length);
			mac.Update(clientID, 0, clientID.Length);
			macInput.WriteTo(new TlsMacOutputStream(mac));
			byte[] expectedCookie = mac.CalculateMac();
			if (Arrays.ConstantTimeAreEqual(expectedCookie, cookie)) {
				byte[] message = TlsUtilities.CopyOfRangeExact(data, msgOff, msgOff + msgLen);
				return new DtlsRequest(recordSeq, message, clientHello);
			}
			DtlsReliableHandshake.SendHelloVerifyRequest(sender, recordSeq, expectedCookie);
		}
		catch (System.IO.IOException e) {
			// Ignore
		}
		return null;
	}
}
