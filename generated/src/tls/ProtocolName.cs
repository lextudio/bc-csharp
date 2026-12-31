namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>RFC 7301 Represents a protocol name for use with ALPN.</summary>
public sealed partial class ProtocolName {
	public static ProtocolName AsRawBytes(byte[] bytes) {
		return new ProtocolName(Arrays.Clone(bytes));
	}

	public static ProtocolName AsUtf8Encoding(string name) {
		return new ProtocolName(Strings.ToUtf8ByteArray(name));
	}

	public static readonly ProtocolName Http_1_1 = AsUtf8Encoding("http/1.1");

	public static readonly ProtocolName Spdy_1 = AsUtf8Encoding("spdy/1");

	public static readonly ProtocolName Spdy_2 = AsUtf8Encoding("spdy/2");

	public static readonly ProtocolName Spdy_3 = AsUtf8Encoding("spdy/3");

	public static readonly ProtocolName Stun_Turn = AsUtf8Encoding("stun.turn");

	public static readonly ProtocolName Stun_Nat_Discovery = AsUtf8Encoding("stun.nat-discovery");

	public static readonly ProtocolName Http_2_Tls = AsUtf8Encoding("h2");

	public static readonly ProtocolName Http_2_Tcp = AsUtf8Encoding("h2c");

	public static readonly ProtocolName WebRtc = AsUtf8Encoding("webrtc");

	public static readonly ProtocolName WebRtc_Confidential = AsUtf8Encoding("c-webrtc");

	public static readonly ProtocolName Ftp = AsUtf8Encoding("ftp");

	public static readonly ProtocolName Imap = AsUtf8Encoding("imap");

	public static readonly ProtocolName Pop3 = AsUtf8Encoding("pop3");

	public static readonly ProtocolName ManageSieve = AsUtf8Encoding("managesieve");

	public static readonly ProtocolName Coap = AsUtf8Encoding("coap");

	public static readonly ProtocolName Xmpp_Client = AsUtf8Encoding("xmpp-client");

	public static readonly ProtocolName Xmpp_Server = AsUtf8Encoding("xmpp-server");

	public static readonly ProtocolName Acme_Tls_1 = AsUtf8Encoding("acme-tls/1");

	public static readonly ProtocolName Oasis_Mqtt = AsUtf8Encoding("mqtt");

	public static readonly ProtocolName Dns_Over_Tls = AsUtf8Encoding("dot");

	public static readonly ProtocolName Ntske_1 = AsUtf8Encoding("ntske/1");

	public static readonly ProtocolName SnuRpc = AsUtf8Encoding("sunrpc");

	public static readonly ProtocolName Http_3 = AsUtf8Encoding("h3");

	public static readonly ProtocolName Smb_2 = AsUtf8Encoding("smb");

	public static readonly ProtocolName Irc = AsUtf8Encoding("irc");

	public static readonly ProtocolName Nntp_Reading = AsUtf8Encoding("nntp");

	public static readonly ProtocolName Nntp_Transit = AsUtf8Encoding("nnsp");

	public static readonly ProtocolName Dns_Over_Quic = AsUtf8Encoding("doq");

	private readonly byte[] bytes;

	private ProtocolName(byte[] bytes) {
		if (bytes == null) {
			throw new System.ArgumentException("'bytes' cannot be null");
		}
		if (bytes.Length < 1 || bytes.Length > 255) {
			throw new System.ArgumentException("'bytes' must have length from 1 to 255");
		}
		this.bytes = bytes;
	}

	public byte[] Bytes {
		get {
			return Arrays.Clone(bytes);
		}
	}

	public string Utf8Decoding {
		get {
			return Strings.FromUtf8ByteArray(bytes);
		}
	}

	/// <summary>Encode this <see cref="ProtocolName"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteOpaque8(bytes, output_);
	}

	/// <summary>Parse a <see cref="ProtocolName"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="ProtocolName"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static ProtocolName Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		return new ProtocolName(TlsUtilities.ReadOpaque8(input_, 1));
	}

	public override bool Equals(object obj) {
		return obj is ProtocolName && Arrays.AreEqual(bytes, ((ProtocolName)obj).bytes);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(bytes);
	}
}
