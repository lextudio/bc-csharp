namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class ServerHello {
	private static readonly byte[] HELLO_RETRY_REQUEST_MAGIC = new byte[] { unchecked((byte)(0xCF)), unchecked((byte)(0x21)), unchecked((byte)(0xAD)), unchecked((byte)(0x74)), unchecked((byte)(0xE5)), unchecked((byte)(0x9A)), unchecked((byte)(0x61)), unchecked((byte)(0x11)), unchecked((byte)(0xBE)), unchecked((byte)(0x1D)), unchecked((byte)(0x8C)), unchecked((byte)(0x02)), unchecked((byte)(0x1E)), unchecked((byte)(0x65)), unchecked((byte)(0xB8)), unchecked((byte)(0x91)), unchecked((byte)(0xC2)), unchecked((byte)(0xA2)), unchecked((byte)(0x11)), unchecked((byte)(0x16)), unchecked((byte)(0x7A)), unchecked((byte)(0xBB)), unchecked((byte)(0x8C)), unchecked((byte)(0x5E)), unchecked((byte)(0x07)), unchecked((byte)(0x9E)), unchecked((byte)(0x09)), unchecked((byte)(0xE2)), unchecked((byte)(0xC8)), unchecked((byte)(0xA8)), unchecked((byte)(0x33)), unchecked((byte)(0x9C)) };

	private readonly ProtocolVersion version;

	private readonly byte[] random;

	private readonly byte[] sessionID;

	private readonly int cipherSuite;

	private readonly Hashtable<object, object> extensions;

	/// <summary>
	/// A TLS 1.3 HelloRetryRequest, i.e. the 4-argument constructor with the 0x0303 'legacy_version' RFC 8446
	/// 4.1.3 gives it.
	/// </summary>
	public ServerHello(byte[] sessionID, int cipherSuite, System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) : this(ProtocolVersion.TLSv12, sessionID, cipherSuite, Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null)) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
	}

	/// <summary>
	/// RFC 8446 4.1.3 and 4.1.4. A HelloRetryRequest, which is a ServerHello whose 'random' is the special
	/// value <see cref="ServerHello.IsHelloRetryRequest"/> recognises, carrying the caller's 'legacy_version': 0x0303 for
	/// TLS 1.3 and 0xFEFD for DTLS 1.3 (RFC 9147 5.3).
	/// </summary>
	public ServerHello(ProtocolVersion version, byte[] sessionID, int cipherSuite, Hashtable<object, object> extensions) : this(version, Arrays.Clone(HELLO_RETRY_REQUEST_MAGIC), sessionID, cipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions)) {
	}

	public ServerHello(ProtocolVersion version, byte[] random, byte[] sessionID, int cipherSuite, System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		this.version = version;
		this.random = random;
		this.sessionID = sessionID;
		this.cipherSuite = cipherSuite;
		this.extensions = extensions_;
	}

	public virtual int CipherSuite {
		get {
			return cipherSuite;
		}
	}

	public virtual System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> Extensions {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions);
		}
	}

	public virtual byte[] Random {
		get {
			return random;
		}
	}

	public virtual byte[] SessionID {
		get {
			return sessionID;
		}
	}

	public virtual ProtocolVersion Version {
		get {
			return version;
		}
	}

	public virtual bool IsHelloRetryRequest {
		get {
			return Arrays.AreEqual(HELLO_RETRY_REQUEST_MAGIC, random);
		}
	}

	/// <summary>Encode this <see cref="ServerHello"/> to an <c>OutputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(ITlsContext context, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteVersion(version, output_);
		output_.Write(random);
		TlsUtilities.WriteOpaque8(sessionID, output_);
		TlsUtilities.WriteUint16(cipherSuite, output_);
		TlsUtilities.WriteUint8(CompressionMethod._null, output_);
		TlsProtocol.WriteExtensions(output_, extensions);
	}

	/// <summary>Parse a <see cref="ServerHello"/> from a <c>ByteArrayInputStream</c>.</summary>
	/// <param name="input">the <c>ByteArrayInputStream</c> to parse from.</param>
	/// <returns>a <see cref="ServerHello"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static ServerHello Parse(ByteArrayInputStream input) {
		ProtocolVersion version = TlsUtilities.ReadVersion(input);
		byte[] random = TlsUtilities.ReadFully(32, input);
		byte[] sessionID = TlsUtilities.ReadOpaque8(input, 0, 32);
		int cipherSuite = TlsUtilities.ReadUint16(input);
		short compressionMethod = TlsUtilities.ReadUint8(input);
		if (CompressionMethod._null != compressionMethod) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		Hashtable<object, object> extensions = TlsProtocol.ReadExtensions(input);
		return new ServerHello(version, random, sessionID, cipherSuite, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
	}
}
