namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;

public partial class ClientHello {
	private readonly ProtocolVersion version;

	private readonly byte[] random;

	private readonly byte[] sessionID;

	private readonly byte[] cookie;

	private readonly int[] cipherSuites;

	private readonly Hashtable<object, object> extensions;

	private readonly int bindersSize;

	public ClientHello(ProtocolVersion version, byte[] random, byte[] sessionID, byte[] cookie, int[] cipherSuites, System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int bindersSize) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		this.version = version;
		this.random = random;
		this.sessionID = sessionID;
		this.cookie = cookie;
		this.cipherSuites = cipherSuites;
		this.extensions = extensions_;
		this.bindersSize = bindersSize;
	}

	public virtual int BindersSize {
		get {
			return bindersSize;
		}
	}

	public virtual int[] CipherSuites {
		get {
			return cipherSuites;
		}
	}

	/*
	 * @deprecated Use {@link #getVersion()} instead.
	 */
	public virtual ProtocolVersion GetClientVersion() {
		return version;
	}

	public virtual byte[] Cookie {
		get {
			return cookie;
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

	/*
	 * Encode this {@link ClientHello} to an {@link OutputStream}.
	 *
	 * @param output
	 *            the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(TlsContext context, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (bindersSize < 0) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		TlsUtilities.WriteVersion(version, output_);
		output_.Write(random);
		TlsUtilities.WriteOpaque8(sessionID, output_);
		if (null != cookie) {
			TlsUtilities.WriteOpaque8(cookie, output_);
		}
		TlsUtilities.WriteUint16ArrayWithUint16Length(cipherSuites, output_);
		TlsUtilities.WriteUint8ArrayWithUint8Length(new short[] { CompressionMethod._null }, output_);
		TlsProtocol.WriteExtensions(output_, extensions, bindersSize);
	}

	/*
	 * Parse a {@link ClientHello} from a {@link ByteArrayInputStream}.
	 *
	 * @param messageInput
	 *            the {@link ByteArrayInputStream} to parse from.
	 * @param dtlsOutput
	 *            for DTLS this should be non-null; the input is copied to this
	 *            {@link OutputStream}, minus the cookie field.
	 * @return a {@link ClientHello} object.
	 * @throws TlsFatalAlert
	 */
	public static ClientHello Parse(ByteArrayInputStream messageInput, OutputStream dtlsOutput) {
		try {
			return ImplParse(messageInput, dtlsOutput);
		}
		catch (TlsFatalAlert e) {
			throw e;
		}
		catch (System.IO.IOException e) {
			throw new TlsFatalAlert(AlertDescription.decode_error, e);
		}
	}

	private static ClientHello ImplParse(ByteArrayInputStream messageInput, OutputStream dtlsOutput) {
		InputStream input = messageInput;
		if (null != dtlsOutput) {
			input = new TeeInputStream(input, dtlsOutput);
		}
		ProtocolVersion clientVersion = TlsUtilities.ReadVersion(input);
		byte[] random = TlsUtilities.ReadFully(32, input);
		byte[] sessionID = TlsUtilities.ReadOpaque8(input, 0, 32);
		byte[] cookie = null;
		if (null != dtlsOutput) {
			/*
			 * RFC 6347 This specification increases the cookie size limit to 255 bytes for greater
			 * future flexibility. The limit remains 32 for previous versions of DTLS.
			 */
			int maxCookieLength = ProtocolVersion.DTLSv12.IsEqualOrEarlierVersionOf(clientVersion) ? 255 : 32;
			cookie = TlsUtilities.ReadOpaque8(messageInput, 0, maxCookieLength);
		}
		int cipher_suites_length = TlsUtilities.ReadUint16(input);
		if (cipher_suites_length < 2 || (cipher_suites_length & 1) != 0 || messageInput.Available() < cipher_suites_length) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		/*
		 * NOTE: "If the session_id field is not empty (implying a session resumption request) this
		 * vector must include at least the cipher_suite from that session."
		 */
		int[] cipherSuites = TlsUtilities.ReadUint16Array(cipher_suites_length / 2, input);
		short[] compressionMethods = TlsUtilities.ReadUint8ArrayWithUint8Length(input, 1);
		if (!Arrays.Contains(compressionMethods, CompressionMethod._null)) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		/*
		 * NOTE: Can't use TlsProtocol.readExtensions directly because TeeInputStream a) won't have
		 * 'available()' method in the FIPS provider, b) isn't a ByteArrayInputStream.
		 */
		Hashtable<object, object> extensions = null;
		if (messageInput.Available() > 0) {
			byte[] extBytes = TlsUtilities.ReadOpaque16(input);
			TlsProtocol.AssertEmpty(messageInput);
			extensions = TlsProtocol.ReadExtensionsDataClientHello(extBytes);
		}
		return new ClientHello(clientVersion, random, sessionID, cookie, cipherSuites, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions), -1);
	}
}
