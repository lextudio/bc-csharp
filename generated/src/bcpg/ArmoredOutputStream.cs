namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Output stream that writes data in ASCII Armored format.
 * <p>
 * Note 1: close() needs to be called on an ArmoredOutputStream to write the final checksum. flush() will not do this as
 * other classes assume it is always fine to call flush() - it is not though if the checksum gets output.
 * Note 2: as multiple PGP blobs are often written to the same stream, close() does not close the underlying stream.
 * </p>
 */
public partial class ArmoredOutputStream : OutputStream {
	public const string VERSION_HDR = "Version";

	public const string COMMENT_HDR = "Comment";

	public const string MESSAGE_ID_HDR = "MessageID";

	public const string HASH_HDR = "Hash";

	public const string CHARSET_HDR = "Charset";

	private const string headerStart = "-----BEGIN PGP ";

	private const string headerTail = "-----";

	private const string footerStart = "-----END PGP ";

	private const string footerTail = "-----";

	public const string DEFAULT_VERSION = "BCPG v1.88-SNAPSHOT";

	private static readonly byte[] encodingTable = new byte[] { unchecked((byte)('A')), unchecked((byte)('B')), unchecked((byte)('C')), unchecked((byte)('D')), unchecked((byte)('E')), unchecked((byte)('F')), unchecked((byte)('G')), unchecked((byte)('H')), unchecked((byte)('I')), unchecked((byte)('J')), unchecked((byte)('K')), unchecked((byte)('L')), unchecked((byte)('M')), unchecked((byte)('N')), unchecked((byte)('O')), unchecked((byte)('P')), unchecked((byte)('Q')), unchecked((byte)('R')), unchecked((byte)('S')), unchecked((byte)('T')), unchecked((byte)('U')), unchecked((byte)('V')), unchecked((byte)('W')), unchecked((byte)('X')), unchecked((byte)('Y')), unchecked((byte)('Z')), unchecked((byte)('a')), unchecked((byte)('b')), unchecked((byte)('c')), unchecked((byte)('d')), unchecked((byte)('e')), unchecked((byte)('f')), unchecked((byte)('g')), unchecked((byte)('h')), unchecked((byte)('i')), unchecked((byte)('j')), unchecked((byte)('k')), unchecked((byte)('l')), unchecked((byte)('m')), unchecked((byte)('n')), unchecked((byte)('o')), unchecked((byte)('p')), unchecked((byte)('q')), unchecked((byte)('r')), unchecked((byte)('s')), unchecked((byte)('t')), unchecked((byte)('u')), unchecked((byte)('v')), unchecked((byte)('w')), unchecked((byte)('x')), unchecked((byte)('y')), unchecked((byte)('z')), unchecked((byte)('0')), unchecked((byte)('1')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')), unchecked((byte)('8')), unchecked((byte)('9')), unchecked((byte)('+')), unchecked((byte)('/')) };

	/*
	 * encode the input data producing a base 64 encoded byte array.
	 */
	private static void Encode(OutputStream @out, byte[] data, int len) {
		int d1;
		int d2;
		int d3;
		switch (len) {
		case 1:
			d1 = data[0] & 0xFF;
			@out.Write((sbyte)encodingTable[(d1 >>> 2) & 0x3f]);
			@out.Write((sbyte)encodingTable[(d1 << 4) & 0x3f]);
			@out.Write('=');
			@out.Write('=');
			break;
		case 2:
			d1 = data[0] & 0xFF;
			d2 = data[1] & 0xFF;
			@out.Write((sbyte)encodingTable[(d1 >>> 2) & 0x3f]);
			@out.Write((sbyte)encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f]);
			@out.Write((sbyte)encodingTable[(d2 << 2) & 0x3f]);
			@out.Write('=');
			break;
		case 3:
			d1 = data[0] & 0xFF;
			d2 = data[1] & 0xFF;
			d3 = data[2] & 0xFF;
			@out.Write((sbyte)encodingTable[(d1 >>> 2) & 0x3f]);
			@out.Write((sbyte)encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f]);
			@out.Write((sbyte)encodingTable[((d2 << 2) | (d3 >>> 6)) & 0x3f]);
			@out.Write((sbyte)encodingTable[d3 & 0x3f]);
			break;
		default:
			throw new System.IO.IOException("unknown length in encode");
		}
	}

	/*
	 * encode the input data producing a base 64 encoded byte array.
	 */
	private static void Encode3(OutputStream @out, byte[] data) {
		int d1 = data[0] & 0xFF;
		int d2 = data[1] & 0xFF;
		int d3 = data[2] & 0xFF;
		@out.Write((sbyte)encodingTable[(d1 >>> 2) & 0x3f]);
		@out.Write((sbyte)encodingTable[((d1 << 4) | (d2 >>> 4)) & 0x3f]);
		@out.Write((sbyte)encodingTable[((d2 << 2) | (d3 >>> 6)) & 0x3f]);
		@out.Write((sbyte)encodingTable[d3 & 0x3f]);
	}

	internal OutputStream @out;

	internal byte[] buf = new byte[3];

	internal int bufPtr = 0;

	internal Crc24 crc = new FastCrc24();

	internal int chunkCount = 0;

	internal int lastb;

	internal bool start = true;

	internal bool clearText = false;

	internal bool newLine = false;

	// clear text written since beginClearText(), and the last of it was not a LF
	internal bool clearTextUnterminated = false;

	internal string nl = Strings.LineSeparator();

	internal string type;

	internal readonly Hashtable<string, List<string>> headers = new Hashtable<string, List<string>>();

	/*
	 * Constructs an armored output stream with {@link #resetHeaders() default headers}.
	 *
	 * @param out the OutputStream to wrap.
	 */
	public ArmoredOutputStream(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		this.@out = out_;
		if (nl == null) {
			nl = "\r\n";
		}
		SetHeader(VERSION_HDR, DEFAULT_VERSION);
	}

	/*
	 * Constructs an armored output stream with default and custom headers.
	 *
	 * @param out     the OutputStream to wrap.
	 * @param headers additional headers that add to or override the {@link #resetHeaders() default
	 *                headers}.
	 */
	public ArmoredOutputStream(System.IO.Stream @out, System.Collections.Generic.IDictionary<System.String,System.String> headers) : this(Org.BouncyCastle.Sharpen.OutputStream.From(@out)) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		Hashtable<string, string> headers_ = Org.BouncyCastle.Sharpen.NetCollections.From(headers, (Hashtable<string, string>)null);
		Enumeration<string> e = headers_.Keys();
		while (e.HasMoreElements()) {
			string key = e.NextElement();
			List<string> headerList = new ArrayList<string>();
			headerList.Add(headers_.Get(key));
			this.headers.Put(key, headerList);
		}
	}

	internal ArmoredOutputStream(OutputStream @out, ArmoredOutputStream.Builder builder) : this(@out) {
		if (!builder.computeCRCSum) {
			crc = null;
		}
		this.headers.Clear();
		Map<string, List<string>> headerMap = builder.headers;
		foreach (string key in headerMap.KeySet()) {
			this.headers.Put(key, headerMap.Get(key));
		}
	}

	/*
	 * Set an additional header entry. Any current value(s) under the same name will be
	 * replaced by the new one. A null value will clear the entry for name.
	 *
	 * @param name  the name of the header entry.
	 * @param value the value of the header entry.
	 * @deprecated use appropriate methods in {@link Builder} instead.
	 */
	public virtual void SetHeader(string name, string value) {
		if (value == null) {
			this.headers.Remove(name);
		}
		else {
			List<string> valueList = headers.Get(name);
			if (valueList == null) {
				valueList = new ArrayList<string>();
				headers.Put(name, valueList);
			}
			else {
				valueList.Clear();
			}
			valueList.Add(value);
		}
	}

	/*
	 * Remove all headers.
	 *
	 * @deprecated use appropriate methods in {@link Builder} instead.
	 */
	public virtual void ClearHeaders() {
		headers.Clear();
	}

	/*
	 * Set an additional header entry. The current value(s) will continue to exist together
	 * with the new one. Adding a null value has no effect.
	 *
	 * @param name  the name of the header entry.
	 * @param value the value of the header entry.
	 * @deprecated use appropriate methods in {@link Builder} instead
	 */
	public virtual void AddHeader(string name, string value) {
		if (value == null || name == null) {
			return;
		}
		List<string> valueList = headers.Get(name);
		if (valueList == null) {
			valueList = new ArrayList<string>();
			headers.Put(name, valueList);
		}
		valueList.Add(value);
	}

	/*
	 * Reset the headers to only contain a Version string (if one is present)
	 *
	 * @deprecated use {@link Builder#clearHeaders()} instead.
	 */
	public virtual void ResetHeaders() {
		List<string> versions = headers.Get(VERSION_HDR);
		headers.Clear();
		if (versions != null) {
			headers.Put(VERSION_HDR, versions);
		}
	}

	/*
	 * Start a clear text signed message - backwards compatibility.
	 *
	 * @param hashAlgorithm hash algorithm
	 */
	public virtual void BeginClearText(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		BeginClearText(new int[] { hashAlgorithm_ });
	}

	/*
	 * Start a clear text signed message.
	 * <p>
	 * The text written afterwards is dash-escaped line by line. Only a LF (or CR LF) ends a line;
	 * a CR not followed by a LF is part of the text, as in RFC 9580 sec. 7, so when calculating the
	 * signature split the text into lines on LF only and strip trailing white space, CR included.
	 * </p>
	 *
	 * @param hashAlgorithms hash algorithms
	 */
	public virtual void BeginClearText(params int[] hashAlgorithms) {
		StringBuilder sb = new StringBuilder("-----BEGIN PGP SIGNED MESSAGE-----");
		sb.Append(nl);
		foreach (int hashAlgorithm in hashAlgorithms) {
			string hash;
			switch (hashAlgorithm) {
			case IHashAlgorithmTags.MD5:
				hash = "MD5";
				break;
			case IHashAlgorithmTags.SHA1:
				hash = "SHA1";
				break;
			case IHashAlgorithmTags.RIPEMD160:
				hash = "RIPEMD160";
				break;
			case IHashAlgorithmTags.MD2:
				hash = "MD2";
				break;
			case IHashAlgorithmTags.SHA256:
				hash = "SHA256";
				break;
			case IHashAlgorithmTags.SHA384:
				hash = "SHA384";
				break;
			case IHashAlgorithmTags.SHA512:
				hash = "SHA512";
				break;
			case IHashAlgorithmTags.SHA224:
				hash = "SHA224";
				break;
			case IHashAlgorithmTags.SHA3_256:
			case IHashAlgorithmTags.SHA3_256_OLD:
				hash = "SHA3-256";
				break;
			case IHashAlgorithmTags.SHA3_384:
				// OLD
				hash = "SHA3-384";
				break;
			case IHashAlgorithmTags.SHA3_512:
			case IHashAlgorithmTags.SHA3_512_OLD:
				hash = "SHA3-512";
				break;
			case IHashAlgorithmTags.SHA3_224:
				hash = "SHA3-224";
				break;
			default:
				throw new System.IO.IOException("unknown hash algorithm tag in beginClearText: " + hashAlgorithm);
			}
			sb.Append(HASH_HDR).Append(": ").Append(hash).Append(nl);
		}
		sb.Append(nl);
		Write(sb.ToString());
		clearText = true;
		newLine = true;
		lastb = 0;
		clearTextUnterminated = false;
	}

	/*
	 * End the clear text of a cleartext signed message. If the text written did not end with a
	 * LF, a line ending is written before the signature armor that follows, as the signature
	 * armor must start a line (a CR not followed by a LF does not end one, see beginClearText).
	 */
	public virtual void EndClearText() {
		clearText = false;
	}

	private void WriteHeaderEntry(string name, string value) {
		// Single chokepoint for every header-setting path (deprecated setHeader/addHeader, the
		// Hashtable constructor and the Builder). A CR or LF in a name or value would inject extra
		// armor header lines, and a blank line would terminate the header block early with the rest
		// parsed as base64 body -- an armor header injection. Reject it here so no path can forge it.
		if (HasLineBreak(name) || HasLineBreak(value)) {
			throw new System.ArgumentException("armor header must not contain CR/LF");
		}
		Write(name);
		Write(": ");
		Write(value);
		Write(nl);
	}

	private static bool HasLineBreak(string s) {
		return s != null && (s.IndexOfOrdinal('\r') >= 0 || s.IndexOfOrdinal('\n') >= 0);
	}

	public override void Write(int b) {
		if (clearText) {
			@out.Write(b);
			// RFC 9580 sec. 7: a line ends with LF (or CR LF); a CR not followed by LF is part of
			// the text, so a dash after one is not at the start of a line and is not escaped
			// (github #2553).
			if (newLine && b == '-') {
				@out.Write(' ');
				@out.Write('-');
				// dash escape
			}
			newLine = (b == '\n');
			clearTextUnterminated = !newLine;
			lastb = b;
			return;
		}
		if (start) {
			if (clearTextUnterminated) {
				// the signature armor must start on a line of its own
				Write(lastb == '\r' ? "\n" : nl);
				clearTextUnterminated = false;
			}
			bool newPacket = (b & 0x40) != 0;
			int tag = 0;
			if (newPacket) {
				tag = b & 0x3f;
			}
			else {
				tag = (b & 0x3f) >> 2;
			}
			switch (tag) {
			case IPacketTags.PUBLIC_KEY:
				type = "PUBLIC KEY BLOCK";
				break;
			case IPacketTags.SECRET_KEY:
				type = "PRIVATE KEY BLOCK";
				break;
			case IPacketTags.SIGNATURE:
				type = "SIGNATURE";
				break;
			default:
				type = "MESSAGE";
				break;
			}
			Write(headerStart);
			Write(type);
			Write(headerTail);
			Write(nl);
			if (headers.ContainsKey(VERSION_HDR)) {
				WriteHeaderEntry(VERSION_HDR, headers.Get(VERSION_HDR).Get(0));
			}
			Enumeration<string> e = headers.Keys();
			while (e.HasMoreElements()) {
				string key = e.NextElement();
				if (!key.Equals(VERSION_HDR)) {
					List<string> values = headers.Get(key);
					for (Iterator<string> it = values.Iterator(); it.HasNext(); ) {
						WriteHeaderEntry(key, it.Next());
					}
				}
			}
			Write(nl);
			start = false;
		}
		if (bufPtr == 3) {
			if (crc != null) {
				crc.Update3(buf, 0);
			}
			Encode3(@out, buf);
			bufPtr = 0;
			if ((++chunkCount & 0xf) == 0) {
				Write(nl);
			}
		}
		buf[bufPtr++] = (byte)b;
	}

	public override void Flush() {
	}

	/*
	 * <b>Note</b>: close() does not close the underlying stream. So it is possible to write
	 * multiple objects using armoring to a single stream.
	 */
	public override void Close() {
		if (type != null) {
			if (bufPtr > 0) {
				if (crc != null) {
					for (int i = 0; i < bufPtr; ++i) {
						crc.Update(buf[i] & 0xFF);
					}
				}
				Encode(@out, buf, bufPtr);
			}
			Write(nl);
			if (crc != null) {
				@out.Write('=');
				int crcV = crc.Value;
				buf[0] = (byte)(crcV >>> 16);
				buf[1] = (byte)(crcV >>> 8);
				buf[2] = (byte)crcV;
				Encode3(@out, buf);
				Write(nl);
			}
			Write(footerStart);
			Write(type);
			Write(footerTail);
			Write(nl);
			@out.Flush();
			type = null;
			start = true;
		}
	}

	private void Write(string @string) {
		@out.Write(Strings.ToUtf8ByteArray(@string));
	}

	public static ArmoredOutputStream.Builder DoBuilder() {
		return new ArmoredOutputStream.Builder();
	}

	public partial class Builder {
		internal readonly Map<string, List<string>> headers = new HashMap<string, List<string>>();

		internal bool computeCRCSum = true;

		internal Builder() {
		}

		public virtual ArmoredOutputStream Build(System.IO.Stream outputStream) {
			OutputStream outputStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outputStream);
			return new ArmoredOutputStream(outputStream_, this);
		}

		/*
		 * Set a <pre>Version:</pre> header.
		 * Note: Adding version headers to ASCII armored output is discouraged to minimize metadata.
		 *
		 * @param version version
		 * @return builder
		 */
		public virtual ArmoredOutputStream.Builder SetVersion(string version) {
			return SetSingletonHeader(VERSION_HDR, version);
		}

		/*
		 * Replace the <pre>Comment:</pre> header field with the given comment.
		 * If the comment contains newlines, multiple headers will be added, one for each newline.
		 * If the comment is <pre>null</pre>, then the output will contain no comments.
		 *
		 * @param comment comment
		 * @return builder
		 */
		public virtual ArmoredOutputStream.Builder SetComment(string comment) {
			return ReplaceHeader(COMMENT_HDR, comment);
		}

		/*
		 * Replace the <pre>MessageID:</pre> header field with the given messageId.
		 *
		 * @param messageId message ID
		 * @return builder
		 */
		public virtual ArmoredOutputStream.Builder SetMessageID(string messageId) {
			return ReplaceHeader(MESSAGE_ID_HDR, messageId);
		}

		/*
		 * Replace the <pre>Charset:</pre> header with the given value.
		 *
		 * @param charset charset
		 * @return builder
		 */
		public virtual ArmoredOutputStream.Builder SetCharset(string charset) {
			return ReplaceHeader(CHARSET_HDR, charset);
		}

		/*
		 * Add the given value as one or more additional <pre>Comment:</pre> headers to the already present comments.
		 * If the comment contains newlines, multiple headers will be added, one for each newline.
		 * If the comment is <pre>null</pre>, this method does nothing.
		 *
		 * @param comment comment
		 * @return builder
		 */
		public virtual ArmoredOutputStream.Builder AddComment(string comment) {
			return AddHeader(COMMENT_HDR, comment);
		}

		public virtual ArmoredOutputStream.Builder AddEllipsizedComment(string comment) {
			int availableCommentCharsPerLine = 64 - (COMMENT_HDR.Length + 2);
			// ASCII armor width - header len
			comment = comment.TrimAscii();
			if (comment.Length > availableCommentCharsPerLine) {
				comment = comment.SubstringTo(0, availableCommentCharsPerLine - 1) + '\u2026';
			}
			return AddComment(comment);
		}

		public virtual ArmoredOutputStream.Builder AddSplitMultilineComment(string comment) {
			int availableCommentCharsPerLine = 64 - (COMMENT_HDR.Length + 2);
			// ASCII armor width - header len
			comment = comment.TrimAscii();
			foreach (string line_each in comment.SplitRegex("\n")) {
				string line = line_each;
				while (line.Length > availableCommentCharsPerLine) {
					// split comment into multiple lines
					AddComment(comment.SubstringTo(0, availableCommentCharsPerLine));
					line = line.Substring(availableCommentCharsPerLine).TrimAscii();
				}
				if (line.Length != 0) {
					AddComment(line);
				}
			}
			return this;
		}

		/*
		 * Set and replace the given header value with a single-line header.
		 * If the value is <pre>null</pre>, this method will remove the header entirely.
		 *
		 * @param key   header key
		 * @param value header value
		 * @return builder
		 */
		internal ArmoredOutputStream.Builder SetSingletonHeader(string key, string value) {
			if (value == null || value.TrimAscii().Length == 0) {
				this.headers.Remove(key);
			}
			else {
				string trimmed = value.TrimAscii();
				if (trimmed.IndexOfOrdinal('\n') >= 0 || trimmed.IndexOfOrdinal('\r') >= 0) {
					throw new System.ArgumentException("Armor header value for key " + key + " cannot contain newlines.");
				}
				this.headers.Put(key, Collections.SingletonList<string>(value));
			}
			return this;
		}

		/*
		 * Add a header, splitting it into multiple headers if required (newlines).
		 *
		 * @param key   key
		 * @param value value
		 * @return builder
		 */
		internal ArmoredOutputStream.Builder AddHeader(string key, string value) {
			if (value == null || value.TrimAscii().Length == 0) {
				return this;
			}
			List<string> values = headers.Get(key);
			if (values == null) {
				values = new ArrayList<string>();
				headers.Put(key, values);
			}
			// handle multi-line values; split on CR, LF and CRLF so an embedded bare CR cannot
			// survive into a single header line and forge structure for a lenient armor reader
			string trimmed = value.TrimAscii();
			foreach (string line in trimmed.SplitRegex("\r\n|\r|\n")) {
				string lineTrim = line.TrimAscii();
				if (lineTrim.Length == 0) {
					continue;
				}
				values.Add(lineTrim);
			}
			return this;
		}

		/*
		 * Replace all header values for the given key with the given value.
		 * If the value is <pre>null</pre>, existing headers for the given key are removed.
		 * The value is split into multiple headers if it contains newlines.
		 *
		 * @param key   key
		 * @param value value
		 * @return builder
		 */
		internal ArmoredOutputStream.Builder ReplaceHeader(string key, string value) {
			if (value == null || value.TrimAscii().Length == 0) {
				return this;
			}
			List<string> values = new ArrayList<string>();
			// handle multi-line values; split on CR, LF and CRLF so an embedded bare CR cannot
			// survive into a single header line and forge structure for a lenient armor reader
			string trimmed = value.TrimAscii();
			foreach (string line in trimmed.SplitRegex("\r\n|\r|\n")) {
				string lineTrim = line.TrimAscii();
				if (lineTrim.Length == 0) {
					continue;
				}
				values.Add(lineTrim);
			}
			headers.Put(key, values);
			return this;
		}

		public virtual ArmoredOutputStream.Builder ClearHeaders() {
			headers.Clear();
			return this;
		}

		/*
		 * Enable calculation and inclusion of the CRC check sum (default is true).
		 * @param doComputeCRC true if CRC to be included, false otherwise.
		 * @return the current builder instance.
		 */
		public virtual ArmoredOutputStream.Builder EnableCrc(bool doComputeCRC) {
			this.computeCRCSum = doComputeCRC;
			return this;
		}
	}
}
