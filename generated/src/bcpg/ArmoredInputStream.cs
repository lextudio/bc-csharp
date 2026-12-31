namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using IStringList = Org.BouncyCastle.Utilities.IStringList;
using Properties = Org.BouncyCastle.Utilities.Properties;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// reader for Base64 armored objects - read the headers and then start returning
/// bytes when the data is reached. An IOException is thrown if the CRC check
/// is detected and fails.
/// </summary>
/// <remarks>
/// <para>
/// By default a missing CRC will not cause an exception. To force CRC detection use:
/// <code>
///     ArmoredInputStream aIn = ...
///
///     aIn.setDetectMissingCRC(true);
/// </code>
/// </para>
/// <para>
/// In the clear text of a cleartext signed message (see <see cref="ArmoredInputStream.IsClearText"/>) a line ends with LF or
/// CR LF; a CR not followed by LF is part of the text, as RFC 9580 sec. 7 and GnuPG treat it, so a
/// dash after one is neither un-escaped nor taken as the start of the signature armor. A caller
/// splitting the text into lines for the signature should therefore split on LF only. The exception
/// is a message whose armor lines themselves end in a bare CR (a classic Mac text file), where a bare
/// CR is the line ending and is returned as LF; setting
/// <see cref="Properties.OpenpgpCsfBareCrLineEnding"/> to "true" treats every
/// message that way, as releases before 1.87 did.
/// </para>
/// <para>
/// By default a cleartext-signed (CSF) message whose payload contains a malformed
/// dash-prefixed line (a leading dash that is neither a "-----" armor header nor a
/// "- " dash-escape, contrary to RFC 4880 7.1) is rejected with an
/// <see cref="ArmoredInputException"/>. Use
/// <see cref="ArmoredInputStream.Builder.SetRejectPrefixedDashesInCsfMessages"/> to relax this.
/// </para>
/// </remarks>
public partial class ArmoredInputStream : InputStream {
	/// <summary>set up the decoding table.</summary>
	private static readonly byte[] decodingTable;

	/// <summary>decode the base 64 encoded input data.</summary>
	/// <returns>the offset the data starts in out.</returns>
	private static int Decode(int in0, int in1, int in2, int in3, byte[] @out) {
		int b1;
		int b2;
		int b3;
		int b4;
		if (in3 < 0) {
			throw new System.IO.EndOfStreamException("unexpected end of file in armored stream.");
		}
		if (in2 == '=') {
			b1 = (sbyte)decodingTable[in0];
			b2 = (sbyte)decodingTable[in1];
			if ((b1 | b2) < 0) {
				throw new ArmoredInputException("invalid armor");
			}
			@out[2] = (byte)((b1 << 2) | (b2 >> 4));
			return 2;
		}
		else if (in3 == '=') {
			b1 = (sbyte)decodingTable[in0];
			b2 = (sbyte)decodingTable[in1];
			b3 = (sbyte)decodingTable[in2];
			if ((b1 | b2 | b3) < 0) {
				throw new ArmoredInputException("invalid armor");
			}
			@out[1] = (byte)((b1 << 2) | (b2 >> 4));
			@out[2] = (byte)((b2 << 4) | (b3 >> 2));
			return 1;
		}
		else {
			b1 = (sbyte)decodingTable[in0];
			b2 = (sbyte)decodingTable[in1];
			b3 = (sbyte)decodingTable[in2];
			b4 = (sbyte)decodingTable[in3];
			if ((b1 | b2 | b3 | b4) < 0) {
				throw new ArmoredInputException("invalid armor");
			}
			@out[0] = (byte)((b1 << 2) | (b2 >> 4));
			@out[1] = (byte)((b2 << 4) | (b3 >> 2));
			@out[2] = (byte)((b3 << 6) | b4);
			return 0;
		}
	}

	/*
	 * Ignore missing CRC checksums.
	 * https://tests.sequoia-pgp.org/#ASCII_Armor suggests that missing CRC sums do not invalidate the message.
	 */
	private bool detectMissingChecksum = false;

	private readonly Crc24 crc;

	internal InputStream @in;

	internal bool start = true;

	internal byte[] outBuf = new byte[3];

	internal int bufPtr = 3;

	internal bool crcFound = false;

	internal bool hasHeaders = true;

	internal string header = null;

	internal bool newLineFound = false;

	internal bool clearText = false;

	internal bool restart = false;

	internal IStringList headerList = Strings.NewList();

	internal int lastC = 0;

	internal int lookAhead = -1;

	internal bool isEndOfStream;

	/*
	 * True when a bare CR (one not followed by LF) is a line ending in the clear text of a
	 * cleartext signed message: the armor itself uses bare CR line endings, or
	 * Properties.OPENPGP_CSF_BARE_CR_LINE_ENDING is set. Otherwise only LF (and so CR LF) ends a
	 * line, and a bare CR is ordinary text.
	 */
	private bool bareCRLineEndings;

	private readonly bool validateAllowedHeaders;

	private readonly bool csfRejectPrefixedDashes;

	private readonly List<string> allowedHeaders;

	/// <summary>
	/// Create a stream for reading a PGP armoured message, parsing up to a header
	/// and then reading the data that follows.
	/// </summary>
	public ArmoredInputStream(System.IO.Stream @in) : this(Org.BouncyCastle.Sharpen.InputStream.From(@in), true) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
	}

	/// <summary>
	/// Create an armoured input stream which will assume the data starts
	/// straight away, or parse for headers first depending on the value of
	/// hasHeaders.
	/// </summary>
	/// <param name="hasHeaders">true if headers are to be looked for, false otherwise.</param>
	public ArmoredInputStream(System.IO.Stream @in, bool hasHeaders) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
		this.@in = in_;
		this.hasHeaders = hasHeaders;
		this.crc = new FastCrc24();
		this.validateAllowedHeaders = false;
		this.csfRejectPrefixedDashes = true;
		this.allowedHeaders = DefaultAllowedHeaders();
		if (hasHeaders) {
			ParseHeaders();
		}
		start = false;
	}

	private ArmoredInputStream(InputStream @in, ArmoredInputStream.Builder builder) {
		this.@in = @in;
		this.hasHeaders = builder.hasHeaders;
		this.detectMissingChecksum = builder.detectMissingCRC;
		this.crc = builder.ignoreCRC ? null : new FastCrc24();
		this.validateAllowedHeaders = builder.validateAllowedHeaders;
		this.csfRejectPrefixedDashes = builder.csfRejectPrefixedDashes;
		this.allowedHeaders = builder.allowedHeaders;
		if (hasHeaders) {
			ParseHeaders();
		}
		if (validateAllowedHeaders) {
			RejectUnknownHeadersInCSFMessages();
		}
		start = false;
	}

	private void RejectUnknownHeadersInCSFMessages() {
		Iterator<string> headerLines = headerList.Iterator();
		string header = (string)headerLines.Next();
		// Only reject unknown headers in cleartext signed messages
		if (!header.StartsWithOrdinal("-----BEGIN PGP SIGNED MESSAGE-----")) {
			return;
		}
		while (headerLines.HasNext()) {
			string headerLine = (string)headerLines.Next();
			if (RejectHeaderLine(allowedHeaders, headerLine)) {
				throw new ArmoredInputException("Illegal ASCII armor header line in clearsigned message encountered: " + headerLine);
			}
		}
	}

	private static bool RejectHeaderLine(List<string> allowedHeaders, string headerLine) {
		for (Iterator<object> it = allowedHeaders.Iterator(); it.HasNext(); ) {
			if (headerLine.StartsWithOrdinal(((string)it.Next()) + ": ")) {
				return false;
			}
		}
		return true;
	}

	public override int Available() {
		return @in.Available();
	}

	private const int DEFAULT_MAX_ARMOR_HEADER_LENGTH = 4096;

	private const int DEFAULT_MAX_ARMOR_HEADERS = 64;

	/// <summary>
	/// A configured limit that cannot be one leaves the default in place, so a mistyped value
	/// cannot turn the limit off.
	/// </summary>
	private static int ArmorLimit(string propertyName, int defaultValue) {
		int value = Properties.AsInteger(propertyName, defaultValue);
		return value > 0 ? value : defaultValue;
	}

	private bool ParseHeaders() {
		header = null;
		int c;
		int last = 0;
		bool headerFound = false;
		headerList = Strings.NewList();
		//
		// if restart we already have a header
		//
		if (restart) {
			headerFound = true;
		}
		else {
			while ((c = @in.Read()) >= 0) {
				if (c == '-' && (last == 0 || last == '\n' || last == '\r')) {
					headerFound = true;
					break;
				}
				last = c;
			}
		}
		bool crSeen = false;
		bool lfSeen = false;
		if (headerFound) {
			bool eolReached = false;
			bool crLf = false;
			/*
			 * The headers are parsed as the stream is constructed, so these bound what wrapping an
			 * untrusted stream can allocate before the caller has read a byte: a "header line" that
			 * never reaches a terminator, and header lines that never stop arriving.
			 */
			int maxHeaderLength = ArmorLimit(Properties.OpenpgpMaxArmorHeaderLength, DEFAULT_MAX_ARMOR_HEADER_LENGTH);
			int maxHeaders = ArmorLimit(Properties.OpenpgpMaxArmorHeaders, DEFAULT_MAX_ARMOR_HEADERS);
			ByteArrayOutputStream buf = new ByteArrayOutputStream();
			buf.Write('-');
			if (restart) {
				buf.Write('-');
			}
			while ((c = @in.Read()) >= 0) {
				if (last == '\r' && c == '\n') {
					crLf = true;
				}
				if (c == '\r') {
					crSeen = true;
				}
				else if (c == '\n') {
					lfSeen = true;
				}
				if (eolReached && (last != '\r' && c == '\n')) {
					break;
				}
				if (eolReached && c == '\r') {
					break;
				}
				if (c == '\r' || (last != '\r' && c == '\n')) {
					string line;
					try {
						line = Strings.FromUtf8ByteArray(buf.ToByteArray());
					}
					catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
						throw new ArmoredInputException(e.Message);
					}
					if (line.TrimAscii().Length == 0) {
						break;
					}
					if (headerList.Size() != 0 && line.IndexOfOrdinal(':') < 0) {
						throw new ArmoredInputException("invalid armor header");
					}
					if (headerList.Size() >= maxHeaders) {
						throw new ArmoredInputException("more than " + maxHeaders + " armor headers (see " + Properties.OpenpgpMaxArmorHeaders + ")");
					}
					headerList.Add(line);
					buf.Reset();
				}
				if (c != '\n' && c != '\r') {
					if (buf.Size() >= maxHeaderLength) {
						throw new ArmoredInputException("armor header line exceeds " + maxHeaderLength + " bytes (see " + Properties.OpenpgpMaxArmorHeaderLength + ")");
					}
					buf.Write(c);
					eolReached = false;
				}
				else {
					if (c == '\r' || (last != '\r' && c == '\n')) {
						eolReached = true;
					}
				}
				last = c;
			}
			if (crLf) {
				int nl = @in.Read();
				// skip last \n
				if (nl != '\n') {
					throw new ArmoredInputException("inconsistent line endings in headers");
				}
			}
		}
		if (headerList.Size() > 0) {
			header = headerList.Get(0);
		}
		clearText = "-----BEGIN PGP SIGNED MESSAGE-----".Equals(header);
		newLineFound = true;
		if (clearText) {
			// An armor whose own lines end in a bare CR - no LF anywhere in its headers - is a
			// classic Mac (CR-only) text file, so a bare CR is its line ending; in any other
			// message it is ordinary text (github #2553).
			bareCRLineEndings = (crSeen && !lfSeen) || Properties.IsOverrideSet(Properties.OpenpgpCsfBareCrLineEnding);
		}
		return headerFound;
	}

	/// <value>
	/// true if we are inside the clear text section of a PGP
	/// signed message.
	/// </value>
	public virtual bool IsClearText {
		get {
			return clearText;
		}
	}

	/// <value>true if the stream is actually at end of file.</value>
	public virtual bool IsEndOfStream {
		get {
			return isEndOfStream;
		}
	}

	/// <summary>Return the armor header line (if there is one)</summary>
	/// <value>the armor header line, null if none present.</value>
	public virtual string ArmorHeaderLine {
		get {
			return header;
		}
	}

	/// <summary>Return the armor headers (the lines after the armor header line),</summary>
	/// <value>an array of armor headers, null if there aren't any.</value>
	public virtual string[] ArmorHeaders {
		get {
			if (headerList.Size() <= 1) {
				return null;
			}
			return headerList.ToStringArray(1, headerList.Size());
		}
	}

	private int ReadIgnoreSpace() {
		int c = @in.Read();
		while (c == ' ' || c == '\t' || c == '\u000c' || c == '\u000b') {
			c = @in.Read();
		}
		if (c >= 128) {
			throw new ArmoredInputException("invalid armor");
		}
		return c;
	}

	/*
	 * In a CR-only message (see bareCRLineEndings) hand a bare CR line ending to the caller as a
	 * LF, so that a caller splitting the clear text into lines need only look for LF.
	 */
	private int TranslateBareCR(int c) {
		if (bareCRLineEndings && c == '\r') {
			int next = @in.Read();
			lookAhead = next;
			if (next != '\n') {
				return '\n';
			}
		}
		return c;
	}

	public override int Read() {
		int c;
		if (start) {
			if (hasHeaders) {
				ParseHeaders();
			}
			if (crc != null) {
				crc.Reset();
			}
			start = false;
		}
		if (clearText) {
			if (lookAhead != -1) {
				// Replay a byte read past while resolving a line-leading dash (see the
				// malformed branch below). Fall through so it still updates newLineFound /
				// lastC rather than being returned blind - otherwise a pushed-back '\n'
				// would not be recognised as a line start and the next armor boundary
				// would be consumed as clear text.
				c = lookAhead;
				lookAhead = -1;
			}
			else {
				c = @in.Read();
			}
			c = TranslateBareCR(c);
			// RFC 9580 sec. 7: a line ends with LF (or CR LF); a CR not followed by LF is part
			// of the text, so a dash after one is neither dash-escaped nor an armor boundary.
			if (c == '\n') {
				newLineFound = true;
			}
			else if (newLineFound && c == '-') {
				int next = @in.Read();
				if (next == '-') {
					clearText = false;
					start = true;
					restart = true;
				}
				else if (next == ' ') {
					c = TranslateBareCR(@in.Read());
				}
				else {
					// RFC 4880 7.1: in dash-escaped text every line beginning with a dash
					// is prefixed with "- "; a leading dash that is neither a "--" header
					// nor a "- " escape means the message is malformed.
					if (csfRejectPrefixedDashes) {
						throw new ArmoredInputException("Prefixed dash without trailing space encountered. CSF-signed message malformed.");
					}
					// Lenient: surface the bytes verbatim rather than silently dropping the
					// dash. Return the dash now and replay 'next' on the following read() so
					// a signature check over the recovered text fails instead of passing.
					lookAhead = next;
				}
				newLineFound = (c == '\n');
			}
			else {
				newLineFound = false;
			}
			lastC = c;
			if (c < 0) {
				isEndOfStream = true;
			}
			return c;
		}
		if (bufPtr > 2 || crcFound) {
			c = ReadIgnoreSpace();
			if (c == '\r' || c == '\n') {
				c = ReadIgnoreSpace();
				while (c == '\n' || c == '\r') {
					c = ReadIgnoreSpace();
				}
				if (c == '=') {
					// RFC 9580 6.2: the checksum appears once, immediately before the armor tail.
					// A second one is malformed, and because the running crc is not reset between
					// lines the same four characters keep matching - and each match recursed into
					// read() below, so repeating one line drove the stack down until it overflowed.
					if (crcFound) {
						throw new ArmoredInputException("multiple crc values found in armored message");
					}
					bufPtr = Decode(ReadIgnoreSpace(), ReadIgnoreSpace(), ReadIgnoreSpace(), ReadIgnoreSpace(), outBuf);
					if (bufPtr != 0) {
						throw new ArmoredInputException("malformed crc in armored message");
					}
					crcFound = true;
					if (crc != null) {
						int i = ((outBuf[0] & 0xff) << 16) | ((outBuf[1] & 0xff) << 8) | (outBuf[2] & 0xff);
						if (i != crc.Value) {
							throw new ArmoredInputException("crc check failed in armored message.");
						}
					}
					return Read();
				}
				if (c == '-') {
					while ((c = @in.Read()) >= 0) {
						if (c == '\n' || c == '\r') {
							break;
						}
					}
					if (!crcFound && detectMissingChecksum) {
						throw new ArmoredInputException("crc check not found");
					}
					crcFound = false;
					start = true;
					bufPtr = 3;
					if (c < 0) {
						isEndOfStream = true;
					}
					return -1;
				}
			}
			if (c < 0) {
				isEndOfStream = true;
				return -1;
			}
			bufPtr = Decode(c, ReadIgnoreSpace(), ReadIgnoreSpace(), ReadIgnoreSpace(), outBuf);
			if (crc != null) {
				if (bufPtr == 0) {
					crc.Update3(outBuf, 0);
				}
				else {
					for (int i = bufPtr; i < 3; ++i) {
						crc.Update(outBuf[i] & 0xFF);
					}
				}
			}
		}
		return outBuf[bufPtr++] & 0xFF;
	}

	/// <summary>
	/// Reads up to <c>len</c> bytes of data from the input stream into
	/// an array of bytes.  An attempt is made to read as many as
	/// <c>len</c> bytes, but a smaller number may be read.
	/// The number of bytes actually read is returned as an integer.
	/// </summary>
	/// <param name="b">byte array</param>
	/// <param name="off">offset at which we start writing data to the array</param>
	/// <param name="len">number of bytes we write into the array</param>
	/// <returns>total number of bytes read into the buffer</returns>
	/// <seealso href="https://github.com/bcgit/bc-java/issues/998"/>
	/// <remarks>
	/// <para>
	/// The first byte read is stored into element <c>b[off]</c>, the
	/// next one into <c>b[off+1]</c>, and so on. The number of bytes read
	/// is, at most, equal to <c>len</c>.
	/// </para><para>
	/// NOTE: We need to override the custom behavior of Java's <c>InputStream.read(byte[], int, int)</c>,
	/// as the upstream method silently swallows <c>IOExceptions</c>.
	/// This would cause CRC checksum errors to go unnoticed.</para><para>Throws <c>IOException</c> if an exception happens AT ANY POINT</para>
	/// </remarks>
	public override int ReadInto(byte[] b, int off, int len) {
		CheckIndexSize(b.Length, off, len);
		if (len == 0) {
			return 0;
		}
		int c = Read();
		if (c == -1) {
			return -1;
		}
		b[off] = (byte)c;
		int i = 1;
		for (; i < len; i++) {
			c = Read();
			if (c == -1) {
				break;
			}
			b[off + i] = (byte)c;
		}
		return i;
	}

	private void CheckIndexSize(int size, int off, int len) {
		if (off < 0 || len < 0) {
			throw new System.IndexOutOfRangeException("Offset and length cannot be negative.");
		}
		if (off > size - len) {
			throw new System.IndexOutOfRangeException("Invalid offset and length.");
		}
	}

	public override void Close() {
		@in.Close();
	}

	/// <summary>
	/// Change how the stream should react if it encounters missing CRC checksum.
	/// The default value is false (ignore missing CRC checksums). If the behavior is set to true,
	/// an <c>IOException</c> will be thrown if a missing CRC checksum is encountered.
	/// </summary>
	/// <param name="detectMissing">false if ignore missing CRC sums, true for exception</param>
	/// <remarks>Deprecated. use Builder class for configuring this.</remarks>
	public virtual void SetDetectMissingCrc(bool detectMissing) {
		this.detectMissingChecksum = detectMissing;
	}

	private static List<string> DefaultAllowedHeaders() {
		List<string> allowedHeaders = new ArrayList<string>();
		allowedHeaders.Add(ArmoredOutputStream.CommentHdr);
		allowedHeaders.Add(ArmoredOutputStream.VersionHdr);
		allowedHeaders.Add(ArmoredOutputStream.CharsetHdr);
		allowedHeaders.Add(ArmoredOutputStream.HashHdr);
		allowedHeaders.Add(ArmoredOutputStream.MessageIdHdr);
		return allowedHeaders;
	}

	public static ArmoredInputStream.Builder DoBuilder() {
		return new ArmoredInputStream.Builder();
	}

	public partial class Builder {
		internal bool hasHeaders = true;

		internal bool detectMissingCRC = false;

		internal bool ignoreCRC = false;

		internal bool validateAllowedHeaders = false;

		internal bool csfRejectPrefixedDashes = true;

		internal List<string> allowedHeaders = ArmoredInputStream.DefaultAllowedHeaders();

		internal Builder() {
		}

		/// <summary>Enable or disable header parsing (default value true).</summary>
		/// <param name="hasHeaders">true if headers should be expected, false otherwise.</param>
		/// <returns>the current builder instance.</returns>
		public virtual ArmoredInputStream.Builder SetParseForHeaders(bool hasHeaders) {
			this.hasHeaders = hasHeaders;
			return this;
		}

		public virtual ArmoredInputStream.Builder SetValidateClearsignedMessageHeaders(bool validateHeaders) {
			this.validateAllowedHeaders = validateHeaders;
			return this;
		}

		/// <summary>
		/// Configure how a cleartext-signed (CSF) message is handled when a payload line
		/// begins with a dash that is neither a "-----" armor header nor a "- " dash-escape.
		/// RFC 4880 7.1 requires every cleartext line beginning with a dash to be prefixed
		/// with "- " (dash, space), so a leading dash not followed by a space signals a
		/// malformed message. Historically the two leading characters were dropped
		/// unconditionally, so a signature over "payload" also verified against a tampered
		/// "-Xpayload" line.
		/// </summary>
		/// <param name="rejectDashes">
		/// true to reject malformed dash-prefixed CSF messages,
		///                     false to surface their bytes verbatim.
		/// </param>
		/// <returns>the current builder instance.</returns>
		/// <remarks>
		/// Defaults to <c>true</c> (reject with an <see cref="ArmoredInputException"/>).
		/// RFC-conformant messages - including everything written by
		/// <see cref="ArmoredOutputStream"/> - never trigger this. When set to <c>false</c> the
		/// offending bytes are returned verbatim instead of being dropped, so a signature
		/// check over the recovered text fails rather than silently succeeding.
		/// </remarks>
		public virtual ArmoredInputStream.Builder SetRejectPrefixedDashesInCsfMessages(bool rejectDashes) {
			this.csfRejectPrefixedDashes = rejectDashes;
			return this;
		}

		public virtual ArmoredInputStream.Builder AddAllowedArmorHeader(string header) {
			allowedHeaders.Add(header.TrimAscii());
			return this;
		}

		/// <summary>
		/// Change how the stream should react if it encounters missing CRC checksum.
		/// The default value is false (ignore missing CRC checksums). If the behavior is set to true,
		/// an <c>IOException</c> will be thrown if a missing CRC checksum is encountered.
		/// </summary>
		/// <param name="detectMissingCRC">false if ignore missing CRC sums, true for exception</param>
		public virtual ArmoredInputStream.Builder SetDetectMissingCrc(bool detectMissingCRC) {
			this.detectMissingCRC = detectMissingCRC;
			return this;
		}

		/// <summary>Specifically ignore the CRC if in place (this will also avoid the cost of calculation).</summary>
		/// <param name="ignoreCRC">true if CRC should be ignored, false otherwise.</param>
		/// <returns>the current builder instance.</returns>
		public virtual ArmoredInputStream.Builder setIgnoreCrc(bool ignoreCRC) {
			this.ignoreCRC = ignoreCRC;
			return this;
		}

		public virtual ArmoredInputStream Build(System.IO.Stream inputStream) {
			InputStream inputStream_ = Org.BouncyCastle.Sharpen.InputStream.From(inputStream);
			return new ArmoredInputStream(inputStream_, this);
		}
	}

	static ArmoredInputStream() {
		{
			decodingTable = new byte[128];
			for (int i = 0; i < decodingTable.Length; i++) {
				decodingTable[i] = unchecked((byte)(0xff));
			}
			for (int i = 'A'; i <= 'Z'; i++) {
				decodingTable[i] = (byte)(i - 'A');
			}
			for (int i = 'a'; i <= 'z'; i++) {
				decodingTable[i] = (byte)(i - 'a' + 26);
			}
			for (int i = '0'; i <= '9'; i++) {
				decodingTable[i] = (byte)(i - '0' + 52);
			}
			decodingTable['+'] = 62;
			decodingTable['/'] = 63;
		}
	}
}
