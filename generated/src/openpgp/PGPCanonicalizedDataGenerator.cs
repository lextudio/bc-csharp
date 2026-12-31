namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Generator for producing filtered literal data packets which are automatically canonicalized.</summary>
/// <remarks>
/// <para>
/// For the text formats each LF not preceded by a CR is written as CR LF; every other byte,
/// a CR not followed by a LF included, is written unaltered, which is the canonical text form
/// text signatures (type 0x01) are calculated over. Releases before 1.87 also converted a bare
/// CR to CR LF; a caller that needs that output can convert each bare CR to CR LF before writing
/// to this generator, and must then pass the same converted data to the signature generator, or
/// the signature will not verify over the literal data written.
/// </para><para>
/// PGPCanonicalizedDataGenerator is used by invoking one of the open functions to create an OutputStream that raw
/// data can be supplied to for encoding:  </para>
/// <list type="bullet">
/// <item><description>If the length of the originating data to be written is known in advance, use
/// <see cref="PgpCanonicalizedDataGenerator.Open"/> to create a packet containing a single
/// literal data object.</description></item>
/// <item><description>If the length of the data is unknown, use
/// <see cref="PgpCanonicalizedDataGenerator.Open"/> to create a packet consisting of a series
/// of literal data objects (partials).</description></item>
/// </list>
/// <para>
/// A PGPCanonicalizedDataGenerator is usually used to wrap the OutputStream
/// <see cref="PgpEncryptedDataGenerator.Open">obtained</see> from a
/// <see cref="PgpEncryptedDataGenerator"/> or a <see cref="PgpCompressedDataGenerator"/>.
/// </para><para>
/// Once literal data has been written to the constructed OutputStream, writing of the object stream
/// is completed by closing the OutputStream obtained from the <c>open()</c> method, or
/// equivalently invoking <see cref="PgpCanonicalizedDataGenerator.Close"/> on this generator.
/// </para>
/// </remarks>
public partial class PgpCanonicalizedDataGenerator : IStreamGenerator {
	/// <summary>Format tag for textual literal data</summary>
	public const char Text = PgpLiteralData.Text;

	/// <summary>Format tag for UTF-8 encoded textual literal data</summary>
	public const char Utf8 = PgpLiteralData.Utf8;

	/// <summary>The special name indicating a "for your eyes only" packet.</summary>
	// TODO: Not used?
	public const string Console = "_CONSOLE";

	/// <summary>
	/// The special time for a modification time of "now" or
	/// the present time.
	/// </summary>
	public static readonly Date Now = PgpLiteralData.NowDate;

	private PgpLiteralDataGenerator lGen;

	private bool oldFormat = false;

	/// <summary>Constructs a generator for literal data objects.</summary>
	public PgpCanonicalizedDataGenerator() {
	}

	/// <summary>
	/// Constructs a generator for literal data objects, specifying to use new or old (PGP 2.6.x
	/// compatible) format.
	/// </summary>
	/// <param name="oldFormat"><c>true</c> to use PGP 2.6.x compatible format.</param>
	/// <remarks>This can be used for compatibility with PGP 2.6.x.</remarks>
	public PgpCanonicalizedDataGenerator(bool oldFormat) {
		this.oldFormat = oldFormat;
	}

	/// <summary>Open a literal data packet, returning a stream to store the data inside the packet.</summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///                         of <see cref="PgpCanonicalizedDataGenerator.Text"/> or <see cref="PgpCanonicalizedDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="name">the name of the "file" to encode in the literal data object.</param>
	/// <param name="modificationTime">the time of last modification we want stored.</param>
	/// <remarks>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </remarks>
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.ArrayCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()));
	}

	/// <summary>Open a literal data packet, returning a stream to store the data inside the packet.</summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///                         of <see cref="PgpCanonicalizedDataGenerator.Text"/> or <see cref="PgpCanonicalizedDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="name">the name of the "file" to encode in the literal data object.</param>
	/// <param name="modificationTime">the time of last modification we want stored.</param>
	/// <remarks>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </remarks>
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime, File backingFile) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.FileCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()), backingFile);
	}

	/// <summary>
	/// Open a literal data packet, returning a stream to store the data inside the packet as an
	/// indefinite-length stream. The stream is written out as a series of partial packets with a
	/// chunk size determined by the size of the passed in buffer.
	/// </summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///                         of <see cref="PgpCanonicalizedDataGenerator.Text"/> or <see cref="PgpCanonicalizedDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="name">the name of the "file" to encode in the literal data object.</param>
	/// <param name="modificationTime">
	/// the time of last modification we want stored (will be stored to
	///                         second level precision).
	/// </param>
	/// <param name="buffer">
	/// a buffer to use to buffer and write partial packets. The returned stream takes
	///                         ownership of the buffer.
	/// </param>
	/// <returns>the output stream to write data to.</returns>
	/// <remarks>
	/// <para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	///
	/// </para><para>
	/// Note: if the buffer is not a power of 2 in length only the largest power of 2 bytes
	/// worth of the buffer will be used.</para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///                               output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream.</para>
	/// </remarks>
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime, byte[] buffer) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.IndefiniteCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()), buffer);
	}

	/// <summary>
	/// Open a literal data packet for the passed in File object, returning an output stream for
	/// saving the file contents.
	/// </summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///               of <see cref="PgpCanonicalizedDataGenerator.Text"/> or <see cref="PgpCanonicalizedDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="file">the file to determine the filename from.</param>
	/// <returns>the output stream to write data to.</returns>
	/// <remarks>
	/// <para>
	/// This method configures the generator to store the file contents in a single literal data
	/// packet, taking the filename and modification time from the file, but does not store the
	/// actual file data.
	/// </para><para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///                               output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream.</para>
	/// </remarks>
	public virtual OutputStream Open(OutputStream @out, char format, File file) {
		return Open(@out, format, file.GetName(), new Date(file.LastModified()));
	}

	/// <summary>
	/// Close the literal data packet - this is equivalent to calling close on the stream
	/// returned by the open() method.
	/// </summary>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Close() {
		if (lGen != null) {
			lGen.Close();
			lGen = null;
		}
	}

	internal partial class CrlfGeneratorStream : OutputStream {
		protected readonly OutputStream crlfOut;

		internal readonly bool isBinary;

		internal int lastB = 0;

		public CrlfGeneratorStream(OutputStream crlfOut, bool isBinary) {
			this.crlfOut = crlfOut;
			this.isBinary = isBinary;
		}

		public override void Write(int b) {
			if (!isBinary) {
				// only a LF not preceded by a CR is a line ending to convert; a bare CR is
				// written as it is, matching how text signatures hash it (github #2553).
				if (b == '\n' && lastB != '\r') {
					crlfOut.Write('\r');
				}
				lastB = b;
			}
			crlfOut.Write(b);
		}

		public override void Close() {
			crlfOut.Close();
		}
	}

	internal partial class FileCrlfGeneratorStream : PgpCanonicalizedDataGenerator.CrlfGeneratorStream {
		internal readonly OutputStream @out;

		internal readonly PgpLiteralDataGenerator lGen;

		internal readonly char format;

		internal readonly string name;

		internal readonly Date modificationTime;

		internal readonly File backingFile;

		public FileCrlfGeneratorStream(OutputStream @out, PgpLiteralDataGenerator sGen, char format, string name, Date modificationTime, File backingFile) : base(new BufferedOutputStream(new FileOutputStream(backingFile)), format == PgpLiteralData.Binary) {
			this.@out = @out;
			this.lGen = sGen;
			this.format = format;
			this.name = name;
			this.modificationTime = modificationTime;
			this.backingFile = backingFile;
		}

		public override void Close() {
			base.Close();
			OutputStream lOut = Org.BouncyCastle.Sharpen.OutputStream.From(lGen.Open(@out, format, name, backingFile.Length(), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(modificationTime)));
			PgpUtil.PipeFileContents(backingFile, lOut, 32678);
		}
	}

	internal partial class IndefiniteCrlfGeneratorStream : PgpCanonicalizedDataGenerator.CrlfGeneratorStream {
		public IndefiniteCrlfGeneratorStream(OutputStream @out, PgpLiteralDataGenerator sGen, char format, string name, Date modificationTime, byte[] buffer) : base(Org.BouncyCastle.Sharpen.OutputStream.From(sGen.Open(@out, format, name, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(modificationTime), buffer)), format == PgpLiteralData.Binary) {
		}

		public override void Close() {
			base.Close();
		}
	}

	internal partial class ArrayCrlfGeneratorStream : PgpCanonicalizedDataGenerator.CrlfGeneratorStream {
		internal readonly OutputStream @out;

		internal readonly PgpLiteralDataGenerator lGen;

		internal readonly char format;

		internal readonly string name;

		internal readonly Date modificationTime;

		public ArrayCrlfGeneratorStream(OutputStream @out, PgpLiteralDataGenerator sGen, char format, string name, Date modificationTime) : base(new PgpCanonicalizedDataGenerator.ErasableOutputStream(), format == PgpLiteralData.Binary) {
			this.@out = @out;
			this.lGen = sGen;
			this.format = format;
			this.name = name;
			this.modificationTime = modificationTime;
		}

		public override void Close() {
			base.Close();
			PgpCanonicalizedDataGenerator.ErasableOutputStream bOut = (PgpCanonicalizedDataGenerator.ErasableOutputStream)crlfOut;
			byte[] buf = bOut.GetBuf();
			int length = bOut.Size();
			OutputStream lOut = Org.BouncyCastle.Sharpen.OutputStream.From(lGen.Open(@out, format, name, length, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(modificationTime)));
			lOut.Write(buf, 0, length);
			lOut.Close();
			bOut.Erase();
		}
	}

	internal sealed partial class ErasableOutputStream : ByteArrayOutputStream {
		public ErasableOutputStream() {
		}

		public byte[] GetBuf() {
			return buf;
		}

		public void Erase() {
			Arrays.Fill(this.buf, unchecked((byte)(0)));
			Reset();
		}
	}
}
