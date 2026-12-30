namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Generator for producing filtered literal data packets which are automatically canonicalized.
 * <p>
 * For the text formats each LF not preceded by a CR is written as CR LF; every other byte,
 * a CR not followed by a LF included, is written unaltered, which is the canonical text form
 * text signatures (type 0x01) are calculated over. Releases before 1.87 also converted a bare
 * CR to CR LF; a caller that needs that output can convert each bare CR to CR LF before writing
 * to this generator, and must then pass the same converted data to the signature generator, or
 * the signature will not verify over the literal data written.
 * </p><p>
 * PGPCanonicalizedDataGenerator is used by invoking one of the open functions to create an OutputStream that raw
 * data can be supplied to for encoding:  </p>
 * <ul>
 * <li>If the length of the originating data to be written is known in advance, use
 * {@link #open(OutputStream, char, String, Date)} to create a packet containing a single
 * literal data object.</li>
 * <li>If the length of the data is unknown, use
 * {@link #open(OutputStream, char, String, Date, byte[])} to create a packet consisting of a series
 * of literal data objects (partials).</li>
 * </ul>
 * <p>
 * A PGPCanonicalizedDataGenerator is usually used to wrap the OutputStream
 * {@link PGPEncryptedDataGenerator#open(OutputStream, byte[]) obtained} from a
 * {@link PGPEncryptedDataGenerator} or a {@link PGPCompressedDataGenerator}.
 * </p><p>
 * Once literal data has been written to the constructed OutputStream, writing of the object stream
 * is completed by closing the OutputStream obtained from the <code>open()</code> method, or
 * equivalently invoking {@link #close()} on this generator.
 * </p>
 */
public partial class PgpCanonicalizedDataGenerator : IStreamGenerator {
	/*
	 * Format tag for textual literal data
	 */
	public const char TEXT = PgpLiteralData.Text;

	/*
	 * Format tag for UTF-8 encoded textual literal data
	 */
	public const char UTF8 = PgpLiteralData.Utf8;

	/*
	 * The special name indicating a "for your eyes only" packet.
	 */
	// TODO: Not used?
	public const string CONSOLE = "_CONSOLE";

	/*
	 * The special time for a modification time of "now" or
	 * the present time.
	 */
	public static readonly Date NOW = PgpLiteralData.NowDate;

	private PgpLiteralDataGenerator lGen;

	private bool oldFormat = false;

	/*
	 * Constructs a generator for literal data objects.
	 */
	public PgpCanonicalizedDataGenerator() {
	}

	/*
	 * Constructs a generator for literal data objects, specifying to use new or old (PGP 2.6.x
	 * compatible) format.
	 * <p>
	 * This can be used for compatibility with PGP 2.6.x.
	 * </p>
	 *
	 * @param oldFormat <code>true</code> to use PGP 2.6.x compatible format.
	 */
	public PgpCanonicalizedDataGenerator(bool oldFormat) {
		this.oldFormat = oldFormat;
	}

	/*
	 * Open a literal data packet, returning a stream to store the data inside the packet.
	 * <p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 *
	 * @param out              the underlying output stream to write the literal data packet to.
	 * @param format           the format of the literal data that will be written to the output stream (one
	 *                         of {@link #TEXT} or {@link #UTF8}).
	 * @param name             the name of the "file" to encode in the literal data object.
	 * @param modificationTime the time of last modification we want stored.
	 */
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.ArrayCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()));
	}

	/*
	 * Open a literal data packet, returning a stream to store the data inside the packet.
	 * <p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 *
	 * @param out              the underlying output stream to write the literal data packet to.
	 * @param format           the format of the literal data that will be written to the output stream (one
	 *                         of {@link #TEXT} or {@link #UTF8}).
	 * @param name             the name of the "file" to encode in the literal data object.
	 * @param modificationTime the time of last modification we want stored.
	 */
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime, File backingFile) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.FileCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()), backingFile);
	}

	/*
	 * Open a literal data packet, returning a stream to store the data inside the packet as an
	 * indefinite-length stream. The stream is written out as a series of partial packets with a
	 * chunk size determined by the size of the passed in buffer.
	 * <p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 *
	 * <p>
	 * <b>Note</b>: if the buffer is not a power of 2 in length only the largest power of 2 bytes
	 * worth of the buffer will be used.
	 *
	 * @param out              the underlying output stream to write the literal data packet to.
	 * @param format           the format of the literal data that will be written to the output stream (one
	 *                         of {@link #TEXT} or {@link #UTF8}).
	 * @param name             the name of the "file" to encode in the literal data object.
	 * @param modificationTime the time of last modification we want stored (will be stored to
	 *                         second level precision).
	 * @param buffer           a buffer to use to buffer and write partial packets. The returned stream takes
	 *                         ownership of the buffer.
	 * @return the output stream to write data to.
	 * @throws IOException           if an error occurs writing stream header information to the provider
	 *                               output stream.
	 * @throws IllegalStateException if this generator already has an open OutputStream.
	 */
	public virtual OutputStream Open(OutputStream @out, char format, string name, Date modificationTime, byte[] buffer) {
		if (lGen != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.lGen = new PgpLiteralDataGenerator(oldFormat);
		return new PgpCanonicalizedDataGenerator.IndefiniteCrlfGeneratorStream(@out, lGen, format, name, new Date(modificationTime.GetTime()), buffer);
	}

	/*
	 * Open a literal data packet for the passed in File object, returning an output stream for
	 * saving the file contents.
	 * <p>
	 * This method configures the generator to store the file contents in a single literal data
	 * packet, taking the filename and modification time from the file, but does not store the
	 * actual file data.
	 * </p><p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 * </p>
	 *
	 * @param out    the underlying output stream to write the literal data packet to.
	 * @param format the format of the literal data that will be written to the output stream (one
	 *               of {@link #TEXT} or {@link #UTF8}).
	 * @param file   the file to determine the filename from.
	 * @return the output stream to write data to.
	 * @throws IOException           if an error occurs writing stream header information to the provider
	 *                               output stream.
	 * @throws IllegalStateException if this generator already has an open OutputStream.
	 */
	public virtual OutputStream Open(OutputStream @out, char format, File file) {
		return Open(@out, format, file.GetName(), new Date(file.LastModified()));
	}

	/*
	 * Close the literal data packet - this is equivalent to calling close on the stream
	 * returned by the open() method.
	 *
	 * @throws IOException
	 */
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
