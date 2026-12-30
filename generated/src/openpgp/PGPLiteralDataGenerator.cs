namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Generator for producing literal data packets.
 * <p>
 * A PGPLiteralData is used by invoking one of the open functions to create an OutputStream that raw
 * data can be supplied to for encoding:  </p>
 * <ul>
 * <li>If the length of the data to be written is known in advance, use
 * {@link #open(OutputStream, char, String, long, Date)} to create a packet containing a single
 * literal data object.</li>
 * <li>If the length of the data is unknown, use
 * {@link #open(OutputStream, char, String, Date, byte[])} to create a packet consisting of a series
 * of literal data objects (partials).</li>
 * </ul>
 * <p>
 * A PGPLiteralDataGenerator is usually used to wrap the OutputStream
 * {@link PGPEncryptedDataGenerator#open(OutputStream, byte[]) obtained} from a
 * {@link PGPEncryptedDataGenerator} or a {@link PGPCompressedDataGenerator}.
 * </p><p>
 * Once literal data has been written to the constructed OutputStream, writing of the object stream
 * is completed by closing the OutputStream obtained from the <code>open()</code> method, or
 * equivalently invoking {@link #close()} on this generator.
 * </p>
 */
public partial class PgpLiteralDataGenerator : IStreamGenerator {
	/* Format tag for binary literal data */
	public const char Binary = PgpLiteralData.Binary;

	/* Format tag for textual literal data */
	public const char Text = PgpLiteralData.Text;

	/* Format tag for UTF-8 encoded textual literal data */
	public const char Utf8 = PgpLiteralData.Utf8;

	/*
	 * The special name indicating a "for your eyes only" packet.
	 */
	// TODO: Not used?
	public const string Console = "_CONSOLE";

	/*
	 * The special time for a modification time of "now" or
	 * the present time.
	 */
	public static readonly Date NOW = PgpLiteralData.NowDate;

	private BcpgOutputStream pkOut;

	private bool oldFormat = false;

	/*
	 * Constructs a generator for literal data objects.
	 */
	public PgpLiteralDataGenerator() {
	}

	/*
	 * Constructs a generator for literal data objects, specifying to use new or old (PGP 2.6.x
	 * compatible) format.
	 * <p>
	 * This can be used for compatibility with PGP 2.6.x.
	 * </p>
	 * @param oldFormat <code>true</code> to use PGP 2.6.x compatible format.
	 */
	public PgpLiteralDataGenerator(bool oldFormat) {
		this.oldFormat = oldFormat;
	}

	private void WriteHeader(OutputStream @out, char format, byte[] encName, long modificationTime) {
		@out.Write(format);
		@out.Write((sbyte)((byte)encName.Length));
		for (int i = 0; i != encName.Length; i++) {
			@out.Write((sbyte)encName[i]);
		}
		long modDate = modificationTime / 1000;
		@out.Write((sbyte)((byte)(modDate >> 24)));
		@out.Write((sbyte)((byte)(modDate >> 16)));
		@out.Write((sbyte)((byte)(modDate >> 8)));
		@out.Write((sbyte)((byte)modDate));
	}

	/*
	 * Open a literal data packet, returning a stream to store the data inside the packet.
	 * <p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 *
	 * @param out the underlying output stream to write the literal data packet to.
	 * @param format the format of the literal data that will be written to the output stream (one
	 *            of {@link #BINARY}, {@link #TEXT} or {@link #UTF8}).
	 * @param name the name of the "file" to encode in the literal data object.
	 * @param length the length of the data that will be written.
	 * @param modificationTime the time of last modification we want stored.
	 */
	public virtual System.IO.Stream Open(System.IO.Stream @out, char format, string name, long length, System.DateTime modificationTime) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		Date modificationTime_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(modificationTime);
		if (pkOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		byte[] encName = Strings.ToUtf8ByteArray(name);
		pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LITERAL_DATA), length + 2 + encName.Length + 4, oldFormat);
		WriteHeader(pkOut, format, encName, modificationTime_.GetTime());
		return new WrappedGeneratorStream(pkOut, this);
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
	 * @param out the underlying output stream to write the literal data packet to.
	 * @param format the format of the literal data that will be written to the output stream (one
	 *            of {@link #BINARY}, {@link #TEXT} or {@link #UTF8}).
	 * @param name the name of the "file" to encode in the literal data object.
	 * @param modificationTime the time of last modification we want stored (will be stored to
	 *            second level precision).
	 * @param buffer a buffer to use to buffer and write partial packets. The returned stream takes
	 *            ownership of the buffer.
	 *
	 * @return the output stream to write data to.
	 * @throws IOException if an error occurs writing stream header information to the provider
	 *             output stream.
	 * @throws IllegalStateException if this generator already has an open OutputStream.
	 */
	public virtual System.IO.Stream Open(System.IO.Stream @out, char format, string name, System.DateTime modificationTime, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		Date modificationTime_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(modificationTime);
		if (pkOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LITERAL_DATA), buffer);
		byte[] encName = Strings.ToUtf8ByteArray(name);
		WriteHeader(pkOut, format, encName, modificationTime_.GetTime());
		return new WrappedGeneratorStream(pkOut, this);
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
	 * @param out the underlying output stream to write the literal data packet to.
	 * @param format the format of the literal data that will be written to the output stream (one
	 *            of {@link #BINARY}, {@link #TEXT} or {@link #UTF8}).
	 * @param file the file to determine the length and filename from.
	 * @return the output stream to write data to.
	 * @throws IOException if an error occurs writing stream header information to the provider
	 *             output stream.
	 * @throws IllegalStateException if this generator already has an open OutputStream.
	 */
	public virtual OutputStream Open(OutputStream @out, char format, File file) {
		return Org.BouncyCastle.Sharpen.OutputStream.From(Open(@out, format, file.GetName(), file.Length(), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(file.LastModified()))));
	}

	/*
	 * Close the literal data packet - this is equivalent to calling close on the stream
	 * returned by the open() method.
	 *
	 * @throws IOException
	 */
	public virtual void Close() {
		if (pkOut != null) {
			pkOut.Finish();
			pkOut.Flush();
			pkOut = null;
		}
	}
}
