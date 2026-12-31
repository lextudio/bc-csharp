namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Generator for producing literal data packets.</summary>
/// <remarks>
/// <para>
/// A PGPLiteralData is used by invoking one of the open functions to create an OutputStream that raw
/// data can be supplied to for encoding:  </para>
/// <list type="bullet">
/// <item><description>If the length of the data to be written is known in advance, use
/// <see cref="PgpLiteralDataGenerator.Open"/> to create a packet containing a single
/// literal data object.</description></item>
/// <item><description>If the length of the data is unknown, use
/// <see cref="PgpLiteralDataGenerator.Open"/> to create a packet consisting of a series
/// of literal data objects (partials).</description></item>
/// </list>
/// <para>
/// A PGPLiteralDataGenerator is usually used to wrap the OutputStream
/// <see cref="PgpEncryptedDataGenerator.Open">obtained</see> from a
/// <see cref="PgpEncryptedDataGenerator"/> or a <see cref="PgpCompressedDataGenerator"/>.
/// </para><para>
/// Once literal data has been written to the constructed OutputStream, writing of the object stream
/// is completed by closing the OutputStream obtained from the <c>open()</c> method, or
/// equivalently invoking <see cref="PgpLiteralDataGenerator.Close"/> on this generator.
/// </para>
/// </remarks>
public partial class PgpLiteralDataGenerator : IStreamGenerator {
	/// <summary>Format tag for binary literal data</summary>
	public const char Binary = PgpLiteralData.Binary;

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

	private BcpgOutputStream pkOut;

	private bool oldFormat = false;

	/// <summary>Constructs a generator for literal data objects.</summary>
	public PgpLiteralDataGenerator() {
	}

	/// <summary>
	/// Constructs a generator for literal data objects, specifying to use new or old (PGP 2.6.x
	/// compatible) format.
	/// </summary>
	/// <param name="oldFormat"><c>true</c> to use PGP 2.6.x compatible format.</param>
	/// <remarks>This can be used for compatibility with PGP 2.6.x.</remarks>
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

	/// <summary>Open a literal data packet, returning a stream to store the data inside the packet.</summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///            of <see cref="PgpLiteralDataGenerator.Binary"/>, <see cref="PgpLiteralDataGenerator.Text"/> or <see cref="PgpLiteralDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="name">the name of the "file" to encode in the literal data object.</param>
	/// <param name="length">the length of the data that will be written.</param>
	/// <param name="modificationTime">the time of last modification we want stored.</param>
	/// <remarks>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out, char format, string name, long length, System.DateTime modificationTime) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		Date modificationTime_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(modificationTime);
		if (pkOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		byte[] encName = Strings.ToUtf8ByteArray(name);
		pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LiteralData), length + 2 + encName.Length + 4, oldFormat);
		WriteHeader(pkOut, format, encName, modificationTime_.GetTime());
		return new WrappedGeneratorStream(pkOut, this);
	}

	/// <summary>
	/// Open a literal data packet, returning a stream to store the data inside the packet as an
	/// indefinite-length stream. The stream is written out as a series of partial packets with a
	/// chunk size determined by the size of the passed in buffer.
	/// </summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///            of <see cref="PgpLiteralDataGenerator.Binary"/>, <see cref="PgpLiteralDataGenerator.Text"/> or <see cref="PgpLiteralDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="name">the name of the "file" to encode in the literal data object.</param>
	/// <param name="modificationTime">
	/// the time of last modification we want stored (will be stored to
	///            second level precision).
	/// </param>
	/// <param name="buffer">
	/// a buffer to use to buffer and write partial packets. The returned stream takes
	///            ownership of the buffer.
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
	///             output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream.</para>
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out, char format, string name, System.DateTime modificationTime, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		Date modificationTime_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(modificationTime);
		if (pkOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.LiteralData), buffer);
		byte[] encName = Strings.ToUtf8ByteArray(name);
		WriteHeader(pkOut, format, encName, modificationTime_.GetTime());
		return new WrappedGeneratorStream(pkOut, this);
	}

	/// <summary>
	/// Open a literal data packet for the passed in File object, returning an output stream for
	/// saving the file contents.
	/// </summary>
	/// <param name="out">the underlying output stream to write the literal data packet to.</param>
	/// <param name="format">
	/// the format of the literal data that will be written to the output stream (one
	///            of <see cref="PgpLiteralDataGenerator.Binary"/>, <see cref="PgpLiteralDataGenerator.Text"/> or <see cref="PgpLiteralDataGenerator.Utf8"/>).
	/// </param>
	/// <param name="file">the file to determine the length and filename from.</param>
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
	///             output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream.</para>
	/// </remarks>
	public virtual OutputStream Open(OutputStream @out, char format, File file) {
		return Org.BouncyCastle.Sharpen.OutputStream.From(Open(@out, format, file.GetName(), file.Length(), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(file.LastModified()))));
	}

	/// <summary>
	/// Close the literal data packet - this is equivalent to calling close on the stream
	/// returned by the open() method.
	/// </summary>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Close() {
		if (pkOut != null) {
			pkOut.Finish();
			pkOut.Flush();
			pkOut = null;
		}
	}
}
