namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using CBZip2OutputStream = Org.BouncyCastle.Utilities.Bzip2.CBZip2OutputStream;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;

/*
 * Generator for producing compressed data packets.
 * <p>
 * A PGPCompressedDataGenerator is used by invoking one of the open functions to create an
 * OutputStream that raw data can be supplied to for compression:
 * </p><ul>
 * <li>If the data needs to written out in blocks, use {@link #open(OutputStream, byte[])} to create a
 * packet consisting of a series of compressed data objects (partials).</li>
 * </ul>
 *
 * <p>
 * A PGPCompressedDataGenerator is usually used to wrap the OutputStream
 * {@link PGPEncryptedDataGenerator#open(OutputStream, byte[]) obtained} from a
 * {@link PGPEncryptedDataGenerator} (i.e. to compress data prior to encrypting it).
 * </p><p>
 * Raw data is not typically written directly to the OutputStream obtained from a
 * PGPCompressedDataGenerator. The OutputStream is usually wrapped by a
 * {@link PGPLiteralDataGenerator}, which encodes the raw data prior to compression.
 * </p>
 * <p>
 * Once data for compression has been written to the constructed OutputStream, writing of the object
 * stream is completed by closing the OutputStream obtained from the <code>#open()</code> method, or
 * equivalently invoking {@link #close()} on this generator.
 * </p>
 */
public partial class PgpCompressedDataGenerator : ICompressionAlgorithmTags, IStreamGenerator {
	private int algorithm;

	private int compression;

	private OutputStream dOut;

	private BcpgOutputStream pkOut;

	/*
	 * Construct a new compressed data generator.
	 *
	 * @param algorithm the identifier of the {@link CompressionAlgorithmTags compression algorithm}
	 *            to use.
	 */
	public PgpCompressedDataGenerator(global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag algorithm) : this((global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(((int)algorithm)), Deflater.DEFAULT_COMPRESSION) {
		int algorithm_ = ((int)algorithm);
	}

	/*
	 * Construct a new compressed data generator.
	 *
	 * @param algorithm the identifier of the {@link CompressionAlgorithmTags compression algorithm}
	 *            to use.
	 * @param compression the {@link Deflater} compression level to use.
	 */
	public PgpCompressedDataGenerator(global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag algorithm, int compression) {
		int algorithm_ = ((int)algorithm);
		switch (algorithm_) {
		case ICompressionAlgorithmTags.UNCOMPRESSED:
		case ICompressionAlgorithmTags.ZIP:
		case ICompressionAlgorithmTags.ZLIB:
		case ICompressionAlgorithmTags.BZIP2:
			break;
		default:
			throw new System.ArgumentException("unknown compression algorithm");
		}
		if (compression != Deflater.DEFAULT_COMPRESSION) {
			if ((compression < Deflater.NO_COMPRESSION) || (compression > Deflater.BEST_COMPRESSION)) {
				throw new System.ArgumentException("unknown compression level: " + compression);
			}
		}
		this.algorithm = algorithm_;
		this.compression = compression;
	}

	/*
	 * Return an OutputStream which will save the data being written to
	 * the compressed object.
	 * <p>
	 * The stream created can be closed off by either calling close()
	 * on the stream or close() on the generator. Closing the returned
	 * stream does not close off the OutputStream parameter out.
	 *
	 * @param out underlying OutputStream to be used.
	 * @return OutputStream
	 * @throws IOException
	 * @throws IllegalStateException
	 */
	public virtual System.IO.Stream Open(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (dOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.COMPRESSED_DATA));
		DoOpen();
		return new WrappedGeneratorStream(dOut, this);
	}

	/*
	 * Return an OutputStream which will compress the data as it is written to it. The stream will
	 * be written out in chunks (partials) according to the size of the passed in buffer.
	 * <p>
	 * The stream created can be closed off by either calling close() on the stream or close() on
	 * the generator. Closing the returned stream does not close off the OutputStream parameter out.
	 * <p>
	 * <b>Note</b>: if the buffer is not a power of 2 in length only the largest power of 2 bytes
	 * worth of the buffer will be used.
	 * </p>
	 * <p>
	 * <b>Note</b>: using this may break compatibility with RFC 1991 compliant tools. Only recent
	 * OpenPGP implementations are capable of accepting these streams.
	 * </p>
	 *
	 * @param out the stream to write compressed packets to.
	 * @param buffer a buffer to use to buffer and write partial packets. The returned stream takes
	 *            ownership of the buffer and will use it to buffer plaintext data for compression.
	 * @return the output stream to write data to.
	 * @throws IOException if an error occurs writing stream header information to the provider
	 *             output stream.
	 * @throws PGPException
	 * @throws IllegalStateException if this generator already has an open OutputStream.
	 */
	public virtual System.IO.Stream Open(System.IO.Stream @out, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (dOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.COMPRESSED_DATA), buffer);
		DoOpen();
		return new WrappedGeneratorStream(dOut, this);
	}

	private void DoOpen() {
		pkOut.Write(algorithm);
		switch (algorithm) {
		case ICompressionAlgorithmTags.UNCOMPRESSED:
			dOut = pkOut;
			break;
		case ICompressionAlgorithmTags.ZIP:
			dOut = new PgpCompressedDataGenerator.SafeDeflaterOutputStream(pkOut, compression, true);
			break;
		case ICompressionAlgorithmTags.ZLIB:
			dOut = new PgpCompressedDataGenerator.SafeDeflaterOutputStream(pkOut, compression, false);
			break;
		case ICompressionAlgorithmTags.BZIP2:
			dOut = new PgpCompressedDataGenerator.SafeCBZip2OutputStream(pkOut);
			break;
		default:
			// Constructor should guard against this possibility
			throw new System.InvalidOperationException();
		}
	}

	/*
	 * Close the compressed object - this is equivalent to calling close on the stream
	 * returned by the open() method.
	 *
	 * @throws IOException
	 */
	public virtual void Close() {
		if (dOut != null) {
			if ((object)dOut != (object)pkOut) {
				dOut.Close();
			}
			dOut = null;
			pkOut.Finish();
			pkOut.Flush();
			pkOut = null;
		}
	}

	internal partial class SafeCBZip2OutputStream : CBZip2OutputStream {
		public SafeCBZip2OutputStream(OutputStream output) : base(output) {
		}

		public override void Close() {
			Finish();
		}
	}

	internal partial class SafeDeflaterOutputStream : DeflaterOutputStream {
		public SafeDeflaterOutputStream(OutputStream output, int compression, bool nowrap) : base(output, new Deflater(compression, nowrap)) {
		}

		public override void Close() {
			Finish();
			def.End();
		}
	}
}
