namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using CBZip2OutputStream = Org.BouncyCastle.Utilities.Bzip2.CBZip2OutputStream;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;

/// <summary>Generator for producing compressed data packets.</summary>
/// <remarks>
/// <para>
/// A PGPCompressedDataGenerator is used by invoking one of the open functions to create an
/// OutputStream that raw data can be supplied to for compression:
/// </para><list type="bullet">
/// <item><description>If the data needs to written out in blocks, use <see cref="PgpCompressedDataGenerator.Open"/> to create a
/// packet consisting of a series of compressed data objects (partials).</description></item>
/// </list>
///
/// <para>
/// A PGPCompressedDataGenerator is usually used to wrap the OutputStream
/// <see cref="PgpEncryptedDataGenerator.Open">obtained</see> from a
/// <see cref="PgpEncryptedDataGenerator"/> (i.e. to compress data prior to encrypting it).
/// </para><para>
/// Raw data is not typically written directly to the OutputStream obtained from a
/// PGPCompressedDataGenerator. The OutputStream is usually wrapped by a
/// <see cref="PgpLiteralDataGenerator"/>, which encodes the raw data prior to compression.
/// </para>
/// <para>
/// Once data for compression has been written to the constructed OutputStream, writing of the object
/// stream is completed by closing the OutputStream obtained from the <c>#open()</c> method, or
/// equivalently invoking <see cref="PgpCompressedDataGenerator.Close"/> on this generator.
/// </para>
/// </remarks>
public partial class PgpCompressedDataGenerator : ICompressionAlgorithmTags, IStreamGenerator {
	private int algorithm;

	private int compression;

	private OutputStream dOut;

	private BcpgOutputStream pkOut;

	/// <summary>Construct a new compressed data generator.</summary>
	/// <param name="algorithm">
	/// the identifier of the <see cref="ICompressionAlgorithmTags">compression algorithm</see>
	///            to use.
	/// </param>
	public PgpCompressedDataGenerator(global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag algorithm) : this((global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(((int)algorithm)), Deflater.DEFAULT_COMPRESSION) {
		int algorithm_ = ((int)algorithm);
	}

	/// <summary>Construct a new compressed data generator.</summary>
	/// <param name="algorithm">
	/// the identifier of the <see cref="ICompressionAlgorithmTags">compression algorithm</see>
	///            to use.
	/// </param>
	/// <param name="compression">the <c>Deflater</c> compression level to use.</param>
	public PgpCompressedDataGenerator(global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag algorithm, int compression) {
		int algorithm_ = ((int)algorithm);
		switch (algorithm_) {
		case ICompressionAlgorithmTags.Uncompressed:
		case ICompressionAlgorithmTags.Zip:
		case ICompressionAlgorithmTags.Zlib:
		case ICompressionAlgorithmTags.Bzip2:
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

	/// <summary>
	/// Return an OutputStream which will save the data being written to
	/// the compressed object.
	/// </summary>
	/// <param name="out">underlying OutputStream to be used.</param>
	/// <returns>OutputStream</returns>
	/// <remarks>
	/// <para>
	/// The stream created can be closed off by either calling close()
	/// on the stream or close() on the generator. Closing the returned
	/// stream does not close off the OutputStream parameter out.</para><para>Throws <c>IOException</c> </para><para>Throws <c>IllegalStateException</c> </para>
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (dOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.CompressedData));
		DoOpen();
		return new WrappedGeneratorStream(dOut, this);
	}

	/// <summary>
	/// Return an OutputStream which will compress the data as it is written to it. The stream will
	/// be written out in chunks (partials) according to the size of the passed in buffer.
	/// </summary>
	/// <param name="out">the stream to write compressed packets to.</param>
	/// <param name="buffer">
	/// a buffer to use to buffer and write partial packets. The returned stream takes
	///            ownership of the buffer and will use it to buffer plaintext data for compression.
	/// </param>
	/// <returns>the output stream to write data to.</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// <para>
	/// The stream created can be closed off by either calling close() on the stream or close() on
	/// the generator. Closing the returned stream does not close off the OutputStream parameter out.
	/// </para><para>
	/// Note: if the buffer is not a power of 2 in length only the largest power of 2 bytes
	/// worth of the buffer will be used.
	/// </para>
	/// <para>
	/// Note: using this may break compatibility with RFC 1991 compliant tools. Only recent
	/// OpenPGP implementations are capable of accepting these streams.
	/// </para><para>Throws <c>IOException</c> if an error occurs writing stream header information to the provider
	///             output stream.</para><para>Throws <c>IllegalStateException</c> if this generator already has an open OutputStream.</para>
	/// </remarks>
	public virtual System.IO.Stream Open(System.IO.Stream @out, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (dOut != null) {
			throw new System.InvalidOperationException("generator already in open state");
		}
		this.pkOut = new BcpgOutputStream(out_, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.CompressedData), buffer);
		DoOpen();
		return new WrappedGeneratorStream(dOut, this);
	}

	private void DoOpen() {
		pkOut.Write(algorithm);
		switch (algorithm) {
		case ICompressionAlgorithmTags.Uncompressed:
			dOut = pkOut;
			break;
		case ICompressionAlgorithmTags.Zip:
			dOut = new PgpCompressedDataGenerator.SafeDeflaterOutputStream(pkOut, compression, true);
			break;
		case ICompressionAlgorithmTags.Zlib:
			dOut = new PgpCompressedDataGenerator.SafeDeflaterOutputStream(pkOut, compression, false);
			break;
		case ICompressionAlgorithmTags.Bzip2:
			dOut = new PgpCompressedDataGenerator.SafeCBZip2OutputStream(pkOut);
			break;
		default:
			// Constructor should guard against this possibility
			throw new System.InvalidOperationException();
		}
	}

	/// <summary>
	/// Close the compressed object - this is equivalent to calling close on the stream
	/// returned by the open() method.
	/// </summary>
	/// <remarks>Throws <c>IOException</c></remarks>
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
