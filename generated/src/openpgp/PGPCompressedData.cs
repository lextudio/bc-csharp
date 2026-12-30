namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using CBZip2InputStream = Org.BouncyCastle.Utilities.Bzip2.CBZip2InputStream;
using CompressedDataPacket = Org.BouncyCastle.Bcpg.CompressedDataPacket;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using StreamOverflowException = Org.BouncyCastle.Utilities.IO.StreamOverflowException;

/*
 * A PGP compressed data object.
 */
public partial class PgpCompressedData : ICompressionAlgorithmTags {
	internal CompressedDataPacket data;

	/*
	 * Construct a PGP compressed data object from the passed in byte array.
	 *
	 * @param encData an encoding of PGP compressed data.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpCompressedData(byte[] encData) : this(Utilities.CreateBcpgInputStream(new ByteArrayInputStream(encData), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.COMPRESSED_DATA))) {
	}

	/*
	 * Construct a PGP compressed data object from the passed in input stream.
	 *
	 * @param inStream an input stream containing an encoding of PGP compressed data.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpCompressedData(InputStream inStream) : this(Utilities.CreateBcpgInputStream(inStream, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.COMPRESSED_DATA))) {
	}

	/*
	 * Construct a compressed data object, reading a single {@link PacketTags#COMPRESSED_DATA}
	 * packet from the stream.
	 *
	 * @param pIn a PGP input stream, with a compressed data packet as the current packet.
	 * @throws IOException if an error occurs reading the packet from the stream.
	 */
	public PgpCompressedData(BcpgInputStream pIn) {
		Packet packet = pIn.ReadPacket();
		if (!(packet is CompressedDataPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		data = (CompressedDataPacket)packet;
	}

	/*
	 * Return the {@link CompressionAlgorithmTags compression algorithm} used for this packet.
	 *
	 * @return the compression algorithm code
	 */
	public virtual global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(((int)data.Algorithm));
		}
	}

	/*
	 * Return the raw input stream contained in the object.
	 * <p>
	 * Note that this stream is shared with the decompression stream, so consuming the returned
	 * stream will affect decompression.
	 * </p>
	 * @return the raw data in the compressed data packet.
	 */
	public virtual System.IO.Stream GetInputStream() {
		return data.GetInputStream();
	}

	/*
	 * Return an input stream that decompresses and returns data in the compressed packet.
	 * <p>
	 * The OpenPGP compressed data packet carries no decompressed-length field, so the returned
	 * stream is unbounded: a small compressed packet can expand into an arbitrarily large amount
	 * of data (a "decompression bomb"). When processing untrusted input, a caller that buffers
	 * the full decompressed output should bound it &mdash; by reading incrementally, or by using
	 * {@link #getDataStream(long)} to cap the number of decompressed bytes.
	 * </p>
	 *
	 * @return a stream over the uncompressed data.
	 * @throws PGPException if an error occurs constructing the decompression stream.
	 */
	public virtual System.IO.Stream GetDataStream() {
		return CreateDataStream();
	}

	/*
	 * Return an input stream that decompresses and returns data in the compressed packet,
	 * failing with a {@link StreamOverflowException} (an {@link IOException}) once more than
	 * {@code limit} decompressed bytes have been read. This caps the "decompression bomb"
	 * amplification of an untrusted compressed packet for callers that buffer the decompressed
	 * output.
	 * <p>
	 * The limit applies to the decompressed byte count. For BZIP2 the underlying decompressor
	 * still allocates its fixed working buffers &mdash; sized by the packet's block-size header,
	 * up to ~4.5MB &mdash; when the stream is constructed, independently of this limit.
	 * </p>
	 *
	 * @param limit the maximum number of decompressed bytes that may be read, or a negative
	 *              value for no limit (equivalent to {@link #getDataStream()}).
	 * @return a stream over the uncompressed data, bounded to {@code limit} bytes.
	 * @throws PGPException if an error occurs constructing the decompression stream.
	 */
	public virtual System.IO.Stream GetDataStream(long limit) {
		InputStream dataIn = CreateDataStream();
		if (limit < 0) {
			return dataIn;
		}
		return new PgpCompressedData.LimitedInputStream(dataIn, limit);
	}

	internal sealed class InflaterInputStream_1 : InflaterInputStream {
		internal InflaterInputStream_1(PgpCompressedData outer_, InputStream base0_, Inflater base1_) : base(base0_, base1_) {
			this.outer_ = outer_;
		}

		// If the "nowrap" inflater option is used the stream can
		// apparently overread - we override fill() and provide
		// an extra byte for the end of the input stream to get
		// around this.
		//
		// Totally weird...
		//
		protected internal override void Fill() {
			if (eof) {
				throw new System.IO.EndOfStreamException("Unexpected end of ZIP input stream");
			}
			len = this.@in.ReadInto(buf, 0, buf.Length);
			if (len == -1) {
				buf[0] = 0;
				len = 1;
				eof = true;
			}
			inf.SetInput(buf, 0, len);
		}

		// InflaterInputStream.close() only ends an Inflater it created itself, so end ours here.
		public override void Close() {
			try {
				base.Close();
			}
			finally {
				inf.End();
			}
		}

		internal bool eof = false;

		internal readonly PgpCompressedData outer_;
	}

	internal sealed class InflaterInputStream_2 : InflaterInputStream {
		internal InflaterInputStream_2(PgpCompressedData outer_, InputStream base0_) : base(base0_) {
			this.outer_ = outer_;
		}

		// If the "nowrap" inflater option is used the stream can
		// apparently overread - we override fill() and provide
		// an extra byte for the end of the input stream to get
		// around this.
		//
		// Totally weird...
		//
		protected internal override void Fill() {
			if (eof) {
				throw new System.IO.EndOfStreamException("Unexpected end of ZIP input stream");
			}
			len = this.@in.ReadInto(buf, 0, buf.Length);
			if (len == -1) {
				buf[0] = 0;
				len = 1;
				eof = true;
			}
			inf.SetInput(buf, 0, len);
		}

		internal bool eof = false;

		internal readonly PgpCompressedData outer_;
	}

	private InputStream CreateDataStream() {
		if (((int)this.Algorithm) == ICompressionAlgorithmTags.UNCOMPRESSED) {
			return Org.BouncyCastle.Sharpen.InputStream.From(this.GetInputStream());
		}
		if (((int)this.Algorithm) == ICompressionAlgorithmTags.ZIP) {
			return new InflaterInputStream_1(this, Org.BouncyCastle.Sharpen.InputStream.From(this.GetInputStream()), new Inflater(true));
		}
		if (((int)this.Algorithm) == ICompressionAlgorithmTags.ZLIB) {
			return new InflaterInputStream_2(this, Org.BouncyCastle.Sharpen.InputStream.From(this.GetInputStream()));
		}
		if (((int)this.Algorithm) == ICompressionAlgorithmTags.BZIP2) {
			try {
				return new CBZip2InputStream(Org.BouncyCastle.Sharpen.InputStream.From(this.GetInputStream()));
			}
			catch (System.IO.IOException e) {
				throw new PgpException("I/O problem with stream: " + Strings.Of(e), e);
			}
		}
		throw new PgpException("can't recognise compression algorithm: " + ((int)this.Algorithm));
	}

	internal partial class LimitedInputStream : FilterInputStream {
		internal long remaining;

		internal LimitedInputStream(InputStream input, long limit) : base(input) {
			this.remaining = limit;
		}

		public override int Read() {
			// Only a single 'extra' byte will ever be read
			if (remaining >= 0) {
				int b = base.@in.Read();
				if (b < 0 || --remaining >= 0) {
					return b;
				}
			}
			throw new StreamOverflowException("decompressed data limit exceeded");
		}

		public override int ReadInto(byte[] buf, int off, int len) {
			if (len < 1) {
				// This will give correct exceptions/returns for strange lengths
				return base.ReadInto(buf, off, len);
			}
			if (remaining < 1) {
				// Will either return EOF or throw exception
				Read();
				return -1;
			}
			/*
			 * Limit the underlying request to 'remaining' bytes. This ensures the
			 * caller will see the full 'limit' bytes before getting an exception.
			 * Also, only one extra byte will ever be read.
			 */
			int actualLen = (remaining > len ? len : (int)remaining);
			int numRead = base.@in.ReadInto(buf, off, actualLen);
			if (numRead > 0) {
				remaining -= numRead;
			}
			return numRead;
		}
	}
}
