namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Basic output stream.
 */
public partial class BcpgOutputStream : OutputStream, IPacketTags, ICompressionAlgorithmTags {
	/*
	 * If the argument is a {@link BCPGOutputStream}, return it.
	 * Otherwise wrap it in a {@link BCPGOutputStream} and then return the result.
	 *
	 * @param out output stream
	 * @return BCPGOutputStream
	 */
	public static BcpgOutputStream Wrap(OutputStream @out) {
		if (@out is BcpgOutputStream) {
			return (BcpgOutputStream)@out;
		}
		return new BcpgOutputStream(@out);
	}

	internal OutputStream @out;

	private PacketFormat packetFormat;

	private byte[] partialBuffer;

	private int partialBufferLength;

	private int partialPower;

	private int partialOffset;

	private const int BUF_SIZE_POWER = 16;

	// 2^16 size buffer on long files
	private const int MIN_PARTIAL_BUFFER_SIZE = 512;

	// RFC 9580 sec. 4.2.1.4: first partial length at least 512 octets
	/*
	 * Base constructor - generate a PGP protocol encoding with old-style packets whenever
	 * there is an alternative for backwards compatibility.
	 *
	 * @param out output stream to write encoded data to.
	 */
	public BcpgOutputStream(System.IO.Stream @out) : this(Org.BouncyCastle.Sharpen.OutputStream.From(@out), PacketFormat.Roundtrip) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
	}

	/*
	 * Base constructor specifying whether to use packets in the new format
	 * wherever possible.
	 *
	 * @param out           output stream to write encoded data to.
	 * @param newFormatOnly true if use new format packets, false if backwards compatible preferred.
	 */
	public BcpgOutputStream(System.IO.Stream @out, bool newFormatOnly) : this(Org.BouncyCastle.Sharpen.OutputStream.From(@out), newFormatOnly ? PacketFormat.Current : PacketFormat.Roundtrip) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
	}

	public BcpgOutputStream(System.IO.Stream @out, PacketFormat packetFormat) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		this.@out = out_;
		this.packetFormat = packetFormat;
	}

	/*
	 * Create a stream representing an old style partial object.
	 *
	 * @param tag the packet tag for the object.
	 */
	public BcpgOutputStream(System.IO.Stream @out, global::Org.BouncyCastle.Bcpg.PacketTag tag) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int tag_ = ((int)tag);
		this.@out = out_;
		this.packetFormat = PacketFormat.Legacy;
		this.WriteHeader(tag_, true, true, 0);
	}

	/*
	 * Create a stream representing a general packet.
	 *
	 * @param out
	 * @param tag
	 * @param length
	 * @param oldFormat
	 * @throws IOException
	 */
	public BcpgOutputStream(System.IO.Stream @out, global::Org.BouncyCastle.Bcpg.PacketTag tag, long length, bool oldFormat) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int tag_ = ((int)tag);
		this.@out = out_;
		this.packetFormat = oldFormat ? PacketFormat.Legacy : PacketFormat.Current;
		if (length > 0xFFFFFFFFL) {
			this.WriteHeader(tag_, false, true, 0);
			this.partialBufferLength = 1 << BUF_SIZE_POWER;
			this.partialBuffer = new byte[partialBufferLength];
			this.partialPower = BUF_SIZE_POWER;
			this.partialOffset = 0;
		}
		else {
			this.WriteHeader(tag_, oldFormat, false, length);
		}
	}

	/*
	 * @param tag
	 * @param length
	 * @throws IOException
	 */
	public BcpgOutputStream(System.IO.Stream @out, global::Org.BouncyCastle.Bcpg.PacketTag tag, long length) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int tag_ = ((int)tag);
		this.@out = out_;
		this.packetFormat = PacketFormat.Current;
		this.WriteHeader(tag_, false, false, length);
	}

	/*
	 * Create a new style partial input stream buffered into chunks.
	 * <p>
	 * RFC 9580 sec. 4.2.1.4 requires the first partial body length to be at least 512 octets, so a buffer shorter than
	 * that is not used and a 512 byte one is allocated in its place.
	 * </p>
	 *
	 * @param out    output stream to write to.
	 * @param tag    packet tag.
	 * @param buffer size of chunks making up the packet.
	 * @throws IOException
	 */
	public BcpgOutputStream(System.IO.Stream @out, global::Org.BouncyCastle.Bcpg.PacketTag tag, byte[] buffer) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int tag_ = ((int)tag);
		this.@out = out_;
		this.packetFormat = PacketFormat.Current;
		this.WriteHeader(tag_, false, true, 0);
		this.partialBuffer = buffer.Length < MIN_PARTIAL_BUFFER_SIZE ? new byte[MIN_PARTIAL_BUFFER_SIZE] : buffer;
		int length = partialBuffer.Length;
		for (partialPower = 0; length != 1; partialPower++) {
			length >>>= 1;
		}
		if (partialPower > 30) {
			throw new System.IO.IOException("Buffer cannot be greater than 2^30 in length.");
		}
		this.partialBufferLength = 1 << partialPower;
		this.partialOffset = 0;
	}

	private void WriteHeader(int tag, bool oldPackets, bool partial, long bodyLen) {
		int hdr = 0x80;
		if (partialBuffer != null) {
			PartialFlush(true);
			partialBuffer = null;
		}
		// only tags <= 0xF in value can be written as old packets.
		if (tag <= 0xF && oldPackets) {
			hdr |= tag << 2;
			if (partial) {
				this.Write(hdr | 0x03);
			}
			else {
				if (bodyLen <= 0xff) {
					this.Write(hdr);
					this.Write((sbyte)((byte)bodyLen));
				}
				else if (bodyLen <= 0xffff) {
					this.Write(hdr | 0x01);
					StreamUtilities.Write2OctetLength(this, (int)bodyLen);
				}
				else {
					this.Write(hdr | 0x02);
					StreamUtilities.WriteBodyLen(this, bodyLen);
				}
			}
		}
		else {
			hdr |= 0x40 | tag;
			this.Write(hdr);
			if (partial) {
				partialOffset = 0;
			}
			else {
				StreamUtilities.WriteNewPacketLength(@out, bodyLen);
			}
		}
	}

	private void PartialFlush(bool isLast) {
		if (isLast) {
			StreamUtilities.WriteNewPacketLength(@out, partialOffset);
			@out.Write(partialBuffer, 0, partialOffset);
		}
		else {
			@out.Write(0xE0 | partialPower);
			@out.Write(partialBuffer, 0, partialBufferLength);
		}
		partialOffset = 0;
	}

	private void WritePartial(byte b) {
		if (partialOffset == partialBufferLength) {
			PartialFlush(false);
		}
		partialBuffer[partialOffset++] = b;
	}

	private void WritePartial(byte[] buf, int off, int len) {
		if (partialOffset == partialBufferLength) {
			PartialFlush(false);
		}
		if (len <= (partialBufferLength - partialOffset)) {
			JavaSystem.Arraycopy(buf, off, partialBuffer, partialOffset, len);
		}
		else {
			JavaSystem.Arraycopy(buf, off, partialBuffer, partialOffset, partialBufferLength - partialOffset);
			off += partialBufferLength - partialOffset;
			len -= partialBufferLength - partialOffset;
			PartialFlush(false);
			while (len > partialBufferLength) {
				JavaSystem.Arraycopy(buf, off, partialBuffer, 0, partialBufferLength);
				off += partialBufferLength;
				len -= partialBufferLength;
				PartialFlush(false);
			}
			JavaSystem.Arraycopy(buf, off, partialBuffer, 0, len);
		}
		partialOffset += len;
	}

	public override void Write(int b) {
		if (partialBuffer != null) {
			WritePartial((byte)b);
		}
		else {
			@out.Write(b);
		}
	}

	public override void Write(byte[] bytes, int off, int len) {
		if (partialBuffer != null) {
			WritePartial(bytes, off, len);
		}
		else {
			@out.Write(bytes, off, len);
		}
	}

	/*
	 * Write a packet to the stream.
	 * @param p packet
	 * @throws IOException
	 */
	public virtual void WritePacket(ContainedPacket p) {
		p.Encode(this);
	}

	/*
	 * Write a packet.
	 * The packet format will be chosen primarily based on {@link #packetFormat}.
	 * If {@link #packetFormat} is {@link PacketFormat#CURRENT}, the packet will be encoded using the new format.
	 * If it is {@link PacketFormat#LEGACY}, the packet will use the old encoding format.
	 * If it is {@link PacketFormat#ROUNDTRIP}, then the format will be determined by objectPrefersNewPacketFormat.
	 *
	 * @param objectPrefersNewPacketFormat whether the packet prefers to be encoded using the new packet format
	 * @param tag packet tag
	 * @param body packet body
	 * @throws IOException
	 */
	internal virtual void WritePacket(bool objectPrefersNewPacketFormat, int tag, byte[] body) {
		bool oldPacketFormat = packetFormat == PacketFormat.Legacy || (packetFormat == PacketFormat.Roundtrip && !objectPrefersNewPacketFormat);
		this.WriteHeader(tag, oldPacketFormat, false, body.Length);
		this.Write(body);
	}

	/*
	 * Write a packet, forcing the packet format to be either old or new.
	 * @param tag packet tag
	 * @param body packet body
	 * @param oldFormat if true, old format is forced, else force new format
	 * @throws IOException
	 */
	internal virtual void WritePacket(int tag, byte[] body, bool oldFormat) {
		this.WriteHeader(tag, oldFormat, false, body.Length);
		this.Write(body);
	}

	public virtual void WriteObject(BcpgObject o) {
		o.Encode(this);
	}

	/*
	 * Flush the underlying stream.
	 */
	public override void Flush() {
		@out.Flush();
	}

	/*
	 * Finish writing out the current packet without closing the underlying stream.
	 */
	public virtual void Finish() {
		if (partialBuffer != null) {
			PartialFlush(true);
			Arrays.Fill(partialBuffer, unchecked((byte)(0)));
			partialBuffer = null;
		}
	}

	public override void Close() {
		this.Finish();
		@out.Flush();
		@out.Close();
	}

	internal static byte[] GetEncoded(BcpgObject bcpgObject) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		bcpgObject.Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	internal static byte[] GetEncodedOrNull(BcpgObject bcpgObject) {
		try {
			return GetEncoded(bcpgObject);
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}
}
