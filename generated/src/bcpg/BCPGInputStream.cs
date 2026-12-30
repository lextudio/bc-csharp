namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Properties = Org.BouncyCastle.Utilities.Properties;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * Stream reader for PGP objects
 */
public partial class BcpgInputStream : InputStream, IPacketTags {
	/*
	 * If the argument is a {@link BCPGInputStream}, return it.
	 * Otherwise wrap it in a {@link BCPGInputStream} and then return the result.
	 *
	 * @param in input stream
	 * @return BCPGInputStream
	 */
	public static BcpgInputStream Wrap(InputStream @in) {
		if (@in is BcpgInputStream) {
			return (BcpgInputStream)@in;
		}
		return new BcpgInputStream(@in);
	}

	internal InputStream @in;

	internal bool next = false;

	internal int nextB;

	internal bool mNext = false;

	internal int mNextB;

	public BcpgInputStream(System.IO.Stream @in) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
		this.@in = in_;
	}

	public override int Available() {
		return @in.Available();
	}

	public override bool MarkSupported() {
		return @in.MarkSupported();
	}

	public override void Mark(int readLimit) {
		lock (this) {
			mNext = next;
			mNextB = nextB;
			@in.Mark(readLimit);
		}
	}

	public override void Reset() {
		lock (this) {
			next = mNext;
			nextB = mNextB;
			@in.Reset();
		}
	}

	public override int Read() {
		if (next) {
			next = false;
			return nextB;
		}
		else {
			return @in.Read();
		}
	}

	public override int ReadInto(byte[] buf, int off, int len) {
		if (len == 0) {
			return 0;
		}
		if (!next) {
			return @in.ReadInto(buf, off, len);
		}
		// We have next byte waiting, so return it
		if (nextB < 0) {
			return -1;
			// EOF
		}
		buf[off] = (byte)nextB;
		// May throw NullPointerException...
		next = false;
		// ...so only set this afterwards
		return 1;
	}

	public virtual void ReadFully(byte[] buf, int off, int len) {
		if (Streams.ReadFully(this, buf, off, len) < len) {
			throw new System.IO.EndOfStreamException();
		}
	}

	public virtual byte[] ReadAll() {
		return Streams.ReadAll(this);
	}

	public virtual void ReadFully(byte[] buf) {
		ReadFully(buf, 0, buf.Length);
	}

	/*
	 * Obtains the tag of the next packet in the stream.
	 *
	 * @return the {@link PacketTags tag number}.
	 * @throws IOException if an error occurs reading the tag from the stream.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PacketTag NextPacketTag() {
		if (!next) {
			try {
				nextB = this.Read();
			}
			catch (System.IO.EndOfStreamException e) {
				nextB = -1;
			}
			next = true;
		}
		if (nextB < 0) {
			return (global::Org.BouncyCastle.Bcpg.PacketTag)(nextB);
		}
		int maskB = nextB & 0x3f;
		if ((nextB & 0x40) == 0) {
			maskB >>= 2;
		}
		return (global::Org.BouncyCastle.Bcpg.PacketTag)(maskB);
	}

	/*
	 * Reads the next packet from the stream.
	 *
	 * @throws IOException
	 */
	public virtual Packet ReadPacket() {
		int hdr = this.Read();
		if (hdr < 0) {
			return null;
		}
		if ((hdr & 0x80) == 0) {
			throw new System.IO.IOException("invalid header encountered");
		}
		bool newPacket = (hdr & 0x40) != 0;
		int tag = 0;
		int bodyLen = 0;
		bool partial = false;
		if (newPacket) {
			tag = hdr & 0x3f;
			bool[] flags = new bool[3];
			bodyLen = StreamUtilities.ReadBodyLen(this, flags);
			partial = flags[StreamUtilities.flag_partial];
			if (partial && bodyLen < 512 && Properties.IsOverrideSet(Properties.OpenPgpStrictPartialBodyLength)) {
				throw new System.IO.IOException("first partial body length less than 512 octets");
			}
		}
		else {
			int lengthType = hdr & 0x3;
			tag = (hdr & 0x3f) >> 2;
			switch (lengthType) {
			case 0:
				bodyLen = this.Read();
				break;
			case 1:
				bodyLen = StreamUtilities.Read2OctetLength(this);
				break;
			case 2:
				bodyLen = StreamUtilities.Read4OctetLength(this);
				break;
			case 3:
				partial = true;
				break;
			default:
				throw new System.IO.IOException("unknown length type encountered");
			}
		}
		BcpgInputStream objStream;
		if (bodyLen == 0 && partial) {
			objStream = this;
		}
		else {
			//            assert !this.next;
			BcpgInputStream.PartialInputStream pis = new BcpgInputStream.PartialInputStream(this.@in, partial, unchecked((uint)(bodyLen)));
			objStream = new BcpgInputStream(new BufferedInputStream(pis));
		}
		switch (tag) {
		case IPacketTags.RESERVED:
			return new ReservedPacket(objStream, newPacket);
		case IPacketTags.PUBLIC_KEY_ENC_SESSION:
			return new PublicKeyEncSessionPacket(objStream, newPacket);
		case IPacketTags.SIGNATURE:
			return new SignaturePacket(objStream, newPacket);
		case IPacketTags.SYMMETRIC_KEY_ENC_SESSION:
			return new SymmetricKeyEncSessionPacket(objStream, newPacket);
		case IPacketTags.ONE_PASS_SIGNATURE:
			return new OnePassSignaturePacket(objStream, newPacket);
		case IPacketTags.SECRET_KEY:
			return new SecretKeyPacket(objStream, newPacket);
		case IPacketTags.PUBLIC_KEY:
			return new PublicKeyPacket(objStream, newPacket);
		case IPacketTags.SECRET_SUBKEY:
			return new SecretSubkeyPacket(objStream, newPacket);
		case IPacketTags.COMPRESSED_DATA:
			return new CompressedDataPacket(objStream, newPacket);
		case IPacketTags.SYMMETRIC_KEY_ENC:
			return new SymmetricEncDataPacket(objStream, newPacket);
		case IPacketTags.MARKER:
			return new MarkerPacket(objStream, newPacket);
		case IPacketTags.LITERAL_DATA:
			return new LiteralDataPacket(objStream, newPacket);
		case IPacketTags.TRUST:
			return new TrustPacket(objStream, newPacket);
		case IPacketTags.USER_ID:
			return new UserIdPacket(objStream, newPacket);
		case IPacketTags.USER_ATTRIBUTE:
			return new UserAttributePacket(objStream, newPacket);
		case IPacketTags.PUBLIC_SUBKEY:
			return new PublicSubkeyPacket(objStream, newPacket);
		case IPacketTags.SYM_ENC_INTEGRITY_PRO:
			return new SymmetricEncIntegrityPacket(objStream, newPacket);
		case IPacketTags.MOD_DETECTION_CODE:
			return new ModDetectionCodePacket(objStream, newPacket);
		case IPacketTags.AEAD_ENC_DATA:
			return new AeadEncDataPacket(objStream, newPacket);
		case IPacketTags.PADDING:
			return new PaddingPacket(objStream, newPacket);
		case IPacketTags.EXPERIMENTAL_1:
		case IPacketTags.EXPERIMENTAL_2:
		case IPacketTags.EXPERIMENTAL_3:
		case IPacketTags.EXPERIMENTAL_4:
			return new ExperimentalPacket(tag, objStream, newPacket);
		default:
			return new UnknownPacket((global::Org.BouncyCastle.Bcpg.PacketTag)(tag), objStream, newPacket);
		}
	}

	/*
	 * @return the tag for the next non-marker/padding packet
	 * @throws IOException on a parsing issue.
	 * @deprecated use skipMarkerAndPaddingPackets
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PacketTag SkipMarkerPackets() {
		return (global::Org.BouncyCastle.Bcpg.PacketTag)(SkipMarkerAndPaddingPackets());
	}

	/*
	 * skip any marker and padding packets found in the stream.
	 *
	 * @return the tag for the next non-marker/padding packet
	 * @throws IOException on a parsing issue.
	 */
	public virtual int SkipMarkerAndPaddingPackets() {
		int tag;
		while ((tag = ((int)NextPacketTag())) == IPacketTags.MARKER || tag == IPacketTags.PADDING) {
			ReadPacket();
		}
		return tag;
	}

	public override void Close() {
		@in.Close();
	}

	/*
	 * a stream that overlays our input stream, allowing the user to only read a segment of it.
	 * <p>
	 * NB: dataLength will be negative if the segment length is in the upper range above 2**31.
	 */
	internal partial class PartialInputStream : InputStream {
		internal readonly InputStream m_in;

		internal bool m_partial;

		internal int m_dataLength;

		internal PartialInputStream(System.IO.Stream @in, bool partial, uint dataLength) {
			InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
			int dataLength_ = unchecked((int)(dataLength));
			this.m_in = in_;
			this.m_partial = partial;
			this.m_dataLength = dataLength_;
		}

		public override int Available() {
			int avail = m_in.Available();
			if (avail <= m_dataLength || m_dataLength < 0) {
				return avail;
			}
			else {
				if (m_partial && m_dataLength == 0) {
					return 1;
				}
				return m_dataLength;
			}
		}

		internal int LoadDataLength() {
			bool[] flags = new bool[3];
			m_dataLength = StreamUtilities.ReadBodyLen(m_in, flags);
			if (flags[StreamUtilities.flag_eof]) {
				return -1;
			}
			m_partial = flags[StreamUtilities.flag_partial];
			return m_dataLength;
		}

		public override int ReadInto(byte[] buf, int offset, int len) {
			do {
				if (m_dataLength != 0) {
					int readLen = (m_dataLength > len || m_dataLength < 0) ? len : m_dataLength;
					readLen = m_in.ReadInto(buf, offset, readLen);
					if (readLen < 0) {
						throw new System.IO.EndOfStreamException("premature end of stream in PartialInputStream");
					}
					m_dataLength -= readLen;
					if (m_partial && m_dataLength == 0) {
						LoadDataLength();
					}
					return readLen;
				}
			} while (m_partial && LoadDataLength() >= 0);
			return -1;
		}

		public override int Read() {
			do {
				if (m_dataLength != 0) {
					int ch = m_in.Read();
					if (ch < 0) {
						throw new System.IO.EndOfStreamException("premature end of stream in PartialInputStream");
					}
					m_dataLength--;
					if (m_partial && m_dataLength == 0) {
						LoadDataLength();
					}
					return ch;
				}
			} while (m_partial && LoadDataLength() >= 0);
			return -1;
		}
	}
}
