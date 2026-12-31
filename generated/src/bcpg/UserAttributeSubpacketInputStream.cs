namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using ImageAttribute = Org.BouncyCastle.Bcpg.Attr.ImageAttribute;

/// <summary>reader for user attribute sub-packets</summary>
public partial class UserAttributeSubpacketInputStream : InputStream, IUserAttributeSubpacketTags {
	/// <summary>
	/// Hard upper bound on a single user-attribute subpacket body. This is an absolute cap applied
	/// independently of <c>StreamUtil.findLimit(InputStream)</c>, which for the non-seekable
	/// streams used during packet parsing returns close to the JVM heap size and so does not bound
	/// the per-packet allocation. Without it a crafted 4-octet length header could force a
	/// multi-gigabyte <c>new byte[]</c> before any body bytes are read. 2 MiB matches the ceiling
	/// used for signature subpackets (<see cref="SignaturePacket.MaxSubpacketLen"/>) and public-key
	/// packets (<see cref="PublicKeyPacket.MaxLen"/>); user-attribute (image) subpackets are not
	/// expected to approach it.
	/// </summary>
	public const int MaxSubpacketLen = 2 * 1024 * 1024;

	internal InputStream @in;

	private readonly int limit;

	public UserAttributeSubpacketInputStream(InputStream @in) : this(@in, StreamUtilities.FindLimit(@in)) {
	}

	public UserAttributeSubpacketInputStream(InputStream @in, int limit) {
		this.@in = @in;
		this.limit = limit;
	}

	public override int Available() {
		return @in.Available();
	}

	public override int Read() {
		return @in.Read();
	}

	private void ReadFully(byte[] buf, int off, int len) {
		if (len > 0) {
			int b = this.Read();
			if (b < 0) {
				throw new System.IO.EndOfStreamException();
			}
			buf[off] = (byte)b;
			off++;
			len--;
		}
		while (len > 0) {
			int l = @in.ReadInto(buf, off, len);
			if (l < 0) {
				throw new System.IO.EndOfStreamException();
			}
			off += l;
			len -= l;
		}
	}

	public virtual UserAttributeSubpacket ReadPacket() {
		bool[] flags = new bool[3];
		int bodyLen = StreamUtilities.ReadBodyLen(this, flags);
		if (flags[StreamUtilities.flag_eof]) {
			return null;
		}
		else if (flags[StreamUtilities.flag_partial]) {
			throw new MalformedPacketException("unrecognised length reading user attribute sub packet");
		}
		if (bodyLen < 1) {
			throw new MalformedPacketException("Body length octet too small.");
		}
		if (bodyLen > limit) {
			throw new MalformedPacketException("Body length octet (" + bodyLen + ") exceeds limitations (" + limit + ").");
		}
		// Absolute cap, independent of the findLimit() hint above (which is ~heap-sized for the
		// BCPGInputStream used during parsing), so a crafted length cannot drive a huge allocation.
		if (bodyLen > MaxSubpacketLen) {
			throw new MalformedPacketException("Body length octet (" + bodyLen + ") exceeds max user attribute subpacket length (" + MaxSubpacketLen + ").");
		}
		bool longLength = flags[StreamUtilities.flag_isLongLength];
		int tag = @in.Read();
		if (tag < 0) {
			throw new System.IO.EndOfStreamException("unexpected EOF reading user attribute sub packet");
		}
		byte[] data = new byte[bodyLen - 1];
		this.ReadFully(data, 0, data.Length);
		int type = tag;
		try {
			switch (type) {
			case IUserAttributeSubpacketTags.ImageAttribute:
				return new ImageAttribute(longLength, data);
			}
		}
		catch (System.ArgumentException e) {
			throw new MalformedPacketException("Malformed UserAttribute subpacket.", e);
		}
		return new UserAttributeSubpacket((global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag)(type), longLength, data);
	}
}
